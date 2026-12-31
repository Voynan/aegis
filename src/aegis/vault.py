"""Configure custody once and orchestrate per-file sealing and opening."""

import os
from collections.abc import Generator, Mapping
from dataclasses import dataclass
from hashlib import sha256
from io import BytesIO
from os import urandom
from pathlib import Path
from typing import BinaryIO, cast

from . import disk, envelope, stream
from . import format as fmt
from . import rotate as rotation
from .context import canonicalize, context_hash
from .errors import ConfigurationError, KeyMismatch, UnknownKek, UsageError
from .info import Readable, Writable, _read_core, _read_header
from .keys import (
    BytesKey,
    CallerHeld,
    EnvKey,
    FileKey,
    KeySource,
    _LocalKeys,
    only_source,
)
from .readers import Receipt, SealedReader, UnsealedReader

_Context = Mapping[str, str | bytes | int | bool | None]
_Source = EnvKey | FileKey | BytesKey | CallerHeld | KeySource


@dataclass(frozen=True, kw_only=True)
class RotationResult:
    """Custody rotation outcome and whether a journal was recovered."""

    outcome: rotation.Outcome
    recovered: bool


def _binary(stream: Readable | Writable) -> BinaryIO:
    """Aegis reads or writes only what the public signature asks for."""
    return cast(BinaryIO, stream)


def _streams(src: Readable, dst: Writable) -> tuple[BinaryIO, BinaryIO]:
    source, target = _binary(src), _binary(dst)
    if source is target:
        raise UsageError(field="dst", reason="same_stream")
    return source, target


def _body_aad(core: fmt.Core, digest: bytes) -> bytes:
    return sha256(fmt.L_HDR + core.to_bytes()).digest() + digest


def _custody_aad(core: fmt.Core) -> bytes:
    return sha256(fmt.L_CUSTODY + core.to_bytes()).digest()


def _provider_bytes(value: object, limit: int) -> bytes | None:
    """Check the actual buffer before relying on a provider's byte count."""
    if not isinstance(value, bytes):
        return None
    view = memoryview(value)
    if not 1 <= view.nbytes <= limit or view.nbytes != len(value):
        return None
    return value if type(value) is bytes else bytes(view)


def _caller_key(value: object) -> envelope.Secret | None:
    return None if value is None else envelope.redact(value)


def _provider_id(value: object) -> bytes | None:
    key_id = _provider_bytes(value, 16)
    return key_id if key_id and len(key_id) == 16 and any(key_id) else None


@dataclass(frozen=True, repr=False)
class Vault:
    """A shareable custody configuration with independent per-call state.

    With an external key source, each seal opens the new wrapped key before it
    writes. Use check_wraps=False for a service that may not unwrap. Rotation
    always checks.

    Raises:
        ConfigurationError: The external key source has an invalid key ID,
            capacity or provider interface.
    """

    _source: _Source
    _check_wraps: bool

    def __init__(self, *, key: _Source, check_wraps: bool = True) -> None:
        key = only_source(key)
        if not isinstance(key, (_LocalKeys, CallerHeld)):
            if _provider_id(getattr(key, "key_id", None)) is None:
                raise ConfigurationError(field="key_id", reason="invalid")
            capacity = getattr(key, "capacity", None)
            if (
                type(capacity) is not int
                or not 1 <= capacity <= fmt.MAX_CUSTODY_LEN - fmt.PAYLOAD_OFFSET
            ):
                raise ConfigurationError(field="capacity", reason="invalid")
            if not callable(getattr(key, "wrap", None)) or not callable(
                getattr(key, "unwrap", None)
            ):
                raise ConfigurationError(field="key", reason="protocol")
        object.__setattr__(self, "_source", key)
        object.__setattr__(self, "_check_wraps", check_wraps)

    def __repr__(self) -> str:
        return "Vault(key=<redacted>)"

    @staticmethod
    def generate_kek() -> bytes:
        """Draw a fresh 32-byte key accepted by the local wrapping sources.

        Raises:
            OSError: The operating system could not provide random bytes.
        """
        while True:
            key = urandom(32)
            try:
                BytesKey(key)
            except ConfigurationError as error:
                if error.reason != "entropy":
                    raise
            else:
                return key

    def _header(
        self, dek: envelope.Secret, salt: bytes, commitment: bytes, tag: bytes
    ) -> fmt.Header:
        source = self._source
        if isinstance(source, CallerHeld):
            return fmt.Header(fmt.Core(0, salt, commitment, tag, 0), None)
        if isinstance(source, _LocalKeys):
            core = fmt.Core(1, salt, commitment, tag, fmt.LOCAL_CUSTODY_LEN)
        else:
            size = fmt.PAYLOAD_OFFSET + source.capacity
            core = fmt.Core(2, salt, commitment, tag, size)
        return fmt.Header(core, self._wrap_record(core, dek))

    def _wrap_record(self, core: fmt.Core, dek: envelope.Secret) -> fmt.CustodyRecord:
        source = self._source
        if isinstance(source, CallerHeld):
            raise UsageError(field="key", reason="custody")
        if isinstance(source, _LocalKeys):
            kek = source._primary
            wrapped = envelope.wrap_local(kek, core, dek)
            return fmt.CustodyRecord(envelope.kek_id(kek), wrapped)
        result: object = source.wrap(bytes(dek), _custody_aad(core))
        if isinstance(result, tuple) and len(result) == 2:
            key_id = _provider_id(result[0])
            payload = _provider_bytes(result[1], core.custody_len - fmt.PAYLOAD_OFFSET)
            if key_id is not None and payload is not None:
                return fmt.CustodyRecord(key_id, payload)
        raise UsageError(field="payload", reason="invalid_wrap")

    def _seal_parts(
        self, src: BinaryIO, canonical: bytes, dek: envelope.Secret, salt: bytes
    ) -> Generator[bytes, None, Receipt]:
        keys = envelope.schedule(dek, salt)
        digest = context_hash(canonical)
        tag = envelope.context_tag(dek, salt, digest)
        header = self._header(dek, salt, keys.commitment, tag)
        if self._check_wraps and header.core.custody == 2:
            # A file that nobody can open must not look sealed (ADR-0081).
            self._rotation().confirm(header)
        yield header.to_bytes()
        size = 0
        aad = _body_aad(header.core, digest)
        for block in stream.iter_encrypt(keys.body_key, keys.nonce_prefix, aad, src):
            size += len(block) - stream.TAG_SIZE
            yield block
            del block
        return Receipt(
            size=size,
            algorithm="AES-256-GCM/STREAM",
            version=fmt.VERSION,
            key=bytes(dek) if header.record is None else None,
            key_id=header.record.key_id if header.record else None,
        )

    def seal(self, src: Readable, dst: Writable, *, context: _Context) -> Receipt:
        """Seal a blocking binary stream into a separate dst and return a receipt.

        Raises:
            UsageError: Invalid context, stream I/O or wrapped payload.
        """
        source, target = _streams(src, dst)
        parts = self._start_seal(source, canonicalize(context), [])
        while True:
            try:
                part = next(parts)
            except StopIteration as finished:
                return cast(Receipt, finished.value)
            stream.write_all(target, part)
            del part

    def _open_body(
        self, src: BinaryIO, *, context: _Context, key: envelope.Secret | None
    ) -> tuple[envelope.Secret, envelope.Secret, bytes]:
        canonical = canonicalize(context)
        caller = isinstance(self._source, CallerHeld)
        if caller and (key is None or len(key) != 32):
            raise UsageError(field="key", reason="caller_key_required")
        if not caller and key is not None:
            raise UsageError(field="key", reason="unexpected_key")
        header = _read_header(src)
        dek = self._recover(header, key)
        keys = envelope.schedule(dek, header.core.salt)
        envelope.check_commitment(keys.commitment, header.core.commitment)
        digest = context_hash(canonical)
        # After the commitment, so that a wrong key is never reported as a context.
        tag = envelope.context_tag(dek, header.core.salt, digest)
        envelope.check_context(tag, header.core.context_tag)
        return keys.body_key, keys.nonce_prefix, _body_aad(header.core, digest)

    def _recover(
        self, header: fmt.Header, key: envelope.Secret | None
    ) -> envelope.Secret:
        source, record = self._source, header.record
        if record is None or isinstance(source, CallerHeld):
            if record is None and key is not None:
                return key
            raise UsageError(field="key", reason="custody")
        if isinstance(source, _LocalKeys):
            if header.core.custody == 1:
                return envelope.unwrap_local(
                    source._lookup(record.key_id), header.core, record.payload
                )
            available = source._key_ids
        else:
            if header.core.custody == 2:
                dek = envelope.redact(
                    _provider_bytes(
                        source.unwrap(
                            record.key_id, record.payload, _custody_aad(header.core)
                        ),
                        32,
                    )
                )
                if len(dek) != 32:
                    raise KeyMismatch(reason="unwrap")
                return dek
            available = (source.key_id,)
        raise UnknownKek(
            file_key_id=record.key_id,
            file_custody=header.core.custody,
            available_key_ids=available,
        )

    def unseal(
        self,
        src: Readable,
        dst: Writable,
        *,
        context: _Context,
        key: bytes | None = None,
    ) -> None:
        """Open into a separate dst, which can retain an authenticated prefix.

        Raises:
            UsageError: Invalid context, caller key arguments or stream I/O.
            FormatError: The input header is invalid or unsupported.
            UnknownKek: The configured source cannot handle the record.
            KeyMismatch: Key recovery or commitment verification failed.
            ContextMismatch: The file belongs to another context.
            TruncatedFile: The body ends early.
            UnsealFailed: A chunk failed authentication.
        """
        key, held = None, _caller_key(key)
        source, target = _streams(src, dst)
        inputs = self._open_body(source, context=context, key=held)
        stream.decrypt(*inputs, source, target)

    def _rotation(self) -> rotation._Rotation:
        return rotation._Rotation(
            self._source,
            self._recover,
            self._wrap_record,
            stream.read_exactly,
            stream.write_all,
        )

    def rewrap(self, src: Readable, dst: Writable) -> RotationResult:
        """Copy to an independent stream, rewrapping only the custody record.

        The encrypted body is copied without authentication. Both streams
        stay open. Publish the copy only after a successful return.

        Raises:
            FormatError: Invalid or unsupported header.
            UnknownKek: No configured key for this file.
            KeyMismatch: Failed unwrap or commitment check.
            UsageError: Incompatible custody, capacity, wrapped payload or
                stream arguments.
        """
        source, target = _streams(src, dst)
        outcome = self._rotation().rewrap(_read_header(source), source, target)
        return RotationResult(outcome=outcome, recovered=False)

    def rotate(self, path: str | os.PathLike[str]) -> RotationResult:
        """Rotate custody in place without reading the encrypted body.

        Serialize writers and reserve the .aegis-rotate sibling for recovery.

        Raises:
            FormatError: Invalid or unsupported header.
            UnknownKek: No configured key for this file.
            KeyMismatch: Failed unwrap or commitment check.
            UsageError: Incompatible path, custody, capacity, wrapped payload
                or journal.
            OSError: File access or synchronization failed.
        """
        real = disk.require_file(path)
        if real.is_symlink():
            # Beside a link, the journal would be out of reach through the real name.
            real = Path(os.path.realpath(real, strict=True))
        outcome, recovered = self._rotation().in_place(real, _read_core)
        return RotationResult(outcome=outcome, recovered=recovered)

    def seal_bytes(self, data: bytes, *, context: _Context) -> bytes:
        """Seal an in-memory value with local or external custody.

        Raises:
            UsageError: Caller-held custody requires a receipt, or the context
                or wrapped payload is invalid.
        """
        if isinstance(self._source, CallerHeld):
            raise UsageError(field="key", reason="receipt_required")
        dst = BytesIO()
        self.seal(BytesIO(data), dst, context=context)
        return dst.getvalue()

    def unseal_bytes(
        self, blob: bytes, *, context: _Context, key: bytes | None = None
    ) -> bytes:
        """Recover an in-memory plaintext with the same errors as unseal."""
        key, held = None, _caller_key(key)
        src, dst = BytesIO(blob), BytesIO()
        stream.decrypt(*self._open_body(src, context=context, key=held), src, dst)
        return dst.getvalue()

    def unseal_to_path(
        self,
        src: Readable,
        path: str | os.PathLike[str],
        *,
        context: _Context,
        key: bytes | None = None,
    ) -> None:
        """Replace path after authentication and sync the directory on POSIX.

        Raises:
            AegisError: Same validation and authentication errors as unseal.
            UsageError: The path does not name a file.
            OSError: A file operation failed. A directory sync error occurs
                after the destination has already been replaced.
        """
        key, held = None, _caller_key(key)
        # Only this method needs it, and it is slow to load (ADR-0087).
        from tempfile import NamedTemporaryFile

        destination = disk.require_file(path)
        source = _binary(src)
        inputs = self._open_body(source, context=context, key=held)
        pending: Path | None = None
        try:
            with NamedTemporaryFile(
                dir=destination.parent, prefix=".aegis-", suffix=".tmp", delete=False
            ) as temporary:
                pending = Path(temporary.name)
                stream.decrypt(*inputs, source, _binary(temporary.file))
                temporary.flush()
                disk.sync(temporary.fileno())
            os.replace(pending, destination)
            pending = None
        finally:
            if pending is not None:
                pending.unlink(missing_ok=True)
        disk.sync_directory(destination.parent)

    def _start_seal(
        self, src: BinaryIO, canonical: bytes, held: list[envelope.Secret]
    ) -> Generator[bytes, None, Receipt]:
        dek, salt = envelope.Secret(urandom(32)), urandom(32)
        if isinstance(self._source, CallerHeld):
            held.append(dek)
        return (yield from self._seal_parts(src, canonical, dek, salt))

    def sealed(self, src: Readable, *, context: _Context) -> SealedReader:
        """Return a lazy container reader that owns src.

        Raises:
            UsageError: The context is invalid. Stream and wrapping errors
                surface when the caller reads.
        """
        held: list[envelope.Secret] = []
        source = _binary(src)
        parts = self._start_seal(source, canonicalize(context), held)
        return SealedReader(source, parts, held)

    def unsealed(
        self, src: Readable, *, context: _Context, key: bytes | None = None
    ) -> UnsealedReader:
        """Open a plaintext reader, checking the key and the context immediately.

        Raises:
            AegisError: Same errors as unseal. Seekable streams authenticate
                the final chunk at open. Other chunks are checked on read.
        """
        key, held = None, _caller_key(key)
        source = _binary(src)
        inputs = self._open_body(source, context=context, key=held)
        return UnsealedReader(source, inputs)
