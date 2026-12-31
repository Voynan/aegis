"""Rotate custody while preserving the v2 core and ciphertext."""

import os
import stat
from collections.abc import Callable
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import BinaryIO, Literal, cast

from . import disk, envelope
from . import format as fmt
from .errors import KeyMismatch, MalformedHeader, UnknownKek, UsageError
from .keys import CallerHeld, KeySource, _LocalKeys

Outcome = Literal["rotated", "already_current", "skipped_caller_held"]
_LABEL = b"aegis-rotate-v1\x00"
_OVERHEAD = len(_LABEL) + 2 + sha256().digest_size
_UNVERIFIED = (MalformedHeader, UnknownKek, KeyMismatch)


def _encode_header(header: fmt.Header) -> bytes:
    # The journal cannot restore body bytes overwritten by an oversized record.
    data = header.to_bytes()
    if len(data) != fmt.CORE_LEN + header.core.custody_len:
        raise UsageError(field="payload", reason="invalid_wrap")
    return data


def _journal_bytes(record: bytes) -> bytes:
    prefix = _LABEL + len(record).to_bytes(2, "big") + record
    return prefix + sha256(prefix).digest()


def _load_journal(path: Path) -> bytes | None:
    """Return the saved record, empty for a damaged journal, or None without one."""
    try:
        meta = os.lstat(path)
    except FileNotFoundError:
        return None
    limit = _OVERHEAD + fmt.MAX_CUSTODY_LEN
    if not stat.S_ISREG(meta.st_mode) or meta.st_size > limit:
        raise UsageError(field="path", reason="journal")
    with path.open("rb") as backup:
        data = backup.read(limit + 1)
    if len(data) < _OVERHEAD or sha256(data[:-32]).digest() != data[-32:]:
        # A crash can cut a journal or leave zeros in it. Anything else that does not
        # start as one is another file, which rotation must not delete (ADR-0082).
        if not _LABEL.startswith(data[: len(_LABEL)].rstrip(b"\0")):
            raise UsageError(field="path", reason="journal")
        return b""
    size = len(data) - _OVERHEAD
    if not size or not data.startswith(_LABEL + size.to_bytes(2, "big")):
        raise UsageError(field="path", reason="journal")
    return data[len(_LABEL) + 2 : -32]


def _discard(journal: Path) -> None:
    # A journal that comes back after a power cut could undo the rotation.
    journal.unlink()
    disk.sync_directory(journal.parent)


def _write_record(target: BinaryIO, record: bytes) -> None:
    if hasattr(os, "pwrite"):
        count = os.pwrite(target.fileno(), record, fmt.RECORD_OFFSET)
    else:
        target.seek(fmt.RECORD_OFFSET)
        count = target.write(record)
    if count != len(record):
        raise OSError("Incomplete custody record write")
    disk.sync(target.fileno())


def _commit(target: BinaryIO, journal: Path, old: bytes, new: bytes) -> None:
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)
    fd = os.open(journal, flags, 0o600)
    try:
        with os.fdopen(fd, "wb", closefd=False) as backup:
            data = _journal_bytes(old)
            if backup.write(data) != len(data):
                raise OSError("Incomplete rotation journal write")
            backup.flush()
            disk.sync(fd)
    finally:
        os.close(fd)
    disk.sync_directory(journal.parent)
    _write_record(target, new)
    _discard(journal)


@dataclass(frozen=True, repr=False)
class _Rotation:
    """Per-call custody and binary stream operations supplied by the vault."""

    source: _LocalKeys | CallerHeld | KeySource
    recover: Callable[[fmt.Header, envelope.Secret | None], envelope.Secret]
    wrap: Callable[[fmt.Core, envelope.Secret], fmt.CustodyRecord]
    read: Callable[[BinaryIO, int], bytes]
    write: Callable[[BinaryIO, bytes], None]

    def verify(self, header: fmt.Header) -> envelope.Secret:
        """Check the recovered key against the original core."""
        dek = self.recover(header, None)
        keys = envelope.schedule(dek, header.core.salt)
        envelope.check_commitment(keys.commitment, header.core.commitment)
        if (
            not isinstance(self.source, (_LocalKeys, CallerHeld))
            and self.source.capacity != header.core.custody_len - fmt.PAYLOAD_OFFSET
        ):
            raise UsageError(field="key", reason="capacity")
        return dek

    def confirm(self, renewed: fmt.Header) -> None:
        """Refuse a new record that does not open (ADR-0076, ADR-0081)."""
        try:
            self.verify(renewed)
        except (UnknownKek, KeyMismatch) as error:
            raise UsageError(field="payload", reason="invalid_wrap") from error

    def replacement(
        self, header: fmt.Header, dek: envelope.Secret
    ) -> tuple[Outcome, fmt.Header]:
        """Rewrap the verified data key if the primary changed, and open the result."""
        if header.record is None or isinstance(self.source, CallerHeld):
            raise UsageError(field="key", reason="custody")
        primary = (
            envelope.kek_id(self.source._primary)
            if isinstance(self.source, _LocalKeys)
            else self.source.key_id
        )
        if header.record.key_id == primary:
            return "already_current", header
        record = self.wrap(header.core, dek)
        # Under the old key, "rotated" would tell the user that it can be deleted.
        if record.key_id == header.record.key_id:
            raise UsageError(field="payload", reason="invalid_wrap")
        renewed = fmt.Header(header.core, record)
        self.confirm(renewed)
        return "rotated", renewed

    def prepare(self, header: fmt.Header) -> tuple[Outcome, fmt.Header]:
        """Verify wrapped custody or pass a caller-held header through."""
        if header.record is None:
            return "skipped_caller_held", header
        return self.replacement(header, self.verify(header))

    def rewrap(self, header: fmt.Header, src: BinaryIO, dst: BinaryIO) -> Outcome:
        """Write the selected header and copy every remaining input byte."""
        outcome, selected = self.prepare(header)
        self.write(dst, _encode_header(selected))
        while block := self.read(src, 65_536):
            self.write(dst, block)
            if len(block) < 65_536:  # read_exactly has already seen EOF.
                break
            del block
        return outcome

    def reconcile(
        self, target: BinaryIO, journal: Path, core: fmt.Core, raw: bytes, saved: bytes
    ) -> tuple[fmt.Header, envelope.Secret]:
        """Prefer a verified disk record, including after interrupted cleanup."""
        if len(saved) != core.custody_len:
            raise UsageError(field="path", reason="journal")
        prefix = core.to_bytes()
        try:
            header = fmt.Header.from_bytes(prefix + raw)
            dek = self.verify(header)
        except _UNVERIFIED as disk_error:
            try:
                header = fmt.Header.from_bytes(prefix + saved)
                dek = self.verify(header)
            except _UNVERIFIED:
                raise disk_error from None
            _write_record(target, saved)
        else:
            disk.sync(target.fileno())
        _discard(journal)
        return header, dek

    def in_place(
        self, path: Path, read_core: Callable[[BinaryIO], fmt.Core]
    ) -> tuple[Outcome, bool]:
        """Read only the core and its declared custody record."""
        with path.open("r+b", buffering=0) as file:
            target = cast(BinaryIO, file)
            core = read_core(target)
            raw = self.read(target, core.custody_len)
            journal = Path(str(path) + ".aegis-rotate")
            # A caller-held file has no record, so no journal can belong to it.
            saved = _load_journal(journal) if core.custody_len else None
            if saved:
                header, dek = self.reconcile(target, journal, core, raw, saved)
                outcome, selected = self.replacement(header, dek)
            else:
                header = fmt.Header.from_bytes(core.to_bytes() + raw)
                outcome, selected = self.prepare(header)
                # The record on disk opened, so a damaged journal has no more use.
                if saved is not None:
                    _discard(journal)
            if outcome == "rotated":
                old = header.to_bytes()[fmt.RECORD_OFFSET :]
                new = _encode_header(selected)[fmt.RECORD_OFFSET :]
                _commit(target, journal, old, new)
            return outcome, bool(saved)
