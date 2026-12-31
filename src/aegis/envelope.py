"""Deterministic v2 file-key derivation and local custody."""

import hmac
from collections.abc import Callable
from hashlib import sha256
from typing import NamedTuple, SupportsBytes

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand

from . import format as fmt
from .errors import ContextMismatch, KeyMismatch

_SHA256 = hashes.SHA256()


class Secret:
    """Key bytes that error reports cannot read (ADR-0080).

    Call bytes() on it only inside the expression that needs the key. A variable
    with the result would show the key in the report of a failed call.
    """

    __slots__ = ("_open",)
    _open: Callable[[], bytes]

    def __init__(self, value: bytes = b"") -> None:
        # A tool that walks attributes finds a function here, and no bytes.
        self._open = lambda: value

    def __bytes__(self) -> bytes:
        return self._open()

    def __len__(self) -> int:
        return len(self._open())

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Secret):
            return NotImplemented
        return hmac.compare_digest(bytes(self), bytes(other))

    __hash__ = None  # type: ignore[assignment]

    def __repr__(self) -> str:
        return "<redacted>"


def redact(value: object) -> Secret:
    """Hold exact bytes. Any other type becomes empty, so a length check refuses it."""
    return Secret(value) if type(value) is bytes else Secret()


class FileKeys(NamedTuple):
    """Per-file outputs in v2 schedule order."""

    body_key: Secret
    nonce_prefix: Secret
    commitment: bytes
    context_tag: bytes


def _derive(key: SupportsBytes, salt: bytes, info: bytes, length: int) -> Secret:
    return Secret(HKDF(_SHA256, length, salt, info).derive(bytes(key)))


def _extract(dek: SupportsBytes, salt: bytes) -> Secret:
    # The result gives every key of the file, so it is as secret as the DEK.
    return Secret(HKDF.extract(_SHA256, salt, bytes(dek)))


def _expand(prk: Secret, info: bytes, length: int) -> Secret:
    return Secret(HKDFExpand(_SHA256, length, info).derive(bytes(prk)))


def schedule(dek: SupportsBytes, salt: bytes, digest: bytes) -> FileKeys:
    """Derive the body key, nonce prefix, commitment and context tag of one file."""
    prk = _extract(dek, salt)
    return FileKeys(
        _expand(prk, fmt.INFO_BODY_KEY, 32),
        _expand(prk, fmt.INFO_NONCE_PREFIX, 7),
        bytes(_expand(prk, fmt.INFO_COMMITMENT, 32)),
        bytes(_expand(prk, fmt.INFO_CONTEXT + digest, 32)),
    )


def commitment(dek: SupportsBytes, salt: bytes) -> bytes:
    """Derive only the commitment, for a caller that never opens the body."""
    return bytes(_expand(_extract(dek, salt), fmt.INFO_COMMITMENT, 32))


def check_commitment(actual: bytes, expected: bytes) -> None:
    """Verify the header commitment before opening the body."""
    if not hmac.compare_digest(actual, expected):
        raise KeyMismatch(reason="commitment")


def check_context(actual: bytes, expected: bytes) -> None:
    """Verify the header's context tag before opening the body."""
    if not hmac.compare_digest(actual, expected):
        raise ContextMismatch


def kek_id(kek: SupportsBytes) -> bytes:
    """Return the identifier of a local KEK."""
    return sha256(fmt.L_KEK_ID + bytes(kek)).digest()[:16]


def _local_cipher(kek: SupportsBytes, core: fmt.Core) -> tuple[AESGCM, bytes]:
    digest = sha256(fmt.L_CUSTODY + core.to_bytes()).digest()
    wrapping_key = _derive(kek, core.salt, fmt.INFO_DEK_WRAP + digest, 32)
    return AESGCM(bytes(wrapping_key)), digest + kek_id(kek)


def wrap_local(kek: SupportsBytes, core: fmt.Core, dek: SupportsBytes) -> bytes:
    """Wrap the DEK that the supplied core commits to."""
    cipher, aad = _local_cipher(kek, core)
    # The wrapping key binds the committed core, including during rewrap (ADR-0043).
    return cipher.encrypt(bytes(12), bytes(dek), aad)


def unwrap_local(kek: SupportsBytes, core: fmt.Core, payload: bytes) -> Secret:
    """Recover the local DEK or report failed custody authentication."""
    cipher, aad = _local_cipher(kek, core)
    try:
        return Secret(cipher.decrypt(bytes(12), payload, aad))
    except InvalidTag:
        raise KeyMismatch(reason="unwrap") from None
