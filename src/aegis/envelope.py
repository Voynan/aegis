"""Deterministic v2 file-key derivation and local custody."""

import hmac
from hashlib import sha256
from typing import NamedTuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import format as fmt
from .errors import ContextMismatch, KeyMismatch


class Secret(bytes):
    """Key bytes that error reports show as redacted (ADR-0075)."""

    __slots__ = ()

    def __repr__(self) -> str:
        return "<redacted>"

    __str__ = __repr__


def redact(value: object) -> Secret:
    """Wrap exact bytes. Any other type becomes empty, so a length check refuses it."""
    if type(value) is bytes or type(value) is Secret:
        return Secret(value)
    return Secret()


class FileKeys(NamedTuple):
    """Per-file outputs in v2 schedule order."""

    body_key: bytes
    nonce_prefix: bytes
    commitment: bytes

    def __repr__(self) -> str:
        return "FileKeys(<redacted>)"


def _derive(key: bytes, salt: bytes, info: bytes, length: int) -> Secret:
    return Secret(HKDF(hashes.SHA256(), length, salt, info).derive(key))


def schedule(dek: bytes, salt: bytes) -> FileKeys:
    """Derive the body key, nonce prefix and stored commitment."""
    return FileKeys(
        _derive(dek, salt, fmt.INFO_BODY_KEY, 32),
        _derive(dek, salt, fmt.INFO_NONCE_PREFIX, 7),
        _derive(dek, salt, fmt.INFO_COMMITMENT, 32),
    )


def check_commitment(actual: bytes, expected: bytes) -> None:
    """Verify the header commitment before opening the body."""
    if not hmac.compare_digest(actual, expected):
        raise KeyMismatch(reason="commitment")


def context_tag(dek: bytes, salt: bytes, digest: bytes) -> bytes:
    """Bind the file to the hash of its canonical context."""
    return _derive(dek, salt, fmt.INFO_CONTEXT + digest, 32)


def check_context(actual: bytes, expected: bytes) -> None:
    """Verify the header's context tag before opening the body."""
    if not hmac.compare_digest(actual, expected):
        raise ContextMismatch


def kek_id(kek: bytes) -> bytes:
    """Return the identifier of a local KEK."""
    return sha256(fmt.L_KEK_ID + kek).digest()[:16]


def _local_cipher(kek: bytes, core: fmt.Core) -> tuple[AESGCM, bytes]:
    digest = sha256(fmt.L_CUSTODY + core.to_bytes()).digest()
    wrapping_key = _derive(kek, core.salt, fmt.INFO_DEK_WRAP + digest, 32)
    return AESGCM(wrapping_key), digest + kek_id(kek)


def wrap_local(kek: bytes, core: fmt.Core, dek: bytes) -> bytes:
    """Wrap the DEK that the supplied core commits to."""
    cipher, aad = _local_cipher(kek, core)
    # The wrapping key binds the committed core, including during rewrap (ADR-0043).
    return cipher.encrypt(bytes(12), dek, aad)


def unwrap_local(kek: bytes, core: fmt.Core, payload: bytes) -> Secret:
    """Recover the local DEK or report failed custody authentication."""
    cipher, aad = _local_cipher(kek, core)
    try:
        return Secret(cipher.decrypt(bytes(12), payload, aad))
    except InvalidTag:
        raise KeyMismatch(reason="unwrap") from None
