"""Sequential and indexed processing of the v1 STREAM body."""

from collections.abc import Iterator
from typing import BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .errors import TruncatedFile, UnsealFailed, UsageError


def read_exactly(src: BinaryIO, size: int) -> bytes:
    """Fill up to size bytes, stopping only at EOF."""
    data = bytearray()
    while len(data) < size:
        remaining = size - len(data)
        part: object = src.read(remaining)
        if not isinstance(part, bytes) or len(part) > remaining:
            raise UsageError(field="src", reason="invalid_read")
        if not part:
            break
        data.extend(part)
    return bytes(data)


def write_all(dst: BinaryIO, data: bytes) -> None:
    """Write every byte to a blocking binary destination."""
    view = memoryview(data)
    while True:
        try:
            count: object = dst.write(view)
        except TypeError:
            raise UsageError(field="dst", reason="invalid_write") from None
        if not isinstance(count, int) or isinstance(count, bool):
            raise UsageError(field="dst", reason="invalid_write")
        if count == len(view):
            return
        if not 0 < count < len(view):
            raise UsageError(field="dst", reason="invalid_write")
        view = view[count:]


MAX_CHUNKS = 2**32


def _nonce(prefix: bytes, index: int, last: bool) -> bytes:
    return prefix + index.to_bytes(4, "big") + bytes([last])


def encrypt_chunk(
    body_key: bytes,
    nonce_prefix: bytes,
    aad: bytes,
    data: bytes,
    *,
    index: int,
    last: bool,
    max_chunks: int = MAX_CHUNKS,
) -> bytes:
    """Seal one chunk at its declared index and final flag."""
    if not 0 <= index < min(max_chunks, MAX_CHUNKS):
        raise UsageError(field="size", reason="chunk_limit")
    return AESGCM(body_key).encrypt(_nonce(nonce_prefix, index, last), data, aad)


def decrypt_chunk(
    body_key: bytes,
    nonce_prefix: bytes,
    aad: bytes,
    data: bytes,
    *,
    index: int,
    last: bool,
    max_chunks: int = MAX_CHUNKS,
) -> bytes:
    """Authenticate one chunk at its declared index and final flag."""
    if not 0 <= index < min(max_chunks, MAX_CHUNKS):
        raise UnsealFailed()
    try:
        return AESGCM(body_key).decrypt(_nonce(nonce_prefix, index, last), data, aad)
    except InvalidTag:
        raise UnsealFailed() from None


SEGMENT_SIZE = 65_536
TAG_SIZE = 16
BLOCK_SIZE = SEGMENT_SIZE + TAG_SIZE


def _read_block(src: BinaryIO, size: int, carry: bytes) -> tuple[bytes, bytes]:
    block = carry + read_exactly(src, size - len(carry))
    probe = read_exactly(src, 1) if len(block) == size else b""
    return block, probe


def iter_encrypt(
    body_key: bytes,
    nonce_prefix: bytes,
    aad: bytes,
    src: BinaryIO,
    *,
    max_chunks: int = MAX_CHUNKS,
) -> Iterator[bytes]:
    """Yield canonical ciphertext chunks, including one for empty input."""
    carry = b""
    for index in range(min(max_chunks, MAX_CHUNKS)):
        block, carry = _read_block(src, SEGMENT_SIZE, carry)
        yield encrypt_chunk(
            body_key, nonce_prefix, aad, block, index=index, last=not carry
        )
        del block
        if not carry:
            return
    raise UsageError(field="size", reason="chunk_limit")


def iter_decrypt(
    body_key: bytes,
    nonce_prefix: bytes,
    aad: bytes,
    src: BinaryIO,
    *,
    max_chunks: int = MAX_CHUNKS,
) -> Iterator[bytes]:
    """Yield authenticated chunks, diagnosing truncation only where provable."""
    carry = b""
    for index in range(min(max_chunks, MAX_CHUNKS)):
        block, carry = _read_block(src, BLOCK_SIZE, carry)
        if len(block) < TAG_SIZE:
            raise TruncatedFile()
        try:
            plain = decrypt_chunk(
                body_key, nonce_prefix, aad, block, index=index, last=not carry
            )
        except UnsealFailed:
            if carry or len(block) != BLOCK_SIZE:
                raise
            # A full block authenticating only as non-final proves a boundary cut.
            decrypt_chunk(body_key, nonce_prefix, aad, block, index=index, last=False)
            raise TruncatedFile() from None
        if not plain and index:
            raise UnsealFailed()
        del block
        yield plain
        del plain
        if not carry:
            return
    raise UnsealFailed()


def encrypt(
    body_key: bytes,
    nonce_prefix: bytes,
    aad: bytes,
    src: BinaryIO,
    dst: BinaryIO,
    *,
    max_chunks: int = MAX_CHUNKS,
) -> None:
    """Write the ciphertext body to a blocking sink."""
    for block in iter_encrypt(body_key, nonce_prefix, aad, src, max_chunks=max_chunks):
        write_all(dst, block)


def decrypt(
    body_key: bytes,
    nonce_prefix: bytes,
    aad: bytes,
    src: BinaryIO,
    dst: BinaryIO,
    *,
    max_chunks: int = MAX_CHUNKS,
) -> None:
    """Write each authenticated segment to a blocking sink."""
    for plain in iter_decrypt(body_key, nonce_prefix, aad, src, max_chunks=max_chunks):
        write_all(dst, plain)
