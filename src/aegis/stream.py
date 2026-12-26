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
        # Exact bytes are immutable, so a full read needs no copy.
        if type(part) is bytes and len(part) == size:
            return part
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


def body_cipher(body_key: bytes) -> AESGCM:
    """Prepare the cipher that one body uses for all of its chunks."""
    return AESGCM(body_key)


def encrypt_chunk(
    cipher: AESGCM,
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
    return cipher.encrypt(_nonce(nonce_prefix, index, last), data, aad)


def decrypt_chunk(
    cipher: AESGCM,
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
        return cipher.decrypt(_nonce(nonce_prefix, index, last), data, aad)
    except InvalidTag:
        raise UnsealFailed() from None


SEGMENT_SIZE = 65_536
TAG_SIZE = 16
BLOCK_SIZE = SEGMENT_SIZE + TAG_SIZE


def _read_ahead(src: BinaryIO, size: int, block: bytes) -> bytes:
    """Return the next block, or nothing once a short block has shown EOF."""
    return read_exactly(src, size) if len(block) == size else b""


def iter_encrypt(
    body_key: bytes,
    nonce_prefix: bytes,
    aad: bytes,
    src: BinaryIO,
    *,
    max_chunks: int = MAX_CHUNKS,
) -> Iterator[bytes]:
    """Yield canonical ciphertext chunks, including one for empty input."""
    cipher = body_cipher(body_key)
    block = read_exactly(src, SEGMENT_SIZE)
    for index in range(min(max_chunks, MAX_CHUNKS)):
        ahead = _read_ahead(src, SEGMENT_SIZE, block)
        sealed = encrypt_chunk(
            cipher, nonce_prefix, aad, block, index=index, last=not ahead
        )
        block = ahead  # a paused body holds only the block that comes next
        yield sealed
        del sealed
        if not ahead:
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
    cipher = body_cipher(body_key)
    block = read_exactly(src, BLOCK_SIZE)
    for index in range(min(max_chunks, MAX_CHUNKS)):
        ahead = _read_ahead(src, BLOCK_SIZE, block)
        if len(block) < TAG_SIZE:
            raise TruncatedFile()
        try:
            plain = decrypt_chunk(
                cipher, nonce_prefix, aad, block, index=index, last=not ahead
            )
        except UnsealFailed:
            if ahead or len(block) != BLOCK_SIZE:
                raise
            # A full block authenticating only as non-final proves a boundary cut.
            decrypt_chunk(cipher, nonce_prefix, aad, block, index=index, last=False)
            raise TruncatedFile() from None
        if not plain and index:
            raise UnsealFailed()
        block = ahead
        yield plain
        del plain
        if not ahead:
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
