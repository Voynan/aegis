"""Sequential and indexed processing of the v2 STREAM body."""

from collections.abc import Iterator
from typing import BinaryIO, SupportsBytes

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .errors import TruncatedFile, UnsealFailed, UsageError


def read_exactly(src: BinaryIO, size: int) -> bytes:
    """Fill up to size bytes, stopping only at EOF."""
    if size == 0:
        return b""
    part: object = src.read(size)
    # Exact bytes are immutable, so a full read needs no copy.
    if type(part) is bytes and len(part) == size:
        return part
    data = bytearray()
    while True:
        if not isinstance(part, bytes) or len(part) > size - len(data):
            raise UsageError(field="src", reason="invalid_read")
        data.extend(part)
        if not part or len(data) == size:
            return bytes(data)
        part = src.read(size - len(data))


def write_all(dst: BinaryIO, data: bytes) -> None:
    """Write every byte to a blocking binary destination."""
    view: bytes | memoryview = data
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
        if view is data:
            view = memoryview(data)  # wrapped once, so every later slice is a view
        view = view[count:]


MAX_CHUNKS = 2**32


def _nonce(prefix: SupportsBytes, index: int, last: bool) -> bytes:
    return bytes(prefix) + index.to_bytes(4, "big") + (b"\x01" if last else b"\x00")


def body_cipher(body_key: SupportsBytes) -> AESGCM:
    """Prepare the cipher that one body uses for all of its chunks."""
    return AESGCM(bytes(body_key))


def encrypt_chunk(
    cipher: AESGCM,
    nonce_prefix: SupportsBytes,
    aad: bytes,
    data: bytes,
    *,
    index: int,
    last: bool,
    max_chunks: int = MAX_CHUNKS,
) -> bytes:
    """Seal one chunk at its declared index and final flag."""
    if not 0 <= index < max_chunks or index >= MAX_CHUNKS:
        raise UsageError(field="size", reason="chunk_limit")
    return cipher.encrypt(_nonce(nonce_prefix, index, last), data, aad)


def decrypt_chunk(
    cipher: AESGCM,
    nonce_prefix: SupportsBytes,
    aad: bytes,
    data: bytes,
    *,
    index: int,
    last: bool,
    max_chunks: int = MAX_CHUNKS,
) -> bytes:
    """Authenticate one chunk at its declared index and final flag."""
    if not 0 <= index < max_chunks or index >= MAX_CHUNKS:
        raise UnsealFailed()
    try:
        return cipher.decrypt(_nonce(nonce_prefix, index, last), data, aad)
    except InvalidTag:
        raise UnsealFailed() from None


SEGMENT_SIZE = 65_536
TAG_SIZE = 16
BLOCK_SIZE = SEGMENT_SIZE + TAG_SIZE


def iter_encrypt(
    body_key: SupportsBytes,
    nonce_prefix: SupportsBytes,
    aad: bytes,
    src: BinaryIO,
    *,
    max_chunks: int = MAX_CHUNKS,
) -> Iterator[bytes]:
    """Yield canonical ciphertext chunks, including one for empty input."""
    cipher = body_cipher(body_key)
    block = read_exactly(src, SEGMENT_SIZE)
    for index in range(min(max_chunks, MAX_CHUNKS)):
        # A short block has already shown EOF.
        ahead = read_exactly(src, SEGMENT_SIZE) if len(block) == SEGMENT_SIZE else b""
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
    body_key: SupportsBytes,
    nonce_prefix: SupportsBytes,
    aad: bytes,
    src: BinaryIO,
    *,
    max_chunks: int = MAX_CHUNKS,
) -> Iterator[bytes]:
    """Yield authenticated chunks, diagnosing truncation only where provable."""
    cipher = body_cipher(body_key)
    block = read_exactly(src, BLOCK_SIZE)
    for index in range(min(max_chunks, MAX_CHUNKS)):
        # A short block has already shown EOF.
        ahead = read_exactly(src, BLOCK_SIZE) if len(block) == BLOCK_SIZE else b""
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
    body_key: SupportsBytes,
    nonce_prefix: SupportsBytes,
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
    body_key: SupportsBytes,
    nonce_prefix: SupportsBytes,
    aad: bytes,
    src: BinaryIO,
    dst: BinaryIO,
    *,
    max_chunks: int = MAX_CHUNKS,
) -> None:
    """Write each authenticated segment to a blocking sink."""
    for plain in iter_decrypt(body_key, nonce_prefix, aad, src, max_chunks=max_chunks):
        write_all(dst, plain)
