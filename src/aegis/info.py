"""Inspect a v2 container without keys or body decryption."""

from dataclasses import dataclass
from io import SEEK_END
from typing import BinaryIO, Protocol, cast

from . import format as fmt
from .errors import UsageError


class Readable(Protocol):
    """All that Aegis needs from a source."""

    def read(self, size: int, /) -> bytes | None:
        """Return at most size bytes, and no bytes only at the end."""
        ...


class Writable(Protocol):
    """All that Aegis needs from a destination."""

    def write(self, data: bytes | memoryview, /) -> int | None:
        """Accept data and return the number of bytes taken."""
        ...


def can_seek(src: object) -> bool:
    """Ask the source. Without a callable seekable(), it is read forward only."""
    seekable = getattr(src, "seekable", None)
    return callable(seekable) and bool(seekable())


def _read(src: BinaryIO, size: int) -> bytes:
    part: object = src.read(size)
    if not isinstance(part, bytes) or len(part) > size:
        raise UsageError(field="src", reason="invalid_read")
    return part


def _fill(src: BinaryIO, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        part = _read(src, size - len(data))
        if not part:
            break
        data.extend(part)
    return bytes(data)


def _read_core(src: BinaryIO) -> fmt.Core:
    prefix = b""
    while len(prefix) < len(fmt.MAGIC):
        part = _read(src, len(fmt.MAGIC) - len(prefix))
        prefix += part
        if not part or not fmt.MAGIC.startswith(prefix):
            fmt.check_magic(prefix)
    prefix += _fill(src, 1)
    fmt.check_version(prefix)
    prefix += _fill(src, 1)
    fmt.check_suite(prefix)
    return fmt.Core.from_bytes(prefix + _fill(src, fmt.CORE_LEN - len(prefix)))


def _read_header(src: BinaryIO) -> fmt.Header:
    core = _read_core(src)
    return fmt.Header.from_bytes(core.to_bytes() + _fill(src, core.custody_len))


@dataclass(frozen=True, kw_only=True)
class FileInfo:
    """Header metadata and unauthenticated size-derived counts."""

    version: int
    suite: int
    custody: int
    key_id: bytes | None
    header_size: int
    container_size: int
    chunks: int | None
    plaintext_size: int | None
    size_consistent: bool


def _size_fields(body_len: int) -> tuple[int | None, int | None]:
    if body_len < 16:
        return None, None
    preceding, remainder = divmod(body_len - 1, 65_552)
    last_len = remainder + 1
    if preceding >= 2**32 or last_len < 16 or (preceding and last_len == 16):
        return None, None
    return preceding + 1, preceding * 65_536 + last_len - 16


def inspect(src: Readable) -> FileInfo:
    """Read the header and measure the remaining stream without authentication.

    A non-seekable source is consumed to EOF. Impossible body lengths leave
    both chunks and plaintext_size unset.

    Raises:
        FormatError: The header is invalid or unsupported.
        UsageError: The source did not return blocking binary data.
    """
    source = cast(BinaryIO, src)
    header = _read_header(source)
    size = fmt.CORE_LEN + header.core.custody_len
    body_len = 0
    if can_seek(src):
        body_start = source.tell()
        body_len = source.seek(0, SEEK_END) - body_start
    else:
        while part := _read(source, 65_536):
            body_len += len(part)
    chunks, plaintext = _size_fields(body_len)
    return FileInfo(
        version=fmt.VERSION,
        suite=fmt.SUITE,
        custody=header.core.custody,
        key_id=header.record.key_id if header.record else None,
        header_size=size,
        container_size=size + body_len,
        chunks=chunks,
        plaintext_size=plaintext,
        size_consistent=chunks is not None,
    )
