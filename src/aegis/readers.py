"""Binary pull readers and their seal receipt."""

from __future__ import annotations

from collections.abc import Callable, Generator, Iterator, Sequence
from dataclasses import dataclass
from io import SEEK_CUR, SEEK_END, SEEK_SET, RawIOBase, UnsupportedOperation
from operator import index as to_index
from typing import TYPE_CHECKING, BinaryIO, SupportsBytes, cast

from . import stream
from .errors import TruncatedFile, UnsealFailed

if TYPE_CHECKING:
    from _typeshed import WriteableBuffer
else:
    from collections import abc

    # Buffer first exists at runtime on 3.12. Writability is checked on use.
    WriteableBuffer = getattr(abc, "Buffer", object)


@dataclass(frozen=True, repr=False, kw_only=True)
class Receipt:
    """Result of a completed seal, including the DEK only in caller custody."""

    size: int
    algorithm: str
    version: int
    key: bytes | None
    key_id: bytes | None

    def __repr__(self) -> str:
        key = "<redacted 32 bytes>" if self.key is not None else "None"
        return f"Receipt(size={self.size}, version={self.version}, key={key})"


class _Reader(RawIOBase):
    """Fill caller buffers from one authenticated segment at a time."""

    def __init__(self, src: BinaryIO):
        super().__init__()
        self._owns_source = False
        self._src = src
        self._block = b""
        self._offset = 0
        self._position = 0
        self._failed = False

    _parts: Iterator[bytes]

    def close(self) -> None:
        """Release the current segment and close the owned source."""
        if not self.closed:
            self._block = b""
            self._parts = iter(())
            try:
                close = getattr(self._src, "close", None)
                if self._owns_source and close is not None:
                    close()
            finally:
                super().close()

    def chunks(self, size: int = stream.SEGMENT_SIZE) -> Generator[bytes, None, None]:
        """Yield up to one segment at a time and close on exit.

        Raises:
            ValueError: The requested size is not positive.
        """
        if size <= 0:
            raise ValueError("Chunk size must be positive")

        def generate() -> Generator[bytes, None, None]:
            try:
                yield b""
                while chunk := self.read(min(size, stream.SEGMENT_SIZE)):
                    yield chunk
            finally:
                self.close()

        # Arm finally even if the consumer closes before its first read.
        chunks = generate()
        next(chunks)
        return chunks

    def readable(self) -> bool:
        """Report that this stream supports reads."""
        self._checkClosed()
        return True

    def _refill(self) -> bytes:
        raise NotImplementedError

    def readinto(self, buffer: WriteableBuffer, /) -> int:
        """Fill a writable buffer up to EOF, returning the byte count.

        Raises:
            TypeError: The buffer is read-only.
            ValueError: The stream is closed or a previous read failed.
            UnsealFailed: A plaintext chunk failed authentication.
        """
        # RawIOBase.read passes memory that is not cleared and may hold a freed key.
        # A view does not show its content in error reports (ADR-0075).
        with memoryview(buffer) as buffer, buffer.cast("B") as target:
            self._checkClosed()
            if self._failed:
                raise ValueError("Reader unusable after a failed read")
            return self._fill(target)

    def _fill(self, target: memoryview) -> int:
        if target.readonly:
            raise TypeError("readinto requires a writable buffer")
        count = 0
        while count < len(target):
            if self._offset == len(self._block):
                self._block = b""
                self._offset = 0
                # A generator that raises is exhausted. Never turn a retry into EOF.
                self._failed = True
                self._block = self._refill()
                self._failed = False
                if not self._block:
                    break
            size = min(len(self._block) - self._offset, len(target) - count)
            target[count : count + size] = self._block[
                self._offset : self._offset + size
            ]
            self._offset += size
            self._position += size
            count += size
        return count


class SealedReader(_Reader):
    """A forward-only container whose receipt becomes available at EOF."""

    def __init__(
        self,
        src: BinaryIO,
        parts: Generator[bytes, None, Receipt],
        drawn: Sequence[SupportsBytes],
    ):
        super().__init__(src)
        self._parts = parts
        # The vault adds the data key when it draws it, in caller custody only.
        self._drawn = drawn
        # A function, because the receipt holds the data key as plain bytes (ADR-0080).
        self._receipt: Callable[[], Receipt] | None = None
        self._owns_source = True

    @property
    def receipt(self) -> Receipt | None:
        """Return the receipt after successful EOF, or None otherwise."""
        return self._receipt() if self._receipt is not None else None

    @property
    def key(self) -> bytes | None:
        """Return the caller-held data key once the first byte was read.

        Save it before the container leaves, so that no failure can lose it.
        """
        return bytes(self._drawn[0]) if self._drawn else None

    def _refill(self) -> bytes:
        if self._receipt is not None:
            return b""
        try:
            return next(self._parts)
        except StopIteration as done:
            receipt = cast(Receipt, done.value)
            self._receipt = lambda: receipt
            return b""


class UnsealedReader(_Reader):
    """Stream authenticated plaintext, with random access on seekable input."""

    def __init__(
        self, src: BinaryIO, inputs: tuple[SupportsBytes, SupportsBytes, bytes]
    ):
        super().__init__(src)
        self._size: int | None = None
        if getattr(src, "seekable", lambda: False)():
            body_key, nonce_prefix, aad = inputs
            self._inputs = stream.body_cipher(body_key), nonce_prefix, aad
            self._body_start = src.tell()
            self._size = self._authenticate_end()
        else:
            self._parts = stream.iter_decrypt(*inputs, src)
        self._owns_source = True

    @property
    def size(self) -> int | None:
        """Return authenticated plaintext length, or None on a pipe."""
        return self._size

    def _authenticate_end(self) -> int:
        length = self._src.seek(0, SEEK_END) - self._body_start
        if length <= 0:
            raise TruncatedFile()
        index, remainder = divmod(length - 1, stream.BLOCK_SIZE)
        self._last_index = index
        self._last_length = remainder + 1
        if index >= stream.MAX_CHUNKS:
            raise UnsealFailed()
        if self._last_length < stream.TAG_SIZE:
            if index:
                # A short tail implies truncation only after a genuine non-final block.
                self._chunk(index - 1)
            raise TruncatedFile()
        last = self._chunk(index)
        if index and not last:
            raise UnsealFailed()
        return index * stream.SEGMENT_SIZE + len(last)

    def _chunk(self, index: int) -> bytes:
        final = index == self._last_index
        self._src.seek(self._body_start + index * stream.BLOCK_SIZE)
        length = self._last_length if final else stream.BLOCK_SIZE
        block = stream.read_exactly(self._src, length)
        if len(block) != length:
            raise TruncatedFile()
        try:
            return stream.decrypt_chunk(*self._inputs, block, index=index, last=final)
        except UnsealFailed:
            if not final or length != stream.BLOCK_SIZE:
                raise
            # A full block that verifies only as non-final proves a boundary cut.
            stream.decrypt_chunk(*self._inputs, block, index=index, last=False)
            raise TruncatedFile() from None

    def _refill(self) -> bytes:
        if self.size is None:
            return next(self._parts, b"")
        if self._position >= self.size:
            return b""
        index, offset = divmod(self._position, stream.SEGMENT_SIZE)
        return self._chunk(index)[offset:]

    def seekable(self) -> bool:
        """Report whether the final chunk was authenticated at open."""
        self._checkClosed()
        return self.size is not None

    def tell(self) -> int:
        """Return the current plaintext offset on a seekable source.

        Raises:
            UnsupportedOperation: The source cannot seek.
        """
        if not self.seekable():
            raise UnsupportedOperation("tell")
        return self._position

    def seek(self, offset: int, whence: int = SEEK_SET) -> int:
        """Position the next authenticated read in plaintext coordinates.

        Raises:
            UnsupportedOperation: The source cannot seek.
            ValueError: The absolute offset is negative or whence is invalid.
        """
        self._checkClosed()
        if self.size is None:
            raise UnsupportedOperation("seek")
        offset = to_index(offset)
        if whence == SEEK_CUR:
            offset = max(0, self._position + offset)
        elif whence == SEEK_END:
            offset = max(0, self.size + offset)
        elif whence != SEEK_SET or offset < 0:
            raise ValueError("Invalid seek position")
        self._position = offset
        self._block = b""
        self._offset = 0
        return offset
