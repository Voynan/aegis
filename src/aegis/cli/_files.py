"""Open data streams without taking ownership of standard input or output."""

import errno
import os
import stat
import sys
from collections.abc import Iterable, Iterator, Sequence
from contextlib import contextmanager, nullcontext, suppress
from pathlib import Path
from typing import BinaryIO, TextIO, cast

import click

from aegis import UsageError, Vault

from ._options import Context, option, require_file_name


class RedirectError(UsageError):
    """Writing even a diagnostic could modify a protected file."""


def _identities(path: str, stream: TextIO | None = None) -> set[str | tuple[int, int]]:
    """Compare names even for missing paths, and file IDs for existing links."""
    found: set[str | tuple[int, int]] = set()
    try:
        if path == "-" and stream is not None:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode):
                return found
        else:
            found.add(os.path.normcase(os.path.realpath(path)))
            info = os.stat(path)
    except OSError:
        # A stream may lack a descriptor. File opens classify actual I/O errors.
        return found
    found.add((info.st_dev, info.st_ino))
    return found


def reject_aliases(src: str, dst: str | None, key_paths: Sequence[Path]) -> None:
    """Reject collisions before opening data or loading file-backed keys."""
    data = _identities(src, sys.stdin if dst is not None else None)
    keys = {item for path in key_paths for item in _identities(str(path))}
    if dst is not None:
        target = _identities(str(Path(dst)), sys.stdout)
        if sys.stderr is not None and _identities("-", sys.stderr) & (
            data | target | keys
        ):
            raise RedirectError(field="stderr", reason="alias")
        require_file_name(dst)
        if data & target:
            raise UsageError(field="dst", reason="alias")
        data.update(target)
    if data & keys:
        raise UsageError(field="key", reason="alias")


def protect_input(src: str) -> None:
    """Reject only a report or a diagnostic that would go into the input."""
    data = _identities(src, sys.stdin)
    if sys.stderr is not None and data & _identities("-", sys.stderr):
        raise RedirectError(field="stderr", reason="alias")
    if data & _identities("-", sys.stdout):
        raise UsageError(field="dst", reason="alias")


def protect_reports(paths: Iterable[Path]) -> None:
    """Check a rotation's files only for reports redirected to regular files."""
    outputs = _identities("-", sys.stdout)
    if sys.stderr is not None:
        outputs.update(_identities("-", sys.stderr))
    if not outputs:
        return
    for path in paths:
        try:
            info = path.stat()
        except OSError:
            # Leave missing journals and file errors to normal traversal.
            continue
        if (info.st_dev, info.st_ino) in outputs:
            raise RedirectError(field="report", reason="alias")


def diagnostic(message: str) -> None:
    """A closed diagnostic pipe must not replace an earlier failure."""
    if sys.stderr is None:
        return
    with suppress(OSError):
        click.echo(message, err=True)


def require_stdout() -> None:
    """Reject a missing descriptor before Click can discard a report."""
    if sys.stdout is None:
        raise OSError("Standard output is unavailable")


def binary_stdout() -> BinaryIO:
    """Borrow binary standard output without closing it."""
    require_stdout()
    return cast(BinaryIO, click.open_file("-", "wb"))


def sync(fd: int) -> None:
    """Send written data to the medium, by the rule that the library uses."""
    if sys.platform == "darwin":
        import fcntl

        try:
            fcntl.fcntl(fd, fcntl.F_FULLFSYNC)
            return
        except OSError as error:
            if error.errno not in (errno.ENOTSUP, errno.EINVAL, errno.ENOTTY):
                raise
    os.fsync(fd)


def sync_directory(path: Path) -> None:
    """Make a new name durable where directories can be synced."""
    if os.name != "posix":
        return
    directory = os.open(path, os.O_RDONLY)
    try:
        sync(directory)
    finally:
        os.close(directory)


# A permission, a descriptor or a volume that cannot be synced.
_REFUSED = {
    errno.EACCES,
    errno.EPERM,
    errno.EBADF,
    errno.EINVAL,
    errno.ENOTSUP,
    errno.ENOTTY,
}


@contextmanager
def _where_allowed() -> Iterator[None]:
    """Go on where the system refuses a sync. A real I/O error still counts."""
    try:
        yield
    except OSError as error:
        # macOS refuses F_FULLFSYNC on every read-only volume. Linux reports EROFS
        # only for a volume that became read-only after an error.
        read_only = sys.platform == "darwin" and error.errno == errno.EROFS
        if error.errno not in _REFUSED and not read_only:
            raise


def sync_output(output: BinaryIO) -> None:
    """Send a finished output to the medium if it is a regular file."""
    try:
        fd = output.fileno()
    except OSError:
        return
    if stat.S_ISREG(os.fstat(fd).st_mode):
        sync(fd)


def sync_key_file(path: str) -> None:
    """Rotation makes files depend on this key, so the key must be durable first."""
    if not stat.S_ISREG(os.stat(path).st_mode):
        return
    access = os.O_RDONLY
    if os.name != "posix":
        # Windows syncs only what is open for writing. Text mode could cut the file.
        access = os.O_RDWR | getattr(os, "O_BINARY", 0)
    with _where_allowed():
        fd = os.open(path, access)
        try:
            sync(fd)
        finally:
            os.close(fd)
    with _where_allowed():
        sync_directory(Path(os.path.realpath(path)).parent)


def _write(output: BinaryIO, data: bytes) -> None:
    while data:
        written: object = output.write(data)
        if not isinstance(written, int) or isinstance(written, bool):
            raise OSError("Invalid write count")
        if not 0 < written <= len(data):
            raise OSError("Incomplete write")
        data = data[written:]


def write_key(output: BinaryIO, data: bytes) -> None:
    """Finish a small key write or report the I/O failure."""
    _write(output, data)
    output.flush()


@contextmanager
def place(path: str, standard: str) -> Iterator[None]:
    """Name the file at fault in an I/O failure, as the user wrote it."""
    try:
        yield
    except OSError as error:
        error.add_note(standard if path == "-" else ascii(path))
        raise


def echo(line: str) -> None:
    """Write one line of a report, and name the stream if that fails."""
    with place("-", "standard output"):
        click.echo(line)


class _Input:
    """Name the input in its failures. Hide close, which would close stdin."""

    def __init__(self, src: BinaryIO, path: str) -> None:
        self._src, self._path = src, path

    def read(self, size: int = -1, /) -> bytes:
        with place(self._path, "standard input"):
            return self._src.read(size)


@contextmanager
def data_input(path: str, *, header_only: bool = False) -> Iterator[BinaryIO]:
    """Open a data file, or borrow standard input for a dash."""
    if path == "-":
        if sys.stdin is None:
            raise OSError("Standard input is unavailable")
        stdin = cast(BinaryIO, click.open_file("-", "rb"))
        # A redirected stdin can prefetch body bytes. Bypass an empty buffer
        # for inspection without detaching it or skipping already buffered data.
        raw = getattr(stdin, "raw", None) if header_only else None
        if raw is not None and stdin.seekable() and raw.tell() == stdin.tell():
            yield raw
        else:
            yield stdin if header_only else cast(BinaryIO, _Input(stdin, path))
    else:
        # A buffered reader could fetch body bytes during header inspection.
        with open(path, "rb", buffering=0) as source:
            yield source if header_only else cast(BinaryIO, _Input(source, path))


def _discard_unfinished(path: Path, owned: os.stat_result) -> None:
    try:
        if os.path.samestat(owned, path.lstat()):
            path.unlink()
    except FileNotFoundError:
        pass


@contextmanager
def _exclusive(path: Path) -> Iterator[BinaryIO]:
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags, 0o600)
    except FileExistsError:
        raise UsageError(field="dst", reason="exists") from None
    owned = None
    complete = False
    try:
        try:
            with os.fdopen(fd, "wb", closefd=False) as output:
                yield cast(BinaryIO, output)
        finally:
            try:
                # On macOS, FAT numbers a file at its first write. Ask at the end.
                owned = os.fstat(fd)
            finally:
                os.close(fd)
        complete = True
    finally:
        if not complete and owned is not None:
            _discard_unfinished(path, owned)


def _seal_after_key(
    vault: Vault,
    src: BinaryIO,
    output: BinaryIO,
    context: Context,
    key_out: Path,
    *,
    named: bool,
) -> None:
    """Save the caller's key before the first byte of the container leaves."""
    held = None
    complete = False
    try:
        with vault.sealed(src, context=context) as reader:
            with option("--key-out"), _exclusive(key_out) as key_file:
                part = reader.read(1)
                # Caller custody always gives the key with the first byte.
                write_key(key_file, cast(bytes, reader.key))
                sync(key_file.fileno())
                sync_directory(key_out.parent)
                if named:
                    # While this is open, no other file can get the same number.
                    held = os.dup(key_file.fileno())
            while part:
                _write(output, part)
                part = reader.read(65_536)
            output.flush()
        complete = True
    finally:
        # A named output is removed too. Bytes on standard output are not.
        if held is not None:
            owned = os.fstat(held)
            os.close(held)  # Windows cannot remove an open file.
            if not complete:
                with option("--key-out"):
                    _discard_unfinished(key_out, owned)


def seal_output(
    vault: Vault,
    src: BinaryIO,
    dst: str,
    context: Context,
    key_out: Path | None = None,
) -> None:
    """Reserve both named outputs before streaming any plaintext."""
    target = nullcontext(binary_stdout()) if dst == "-" else _exclusive(Path(dst))
    with place(dst, "standard output"), target as output:
        if key_out is None:
            vault.seal(src, output, context=context)
            output.flush()
        else:
            _seal_after_key(vault, src, output, context, key_out, named=dst != "-")
        sync_output(output)
    if dst != "-":
        with place(dst, "standard output"), _where_allowed():
            sync_directory(Path(dst).parent)
