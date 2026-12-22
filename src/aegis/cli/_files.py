"""Open data streams without taking ownership of standard input or output."""

import os
import stat
import sys
from collections.abc import Iterable, Iterator, Sequence
from contextlib import contextmanager, nullcontext, suppress
from pathlib import Path
from typing import BinaryIO, TextIO, cast

import click

from aegis import UsageError, Vault

from ._options import Context, require_file_name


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


def write_key(output: BinaryIO, data: bytes) -> None:
    """Finish a small key write or report the I/O failure."""
    while data:
        written: object = output.write(data)
        if not isinstance(written, int) or isinstance(written, bool):
            raise OSError("Invalid key write count")
        if not 0 < written <= len(data):
            raise OSError("Incomplete key write")
        data = data[written:]
    output.flush()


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
            yield stdin
    else:
        # A buffered reader could fetch body bytes during header inspection.
        with open(path, "rb", buffering=0) as source:
            yield source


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
            owned = os.fstat(fd)
            with os.fdopen(fd, "wb", closefd=False) as output:
                yield cast(BinaryIO, output)
        finally:
            os.close(fd)
        complete = True
    finally:
        if not complete and owned is not None:
            _discard_unfinished(path, owned)


def seal_output(
    vault: Vault,
    src: BinaryIO,
    dst: str,
    context: Context,
    key_out: Path | None = None,
) -> None:
    """Reserve both named outputs before streaming any plaintext."""
    target = nullcontext(binary_stdout()) if dst == "-" else _exclusive(Path(dst))
    with target as output:
        if key_out is None:
            vault.seal(src, output, context=context)
        else:
            # Close the key first. A late ciphertext error must not remove it.
            with _exclusive(key_out) as key_file:
                receipt = vault.seal(src, output, context=context)
                # Caller custody always returns the raw DEK in the receipt.
                write_key(key_file, cast(bytes, receipt.key))
        output.flush()
