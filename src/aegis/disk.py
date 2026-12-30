"""Path checks and durable writes."""

import errno
import os
import sys
from pathlib import Path

from .errors import UsageError

_UNSUPPORTED = (errno.ENOTSUP, errno.EINVAL, errno.ENOTTY)


def require_file(path: str | os.PathLike[str]) -> Path:
    """Reject directory syntax before Path can discard a final slash or dot."""
    if os.path.basename(os.fspath(path)) in ("", ".", ".."):
        raise UsageError(field="path", reason="file_required")
    return Path(path)


def sync(fd: int) -> None:
    """Send written data to the medium, and on macOS past the drive's cache."""
    if sys.platform == "darwin":
        import fcntl

        try:
            fcntl.fcntl(fd, fcntl.F_FULLFSYNC)
            return
        except OSError as error:
            # Some volumes lack the command. Any other error is a real one.
            if error.errno not in _UNSUPPORTED:
                raise
    os.fsync(fd)


def sync_directory(path: Path) -> None:
    """Make a new or renamed entry durable where directories can be synced."""
    if os.name != "posix":
        return
    directory = os.open(path, os.O_RDONLY)
    try:
        sync(directory)
    finally:
        os.close(directory)
