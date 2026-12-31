"""Command-line adapter for the public Aegis API."""

from aegis import (
    AegisError,
    ConfigurationError,
    FormatError,
    UnknownKek,
    UnsealFailed,
    UsageError,
)


def _exit_code(error: AegisError | OSError) -> int:
    if isinstance(error, UnsealFailed):
        return 7  # Python itself exits with 1 when a program crashes.
    if isinstance(error, UsageError):
        # The CLI owns the sink. An invalid count is an output failure here.
        if error.field == "dst" and error.reason == "invalid_write":
            return 6
        return 2
    if isinstance(error, FormatError):
        return 3
    if isinstance(error, UnknownKek):
        return 4
    if isinstance(error, ConfigurationError):
        return 5
    if isinstance(error, OSError):
        return 6
    raise error
