"""Aegis: streaming envelope encryption for files at rest."""

import logging

from .errors import (
    AegisError,
    ConfigurationError,
    ContextMismatch,
    FormatError,
    KeyMismatch,
    MalformedHeader,
    NotAnAegisFile,
    TruncatedFile,
    UnknownKek,
    UnsealFailed,
    UnsupportedVersion,
    UsageError,
)
from .info import FileInfo, inspect
from .keys import BytesKey, CallerHeld, EnvKey, FileKey, KeySource
from .readers import Receipt, SealedReader, UnsealedReader
from .vault import RotationResult, Vault

__all__ = [
    "AegisError",
    "BytesKey",
    "CallerHeld",
    "ConfigurationError",
    "ContextMismatch",
    "EnvKey",
    "FileInfo",
    "FileKey",
    "FormatError",
    "KeyMismatch",
    "KeySource",
    "MalformedHeader",
    "NotAnAegisFile",
    "Receipt",
    "RotationResult",
    "SealedReader",
    "TruncatedFile",
    "UnknownKek",
    "UnsealFailed",
    "UnsealedReader",
    "UnsupportedVersion",
    "UsageError",
    "Vault",
    "inspect",
]

logging.getLogger(__name__).addHandler(logging.NullHandler())

# Keep the lazy version visible to static type checkers.
TYPE_CHECKING = False
if TYPE_CHECKING:
    __version__: str
else:

    def __getattr__(name: str) -> str:
        """Resolve ``__version__`` on first access, so ``import aegis`` stays cheap.

        Hidden from type checkers, which would otherwise accept any name as a ``str``.

        Raises:
            AttributeError: for any other name.
        """
        if name == "__version__":
            import importlib.metadata  # deferred on purpose: stack.md § 3.3

            return importlib.metadata.version("aegis-voynan")
        raise AttributeError(f"module 'aegis' has no attribute {name!r}")
