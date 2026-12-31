"""Key custody configuration."""

from __future__ import annotations

import binascii
import os
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Protocol, TypeVar, cast

from .envelope import Secret, kek_id, redact
from .errors import ConfigurationError, UnknownKek, UsageError

_T = TypeVar("_T")


def only_source(value: _T) -> _T:
    """Empty what cannot be a key source. It may be a key, or hold one (ADR-0080)."""
    if isinstance(value, (_LocalKeys, CallerHeld)) or hasattr(value, "key_id"):
        return value
    return cast(_T, Secret())


class _Name:
    """A variable name or path. It may be a misplaced key, so reports cannot read it."""

    __slots__ = ("_open",)
    _open: Callable[[], str]

    def __init__(self, text: str) -> None:
        self._open = lambda: text

    def __fspath__(self) -> str:
        return self._open()

    def __repr__(self) -> str:
        return "<redacted>"


def _name(value: object) -> _Name:
    """Any other type becomes empty, which names no variable and no file."""
    if isinstance(value, os.PathLike):
        value = os.fspath(value)
    return _Name(value if isinstance(value, str) else "")


def _is_weak(key: Secret) -> bool:
    printable = all(32 <= value <= 126 for value in bytes(key))
    return printable or len(set(bytes(key))) < 16


@dataclass(frozen=True, repr=False)
class _LocalKeys:
    _primary: Secret
    _by_id: Mapping[bytes, Secret]

    def __init__(self, keys: Sequence[Secret]) -> None:
        for key in keys:
            if len(key) != 32:
                raise ConfigurationError(field="key", reason="length")
            if _is_weak(key):
                raise ConfigurationError(field="key", reason="entropy")
        by_id = {kek_id(key): key for key in keys}
        if len(by_id) != len(keys):
            raise ConfigurationError(field="key", reason="duplicate")
        object.__setattr__(self, "_primary", keys[0])
        object.__setattr__(self, "_by_id", MappingProxyType(by_id))

    @property
    def _key_ids(self) -> tuple[bytes, ...]:
        return tuple(self._by_id)

    def _lookup(self, key_id: bytes) -> Secret:
        try:
            return self._by_id[key_id]
        except KeyError:
            raise UnknownKek(
                file_key_id=key_id, available_key_ids=self._key_ids, file_custody=1
            ) from None

    def __repr__(self) -> str:
        return f"{type(self).__name__}(key=<redacted 32 bytes>)"


class BytesKey(_LocalKeys):
    """Load wrapping keys from raw 32-byte values.

    Raises:
        ConfigurationError: A key is invalid, weak or duplicated.
    """

    def __init__(self, primary: bytes, previous: Sequence[bytes] = ()) -> None:
        # Emptied one by one: no later error finds a key in these variables (ADR-0080).
        primary, keys = b"", [redact(primary)]
        previous, keys = (), [*keys, *map(redact, previous)]
        super().__init__(keys)

    @classmethod
    def from_sources(
        cls,
        primary: EnvKey | FileKey | BytesKey,
        previous: Sequence[EnvKey | FileKey | BytesKey] = (),
    ) -> BytesKey:
        """Combine loaded local key rings, keeping the first source's primary.

        Raises:
            ConfigurationError: A key occurs in more than one ring.
        """
        primary = only_source(primary)
        previous = [*map(only_source, previous)]
        keys = [key for ring in (primary, *previous) for key in ring._by_id.values()]
        return cls(bytes(keys[0]), previous=[*map(bytes, keys[1:])])


def _decode(encoded: Secret) -> Secret:
    # The functions of base64 are written in Python, so their frames would show a key.
    try:
        raw = Secret(binascii.a2b_base64(bytes(encoded)))
    except binascii.Error:
        raise ConfigurationError(field="key", reason="encoding") from None
    # Decoding skips characters outside the alphabet. This refuses all of them.
    if Secret(binascii.b2a_base64(bytes(raw), newline=False)) != encoded:
        raise ConfigurationError(field="key", reason="encoding")
    return raw


def _env_key(name: _Name) -> Secret:
    encoded = None
    with suppress(KeyError, UnicodeEncodeError):
        # An error for the value would carry its text. _decode refuses the "?" instead.
        encoded = Secret(os.environ[os.fspath(name)].encode("ascii", "replace"))
    # Both errors carry the name, so neither may become the context of this error.
    if encoded is None:
        raise ConfigurationError(field="key", reason="missing")
    return _decode(encoded)


class EnvKey(_LocalKeys):
    """Load wrapping keys once from strict base64 environment variables.

    Raises:
        ConfigurationError: A key is missing, invalid, weak or duplicated.
    """

    def __init__(self, primary: str, previous: Sequence[str] = ()) -> None:
        primary, names = "", [_name(primary)]
        previous, names = (), [*names, *map(_name, previous)]
        super().__init__([*map(_env_key, names)])


def _file_key(path: _Name) -> Secret:
    encoded = None
    # A path with a null character or without an encoding raises ValueError.
    with suppress(OSError, ValueError), Path(path).open("rb") as source:
        # 44 base64 characters, optional CRLF, and one byte to detect excess.
        encoded = Secret(source.read(47))
    # These errors carry the path, so none may become the context of this error.
    if encoded is None:
        raise ConfigurationError(field="key", reason="unreadable")
    ending = b"\r\n" if bytes(encoded).endswith(b"\r\n") else b"\n"
    return _decode(Secret(bytes(encoded).removesuffix(ending)))


class FileKey(_LocalKeys):
    """Load wrapping keys once from strict base64 key files.

    Raises:
        ConfigurationError: Unreadable file, invalid key or duplicate key.
    """

    def __init__(
        self,
        primary: str | os.PathLike[str],
        previous: Sequence[str | os.PathLike[str]] = (),
    ) -> None:
        primary, paths = "", [_name(primary)]
        previous, paths = (), [*paths, *map(_name, previous)]
        super().__init__([*map(_file_key, paths)])


@dataclass(frozen=True)
class CallerHeld:
    """Return each file's data key to the sealing caller."""

    @staticmethod
    def read_key(path: str | os.PathLike[str]) -> bytes:
        """Read the exact bytes of a caller-held data key.

        Raises:
            UsageError: The file does not contain exactly 32 bytes.
            OSError: The file could not be read.
        """
        with Path(path).open("rb") as source:
            key = Secret(source.read(33))
        if len(key) != 32:
            raise UsageError(field="key", reason="caller_key_required")
        return bytes(key)


class KeySource(Protocol):
    """External custody over opaque wrapped keys and v2 associated data."""

    key_id: bytes
    capacity: int

    def wrap(self, dek: bytes, aad: bytes) -> tuple[bytes, bytes]:
        """Protect a DEK for this header and return (key ID used, payload)."""
        ...

    def unwrap(self, key_id: bytes, payload: bytes, aad: bytes) -> bytes:
        """Recover a DEK or raise UnknownKek or KeyMismatch."""
        ...
