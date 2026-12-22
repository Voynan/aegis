"""Key custody configuration."""

from __future__ import annotations

import base64
import binascii
import os
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Protocol

from .envelope import kek_id
from .errors import ConfigurationError, UnknownKek, UsageError


@dataclass(frozen=True, repr=False)
class _LocalKeys:
    _primary: bytes
    _by_id: Mapping[bytes, bytes]

    def __init__(self, keys: Sequence[bytes]) -> None:
        for key in keys:
            if type(key) is not bytes or len(key) != 32:
                raise ConfigurationError(field="key", reason="length")
            if all(32 <= value <= 126 for value in key) or len(set(key)) < 16:
                raise ConfigurationError(field="key", reason="entropy")
        if len(set(keys)) != len(keys):
            raise ConfigurationError(field="key", reason="duplicate")
        object.__setattr__(self, "_primary", keys[0])
        object.__setattr__(
            self, "_by_id", MappingProxyType({kek_id(k): k for k in keys})
        )

    @property
    def _key_ids(self) -> tuple[bytes, ...]:
        return tuple(self._by_id)

    def _lookup(self, key_id: bytes) -> bytes:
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
        super().__init__((primary, *previous))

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
        keys = [key for ring in (primary, *previous) for key in ring._by_id.values()]
        return cls(keys[0], previous=keys[1:])


def _decode(encoded: bytes) -> bytes:
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError):
        raise ConfigurationError(field="key", reason="encoding") from None
    if base64.b64encode(raw) != encoded:
        raise ConfigurationError(field="key", reason="encoding")
    return raw


def _env_key(name: str) -> bytes:
    try:
        encoded = os.environ[name].encode("ascii")
    except KeyError:
        raise ConfigurationError(field="key", reason="missing") from None
    except UnicodeEncodeError:
        raise ConfigurationError(field="key", reason="encoding") from None
    return _decode(encoded)


class EnvKey(_LocalKeys):
    """Load wrapping keys once from strict base64 environment variables.

    Raises:
        ConfigurationError: A key is missing, invalid, weak or duplicated.
    """

    def __init__(self, primary: str, previous: Sequence[str] = ()) -> None:
        super().__init__([_env_key(name) for name in (primary, *previous)])


def _file_key(path: str | os.PathLike[str]) -> bytes:
    try:
        with Path(path).open("rb") as source:
            # 44 base64 characters, optional CRLF, and one byte to detect excess.
            encoded = source.read(47)
    except OSError:
        raise ConfigurationError(field="key", reason="unreadable") from None
    encoded = encoded[:-2] if encoded.endswith(b"\r\n") else encoded.removesuffix(b"\n")
    return _decode(encoded)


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
        super().__init__([_file_key(path) for path in (primary, *previous)])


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
            key = source.read(33)
        if len(key) != 32:
            raise UsageError(field="key", reason="caller_key_required")
        return key


class KeySource(Protocol):
    """External custody over opaque wrapped keys and v1 associated data."""

    key_id: bytes
    capacity: int

    def wrap(self, dek: bytes, aad: bytes) -> bytes:
        """Protect a library-generated DEK for this header."""
        ...

    def unwrap(self, key_id: bytes, payload: bytes, aad: bytes) -> bytes:
        """Recover a DEK or raise UnknownKek or KeyMismatch."""
        ...
