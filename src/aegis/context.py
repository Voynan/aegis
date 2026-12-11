"""Canonical v1 context encoding and its labelled digest."""

from collections.abc import Mapping
from hashlib import sha256

from .errors import UsageError
from .format import L_CTX


def _length(size: int, *, field: str) -> bytes:
    if not 0 <= size < 2**32:
        raise UsageError(field=field, reason="length")
    return size.to_bytes(4, "big")


def _utf8(text: str, *, field: str) -> bytes:
    try:
        return text.encode("utf-8")
    except UnicodeEncodeError:
        raise UsageError(field=field, reason="utf8") from None


def _type_error(value: object, field: str) -> UsageError:
    cls = type(value)
    hint = None
    if field != "context" and issubclass(cls, str):
        hint = "str(v)"
    elif field == "value" and issubclass(cls, int):
        hint = "int(v)"
    elif field == "value" and issubclass(cls, (bytes, bytearray, memoryview)):
        hint = "bytes(v)"
    # A metaclass can override __name__ with the rejected value itself.
    type_name = type.__dict__["__name__"].__get__(cls)
    return UsageError(field=field, reason="type", type_name=type_name, hint=hint)


def _encode_value(value: object) -> tuple[int, bytes]:
    if type(value) is str:
        return 1, _utf8(value, field="value")
    if type(value) is bytes:
        return 2, value
    if type(value) is bool:
        return 4, b"\x01" if value else b"\x00"
    if type(value) is int:
        if not -(2**63) <= value < 2**63:
            raise UsageError(field="value", reason="range")
        return 3, value.to_bytes(8, "big", signed=True)
    if value is None:
        return 5, b""
    raise _type_error(value, "value")


def canonicalize(context: object) -> bytes:
    """Return the type-tagged v1 encoding of a context mapping."""
    if not isinstance(context, Mapping):
        raise _type_error(context, "context")
    entries = []
    for key, value in context.items():
        if type(key) is not str:
            raise _type_error(key, "key")
        key_bytes = _utf8(key, field="key")
        tag, encoded = _encode_value(value)
        entries.append((key_bytes, tag, encoded))

    entries.sort(key=lambda entry: entry[0])
    output = bytearray()
    for name, tag, data in entries:
        output.extend(_length(len(name), field="key"))
        output.extend(name)
        output.append(tag)
        output.extend(_length(len(data), field="value"))
        output.extend(data)
    return bytes(output)


def context_hash(canonical: bytes) -> bytes:
    """Hash the context bytes with the v1 domain separator."""
    digest = sha256(L_CTX)
    digest.update(canonical)
    return digest.digest()
