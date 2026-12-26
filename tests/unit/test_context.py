"""Context byte encodings and caller diagnostics."""

from datetime import UTC, datetime
from decimal import Decimal
from enum import Enum, IntEnum, IntFlag, StrEnum
from types import MappingProxyType

import pytest

from aegis import context as ctx
from aegis.errors import UsageError


@pytest.mark.req("US-006.AC1")
@pytest.mark.parametrize("field", ["key", "value"])
@pytest.mark.parametrize(
    ("size", "expected_hex"),
    [
        (0, "00000000"),
        (1, "00000001"),
        (256, "00000100"),
        (2**32 - 1, "ffffffff"),
    ],
)
def test_length(field, size, expected_hex):
    assert ctx._length(size, field=field) == bytes.fromhex(expected_hex)


@pytest.mark.req("US-006.AC1")
@pytest.mark.parametrize("field", ["key", "value"])
def test_length_overflow(field):
    with pytest.raises(UsageError) as caught:
        ctx._length(2**32, field=field)
    assert (caught.value.field, caught.value.reason) == (field, "length")


@pytest.mark.req("US-006.AC1")
@pytest.mark.parametrize(("field", "oversized"), [("key", b"a"), ("value", b"bc")])
def test_canonical_length_overflow(monkeypatch, field, oversized):
    # Exercise the caller's field selection without a 4 GiB allocation.
    def encoded_length(data):
        return 2**32 if data == oversized else len(data)

    monkeypatch.setattr(ctx, "len", encoded_length, raising=False)
    with pytest.raises(UsageError) as caught:
        ctx.canonicalize({"a": b"bc"})
    assert (caught.value.field, caught.value.reason) == (field, "length")


@pytest.mark.req("US-006.AC2")
@pytest.mark.parametrize(
    ("mapping", "expected_hex"),
    [
        ({}, ""),
        ({"": None}, "000000000500000000"),
        ({"é": "🙂"}, "00000002c3a90100000004f09f9982"),
        ({"a": ""}, "0000000161 0100000000"),
        ({"a": "1"}, "0000000161 010000000131"),
        ({"a": b""}, "0000000161 0200000000"),
        ({"a": b"\x00\xff"}, "0000000161 020000000200ff"),
        ({"a": 1}, "0000000161 03000000080000000000000001"),
        ({"a": -1}, "0000000161 0300000008ffffffffffffffff"),
        ({"a": -(2**63)}, "0000000161 03000000088000000000000000"),
        ({"a": 2**63 - 1}, "0000000161 03000000087fffffffffffffff"),
        ({"a": False}, "0000000161 040000000100"),
        ({"a": True}, "0000000161 040000000101"),
        ({"a": None}, "0000000161 0500000000"),
    ],
)
def test_literal_encoding(mapping, expected_hex):
    assert ctx.canonicalize(mapping) == bytes.fromhex(expected_hex)


@pytest.mark.req("US-006.AC2")
@pytest.mark.parametrize("number", [-(2**63) - 1, 2**63])
def test_integer_out_of_range(number):
    with pytest.raises(UsageError) as caught:
        ctx.canonicalize({"a": number})
    assert (caught.value.field, caught.value.reason) == ("value", "range")


class UnsafeText(str):
    def encode(self, *args, **kwargs):
        raise AssertionError("Called a rejected encoder")

    def __repr__(self):
        raise AssertionError("Tried to render rejected data")


class CustomInt(int):
    pass


class CustomBytes(bytes):
    pass


class Number(IntEnum):
    ONE = 1


class Flag(IntFlag):
    ONE = 1


class Text(StrEnum):
    ONE = "one"


class Choice(Enum):
    ONE = 1


@pytest.mark.req("US-006.AC3")
@pytest.mark.parametrize(
    ("mapping", "field", "reason", "type_name", "hint"),
    [
        *(
            (outer, "context", "type", type(outer).__name__, None)
            for outer in (None, [("x", 1)], "s", b"x", 1)
        ),
        *(
            ({"s": 0, key: 1}, "key", "type", type(key).__name__, None)
            for key in (1, b"x", None)
        ),
        *(
            ({key: 1}, "key", "type", type(key).__name__, "str(v)")
            for key in (UnsafeText("x"), Text.ONE)
        ),
        *(
            ({"a": v}, "value", "type", type(v).__name__, hint)
            for values, hint in (
                ((UnsafeText("x"), Text.ONE), "str(v)"),
                ((CustomInt(1), Number.ONE, Flag.ONE), "int(v)"),
                ((CustomBytes(b"a"), bytearray(), memoryview(b"a")), "bytes(v)"),
                (
                    (
                        1.0,
                        {},
                        [],
                        (),
                        set(),
                        Decimal(1),
                        datetime(2020, 1, 1, tzinfo=UTC),
                        Choice.ONE,
                    ),
                    None,
                ),
            )
            for v in values
        ),
        *(({text: 1}, "key", "utf8", None, None) for text in ("\ud800", "\udfff")),
        *(({"a": text}, "value", "utf8", None, None) for text in ("\ud800", "\udfff")),
    ],
    ids=lambda v: "mapping" if isinstance(v, dict) else None,
)
def test_invalid_context(mapping, field, reason, type_name, hint):
    with pytest.raises(UsageError) as caught:
        ctx.canonicalize(mapping)
    error = caught.value
    assert (error.field, error.reason) == (field, reason)
    assert (error.type_name, error.hint) == (type_name, hint)


@pytest.mark.req("US-006.AC3")
def test_rejected_text_stays_private():
    with pytest.raises(UsageError) as caught:
        ctx.canonicalize({"private-key": "private-value\ud800"})
    for text in (str(caught.value), repr(caught.value)):
        assert "private-key" not in text
        assert "private-value" not in text


@pytest.mark.req("US-006.AC4")
def test_utf8_key_order():
    source = {"\U0001f600": None, "\uff5e": None}
    before = list(source.items())
    assert ctx.canonicalize(MappingProxyType(source)) == bytes.fromhex(
        "00000003efbd9e0500000000 00000004f09f98800500000000"
    )
    assert list(source.items()) == before


@pytest.mark.req("US-006.AC4")
@pytest.mark.parametrize(
    ("left", "right"),
    [
        ({"a": 1}, {"a": True}),
        ({"a": "1"}, {"a": 1}),
        ({"a": "1"}, {"a": b"1"}),
        ({"é": 1}, {"e\u0301": 1}),
        ({"a|b": "c"}, {"a": "b|c"}),
    ],
)
def test_distinct_bindings(left, right):
    assert ctx.canonicalize(left) != ctx.canonicalize(right)


@pytest.mark.req("US-006.AC5")
@pytest.mark.parametrize(
    ("canonical_hex", "expected_hex"),
    [
        ("", "742832077924da00f77ca662e4726bfbfa286e506f33817e64fd35de13304130"),
        (
            "0000000161040000000101",
            "cfd1cab31f83d297b5b57f1a755282a71bb02d63bf9b299de494e1b7a0ae344c",
        ),
    ],
)
def test_context_digest(canonical_hex, expected_hex):
    assert ctx.context_hash(bytes.fromhex(canonical_hex)) == bytes.fromhex(expected_hex)


@pytest.mark.req("US-006.AC3")
def test_type_diagnostic_ignores_metaclass_name_override():
    class MisleadingName(type):
        @property
        def __name__(cls):
            return cls.rejected

    class Rejected(str, metaclass=MisleadingName):
        pass

    Rejected.rejected = Rejected("synthetic-marker")
    with pytest.raises(UsageError) as caught:
        ctx.canonicalize({"a": Rejected.rejected})
    assert caught.value.type_name == "Rejected"
    for text in (str(caught.value), repr(caught.value)):
        assert "synthetic-marker" not in text
