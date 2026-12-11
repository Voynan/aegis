"""Independent checks of the v1 canonical context and its digest."""

from hashlib import sha256

import pytest
from hypothesis import example, given
from hypothesis import strategies as st

from aegis import context as ctx


@pytest.mark.req("US-006.AC5")
@given(canonical=st.binary(max_size=1024))
def test_labelled_digest(canonical):
    assert (
        ctx.context_hash(canonical) == sha256(b"aegis-ctx-v1\x00" + canonical).digest()
    )


def contexts():
    text = st.text(alphabet=st.characters(exclude_categories=("Cs",)), max_size=32)
    values = st.one_of(
        text,
        st.binary(max_size=32),
        st.integers(-(2**63), 2**63 - 1),
        st.booleans(),
        st.none(),
    )
    return st.dictionaries(text, values, max_size=12)


def decode_entries(raw: bytes) -> list[tuple[str, object]]:
    """Read length-prefixed fields without reusing the production codec."""
    pos = 0

    def take(size):
        nonlocal pos
        end = pos + size
        assert end <= len(raw)
        field = raw[pos:end]
        pos = end
        return field

    def read_field():
        return take(int.from_bytes(take(4), "big"))

    entries = []
    while pos < len(raw):
        key = read_field().decode("utf-8")
        tag = take(1)[0]
        payload = read_field()
        if tag == 1:
            value = payload.decode("utf-8")
        elif tag == 2:
            value = payload
        elif tag == 3:
            assert len(payload) == 8
            value = int.from_bytes(payload, "big", signed=True)
        elif tag == 4:
            assert payload in (b"\x00", b"\x01")
            value = bool(payload[0])
        else:
            assert tag == 5
            assert payload == b""
            value = None
        entries.append((key, value))
    assert pos == len(raw)
    return entries


@pytest.mark.req("US-006.AC6")
@given(mapping=contexts())
@example(mapping={"a": True})
def test_typed_round_trip(mapping):
    raw = ctx.canonicalize(mapping)
    assert ctx.canonicalize(dict(reversed(mapping.items()))) == raw
    entries = decode_entries(raw)
    assert [key for key, _ in entries] == sorted(mapping, key=str.encode)
    for key, value in entries:
        assert type(value) is type(mapping[key])
        assert value == mapping[key]
