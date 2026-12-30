"""Round-trip and exception boundaries for the v2 header codec."""

import pytest
from hypothesis import example, given
from hypothesis import strategies as st

from aegis.errors import MalformedHeader, NotAnAegisFile, UnsupportedVersion
from aegis.format import Core, CustodyRecord, Header

BLOCK = st.binary(min_size=32, max_size=32)
KEY_IDS = st.binary(min_size=16, max_size=16).filter(any)


@st.composite
def headers(draw):
    salt, commitment, tag = draw(BLOCK), draw(BLOCK), draw(BLOCK)
    mode = draw(st.integers(0, 2))
    if mode == 0:
        return Header(Core(0, salt, commitment, tag, 0), None)
    capacity = 48 if mode == 1 else draw(st.integers(1, 4078))
    size = capacity if mode == 1 else draw(st.integers(1, capacity))
    payload = draw(st.binary(min_size=size, max_size=size))
    return Header(
        Core(mode, salt, commitment, tag, 18 + capacity),
        CustodyRecord(draw(KEY_IDS), payload),
    )


@st.composite
def header_inputs(draw):
    action = draw(st.sampled_from(("arbitrary", "valid", "cut", "flip", "length")))
    if action == "arbitrary":
        return draw(st.binary(max_size=4201))
    data = bytearray(draw(headers()).to_bytes())
    if action == "cut":
        return bytes(data[: draw(st.integers(0, len(data) - 1))])
    if action == "flip":
        data[draw(st.integers(0, len(data) - 1))] ^= 1 << draw(st.integers(0, 7))
    if action == "length":
        offset = draw(st.sampled_from((103, 121))) if len(data) > 105 else 103
        data[offset : offset + 2] = draw(st.binary(min_size=2, max_size=2))
    return bytes(data)


MIN_EXTERNAL = Header(
    Core(2, bytes(32), bytes(32), bytes(32), 19), CustodyRecord(b"k" * 16, b"x")
)
MAX_EXTERNAL = Header(
    Core(2, bytes(32), bytes(32), bytes(32), 4096),
    CustodyRecord(b"k" * 16, bytes(4078)),
)


@pytest.mark.req("US-005.AC6")
@given(header=headers())
@example(header=MIN_EXTERNAL)
@example(header=MAX_EXTERNAL)
def test_header_round_trip(header):
    assert Header.from_bytes(header.to_bytes()) == header


@pytest.mark.req("US-005.AC6")
@given(data=header_inputs())
@example(data=b"")
@example(data=b"\xff" * 4201)
@example(
    data=b"AEG\x00\x02\x01\x02"
    + bytes(96)
    + b"\x10\x00"
    + b"k" * 16
    + b"\x0f\xee"
    + bytes(4078)
)
def test_parser_outcomes(data):
    try:
        parsed = Header.from_bytes(data)
    except (NotAnAegisFile, UnsupportedVersion, MalformedHeader) as error:
        if type(error) not in (NotAnAegisFile, UnsupportedVersion, MalformedHeader):
            raise
    else:
        assert parsed.to_bytes() == data
