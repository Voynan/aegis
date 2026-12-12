from io import BytesIO

import pytest
from hypothesis import given
from hypothesis import strategies as st

from aegis import stream

ARGS = bytes(range(32)), bytes(range(7)), bytes(range(64))
BOUNDARIES = (0, 1, 15, 16, 17, 65535, 65536, 65537, 131071, 131072, 131073)


def check_roundtrip(data, sizes, write_size, reader, sink):
    expected = b"".join(stream.iter_encrypt(*ARGS, BytesIO(data)))
    encrypted = sink(write_size)
    stream.encrypt(*ARGS, reader(data, sizes), encrypted)
    assert bytes(encrypted.data) == expected
    decrypted = sink(write_size)
    stream.decrypt(*ARGS, reader(expected, sizes), decrypted)
    assert bytes(decrypted.data) == data


@pytest.mark.req("US-008.AC5")
@pytest.mark.parametrize("size", BOUNDARIES)
def test_stream_boundary(size, fragmented_reader, partial_sink):
    data = (bytes(range(256)) * ((size + 255) // 256))[:size]
    check_roundtrip(data, [1, 127, 8192], 97, fragmented_reader, partial_sink)


@pytest.mark.req("US-008.AC5")
@given(
    st.binary(max_size=200_000),
    st.lists(st.integers(1, 70000), min_size=1, max_size=8),
    st.integers(1, 70000),
)
def test_stream_roundtrip(fragmented_reader, partial_sink, data, reads, write_size):
    check_roundtrip(data, reads, write_size, fragmented_reader, partial_sink)


@pytest.mark.req("US-008.AC5")
def test_one_byte_io(fragmented_reader, partial_sink):
    check_roundtrip(b"abcdef", [1], 1, fragmented_reader, partial_sink)
