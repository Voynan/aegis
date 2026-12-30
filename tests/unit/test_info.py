"""v2 header I/O and unauthenticated size geometry."""

from io import BytesIO

import pytest

from aegis import errors, info
from aegis import format as fmt


def header(mode=0):
    length = (0, 66, 26)[mode]
    record = (
        None
        if not mode
        else fmt.CustodyRecord(b"K" * 16, bytes(48 if mode == 1 else 2))
    )
    return fmt.Header(fmt.Core(mode, bytes(32), bytes(32), bytes(32), length), record)


@pytest.mark.req("US-010.AC1")
@pytest.mark.parametrize("mode", [0, 1, 2])
def test_staged_header(mode, fragmented_reader):
    expected = header(mode)
    data = expected.to_bytes()
    src = fragmented_reader(data + b"body", [1, 2])
    assert info._read_header(src) == expected
    assert src.position == len(data)


@pytest.mark.req("US-010.AC1", "US-005.AC2")
@pytest.mark.parametrize(
    ("data", "error", "consumed"),
    [
        (b"", errors.NotAnAegisFile, 0),
        (b"wrong", errors.NotAnAegisFile, 1),
        (b"AE", errors.MalformedHeader, 2),
        (b"AEG\0\3test", errors.UnsupportedVersion, 5),
        (b"AEG\0\2\2x", errors.UnsupportedVersion, 6),
        (header().to_bytes()[:60], errors.MalformedHeader, 60),
        (header().to_bytes()[:103] + b"\xff\xffmore", errors.MalformedHeader, 105),
        (header(1).to_bytes()[:-1], errors.MalformedHeader, 170),
        (header(2).to_bytes()[:-1] + b"\1", errors.MalformedHeader, 131),
    ],
)
def test_staged_header_errors(data, error, consumed, fragmented_reader):
    src = fragmented_reader(data, [1])
    with pytest.raises(error):
        info._read_header(src)
    assert src.position == consumed


@pytest.mark.req("US-010.AC1")
@pytest.mark.parametrize("bad", [None, "x", b"overlong"])
def test_staged_header_stream_shape(bad):
    class Bad:
        def read(self, size):
            return bad

    with pytest.raises(errors.UsageError):
        info._read_header(Bad())


@pytest.mark.req("US-010.AC2")
@pytest.mark.parametrize(
    ("length", "counts"),
    [
        (0, None),
        (1, None),
        (15, None),
        (16, (1, 0)),
        (17, (1, 1)),
        (65552, (1, 65536)),
        (65553, None),
        (65567, None),
        (65568, None),
        (65569, (2, 65537)),
    ],
)
@pytest.mark.parametrize("mode", [0, 1, 2])
def test_info_geometry(mode, length, counts):
    from dataclasses import FrozenInstanceError

    raw = header(mode).to_bytes()
    result = info.inspect(BytesIO(raw + bytes(length)))
    assert result is not None
    assert (result.version, result.suite, result.custody) == (2, 1, mode)
    assert result.key_id == (b"K" * 16 if mode else None)
    assert (result.header_size, result.container_size) == (len(raw), len(raw) + length)
    assert result.size_consistent == (counts is not None)
    assert (result.chunks, result.plaintext_size) == (counts or (None, None))
    with pytest.raises(FrozenInstanceError):
        result.chunks = 0


@pytest.mark.req("US-010.AC2")
def test_info_geometry_limit():
    assert getattr(info, "_size_fields", None) is not None
    assert info._size_fields(65552 * 2**32) == (2**32, 65536 * 2**32)
    assert info._size_fields(65552 * 2**32 + 17) == (None, None)
