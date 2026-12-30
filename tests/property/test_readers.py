"""Equivalence of push and pull operations on deterministic input."""

from io import BytesIO, RawIOBase

import pytest
from hypothesis import given
from hypothesis import strategies as st

import aegis
from aegis import Vault


@pytest.mark.req("US-012.AC1")
@pytest.mark.parametrize(
    "length", [0, 1, 15, 16, 17, 65535, 65536, 65537, 131071, 131072, 131073]
)
@pytest.mark.parametrize("mode", ["local", "caller", "external"])
def test_sealed_equivalence(length, mode, custody_source, monkeypatch):
    source = custody_source[mode]
    vault = Vault(key=source)
    data = (bytes(range(256)) * 513)[:length]
    raw = BytesIO(data)
    expected = BytesIO()
    draws = iter([bytes(range(32)), b"s" * 32] * 2)
    monkeypatch.setattr(aegis.vault, "urandom", lambda n: next(draws))
    receipt = vault.seal(BytesIO(data), expected, context={})
    if mode == "external":
        # Replay the same provider token on identical input.
        source.records.clear()
    reader = vault.sealed(raw, context={})
    assert isinstance(reader, RawIOBase)
    assert reader.readable()
    assert not reader.seekable()
    assert reader.receipt is None
    assert reader.read(0) == b""
    assert reader.readinto(bytearray()) == 0
    assert reader.read(5) == expected.getvalue()[:5]
    assert raw.tell() == 0
    assert reader.receipt is None
    result = bytearray(expected.getvalue()[:5])
    buf = bytearray(3001)
    while count := reader.readinto(memoryview(buf)[1:]):
        result.extend(buf[1 : count + 1])
        result.extend(reader.read(37))
    assert result == expected.getvalue()
    assert reader.receipt == receipt
    assert reader.read() == b""
    assert reader.receipt == receipt
    reader.close()


@pytest.mark.req("US-012.AC1")
def test_sealed_equivalence_lazy_caller(monkeypatch):
    vault = Vault(key=aegis.CallerHeld())

    def unexpected_draw(n):
        pytest.fail("eager random draw")

    monkeypatch.setattr(aegis.vault, "urandom", unexpected_draw)
    reader = vault.sealed(BytesIO(), context={})
    assert reader is not None
    assert reader.read(0) == b""
    reader.close()
    assert reader.receipt is None


@pytest.mark.req("US-012.AC6")
@pytest.mark.parametrize("mode", ["caller", "local", "external"])
def test_sealed_key(custody_source, mode):
    vault = Vault(key=custody_source[mode])
    reader = vault.sealed(BytesIO(b"data"), context={})
    assert reader.key is None
    assert reader.read(0) == b""
    assert reader.key is None
    head = reader.read(1)
    key = reader.key
    assert reader.receipt is None
    if mode == "caller":
        assert type(key) is bytes
        assert len(key) == 32
    else:
        assert key is None
    blob = head + reader.read()
    assert reader.receipt.key == key == reader.key
    assert vault.unseal_bytes(blob, context={}, key=key) == b"data"
    reader.close()
    assert reader.key == key
    with pytest.raises(AttributeError):
        reader.key = b""


@pytest.mark.req("US-012.AC4")
@given(
    st.lists(
        st.tuples(st.integers(0, 150000), st.integers(0, 140000)),
        min_size=1,
        max_size=10,
    )
)
def test_random_access(ranges):
    plain = bytes(range(256)) * 513
    vault = Vault(key=aegis.BytesKey(bytes(range(32))))
    src = BytesIO(b"embedded" + vault.seal_bytes(plain, context={}))
    src.seek(8)
    with vault.unsealed(src, context={}) as reader:
        assert reader.seekable()
        assert reader.tell() == 0
        for start, length in ranges:
            assert reader.seek(start) == start
            part = plain[start : start + length]
            assert reader.read(length) == part
            assert reader.tell() == start + len(part)
        assert reader.seek(-5, 2) == len(plain) - 5
        assert reader.seek(2, 1) == len(plain) - 3
        assert reader.read() == plain[-3:]
        with pytest.raises(ValueError):  # noqa: PT011 - check type only
            reader.seek(-1)
        with pytest.raises(ValueError):  # noqa: PT011 - check type only
            reader.seek(0, 3)


@pytest.mark.req("US-012.AC4")
@given(st.integers(1, 70000), st.integers(0, 70000), st.integers(0, 140000))
def test_relative_seek_stops_at_zero(size, position, back):
    plain = (bytes(range(256)) * 274)[:size]
    vault = Vault(key=aegis.BytesKey(bytes(range(32))))
    with vault.unsealed(BytesIO(vault.seal_bytes(plain, context={})), context={}) as r:
        for start, whence in ((position, 1), (size, 2)):
            r.seek(position)
            expected = max(0, start - back)
            assert r.seek(-back, whence) == r.tell() == expected
            assert r.read(1) == plain[expected : expected + 1]


@pytest.mark.req("US-012.AC4")
@pytest.mark.parametrize(
    ("offset", "whence", "expected"),
    [(-11, 1, 0), (-10, 1, 0), (-9, 1, 1), (-101, 2, 0)],
)
def test_seek_before_the_start(offset, whence, expected):
    plain = bytes(range(100))
    vault = Vault(key=aegis.BytesKey(bytes(range(32))))
    with vault.unsealed(BytesIO(vault.seal_bytes(plain, context={})), context={}) as r:
        r.seek(10)
        assert r.seek(offset, whence) == r.tell() == expected
        assert r.read(1) == plain[expected : expected + 1]
