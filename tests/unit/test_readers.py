"""Pull reader trust boundaries and final-block validation."""

from io import BytesIO, UnsupportedOperation
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

import aegis
from aegis import (
    BytesKey,
    ContextMismatch,
    KeyMismatch,
    UnsealFailed,
    UsageError,
    Vault,
)

VAULT = Vault(key=BytesKey(bytes(range(32))))


class Pipe(BytesIO):
    def seekable(self):
        return False

    def seek(self, *args):
        raise AssertionError("pipe seek")


@pytest.mark.req("US-012.AC2")
def test_pipe_reader(fragmented_reader):
    data = b"z" * 65537
    blob = VAULT.seal_bytes(data, context={})
    src = fragmented_reader(blob, [7, 113])
    reader = VAULT.unsealed(src, context={})
    assert reader is not None
    assert src.position == 171
    assert not reader.seekable()
    assert reader.size is None
    with pytest.raises(UnsupportedOperation):
        reader.seek(0)
    buffer = bytearray(65536)
    assert reader.readinto(buffer) == 65536
    assert buffer + reader.read() == data
    assert reader.read(1) == b""
    damaged = Pipe(blob[:-1] + bytes([blob[-1] ^ 1]))
    reader = VAULT.unsealed(damaged, context={})
    assert reader.read(65536) == data[:-1]
    with pytest.raises(UnsealFailed):
        reader.read(1)


@pytest.mark.req("US-012.AC2", "US-010.AC3")
@pytest.mark.parametrize("value", [False, True, None, "no"])
def test_seekable_that_is_not_a_method(value):
    # Only read() is required, so an attribute that cannot be called means a pipe.
    data = b"z" * 65537
    src = Pipe(VAULT.seal_bytes(data, context={}))
    src.seekable = value
    info = aegis.inspect(src)
    assert (info.plaintext_size, info.size_consistent) == (65537, True)
    src = Pipe(src.getvalue())
    src.seekable = value
    with VAULT.unsealed(src, context={}) as reader:
        assert reader.size is None
        assert reader.read() == data


@pytest.mark.req("US-012.AC2", "US-010.AC3")
@pytest.mark.parametrize("use", ["inspect", "unsealed"])
def test_seekable_that_fails(use):
    src = BytesIO(VAULT.seal_bytes(b"data", context={}))
    src.close()

    class Closed(BytesIO):
        def seekable(self):
            return src.seekable()

    closed = Closed(VAULT.seal_bytes(b"data", context={}))
    with pytest.raises(ValueError, match="closed file"):
        aegis.inspect(closed) if use == "inspect" else VAULT.unsealed(
            closed, context={}
        )


@pytest.mark.req("US-012.AC2")
def test_pipe_reader_validates_at_open():
    blob = VAULT.seal_bytes(b"input", context={})
    src = Pipe(blob)
    with pytest.raises(UsageError):
        VAULT.unsealed(src, context={"invalid": 0.5})
    assert src.tell() == 0
    src = Pipe(blob[:170] + bytes([blob[170] ^ 1]) + blob[171:])
    with pytest.raises(KeyMismatch):
        VAULT.unsealed(src, context={})
    assert src.tell() == 171


@pytest.mark.req("US-012.AC3")
@pytest.mark.parametrize("size", [0, 1, 65536, 131072])
def test_seekable_open(size):
    blob = VAULT.seal_bytes(bytes(size), context={})
    with VAULT.unsealed(BytesIO(blob), context={}) as reader:
        assert reader.size == size
    with pytest.raises(ContextMismatch):
        VAULT.unsealed(BytesIO(blob), context={"wrong": True})
    with pytest.raises(UnsealFailed) as exc:
        VAULT.unsealed(BytesIO(blob[:-1] + bytes([blob[-1] ^ 1])), context={})
    assert type(exc.value) is UnsealFailed


@pytest.mark.req("US-012.AC3")
def test_seekable_open_truncation():
    from aegis import TruncatedFile

    blob = VAULT.seal_bytes(bytes(65537), context={})
    for bad in [blob[:171], blob[:172], blob[:186], blob[:-17]]:
        with pytest.raises(TruncatedFile):
            VAULT.unsealed(BytesIO(bad), context={})


@pytest.mark.req("US-012.AC3")
@pytest.mark.parametrize("left", [171 + 65552, 171 + 2 * 65552, -100])
def test_source_that_shrinks(left):
    from aegis import TruncatedFile

    data = bytes(2 * 65536 + 1000)
    src = BytesIO(VAULT.seal_bytes(data, context={}))
    with VAULT.unsealed(src, context={}) as reader:
        assert reader.size == len(data)
        src.truncate(left % len(src.getbuffer()))
        assert reader.read(65536) == data[:65536]
        with pytest.raises(TruncatedFile):
            reader.read()
        with pytest.raises(ValueError):  # noqa: PT011 - unusable stream
            reader.read(1)


@pytest.mark.req("US-012.AC3")
@pytest.mark.parametrize("tail", [1, 5, 15])
def test_short_tail_diagnosis(tail):
    from aegis import TruncatedFile

    full = VAULT.seal_bytes(bytes(2 * 65536), context={})
    longer = VAULT.seal_bytes(bytes(2 * 65536 + 1), context={})
    cut = longer[: 171 + 2 * 65552 + tail]
    damaged = bytearray(cut)
    damaged[171 + 2 * 65552 - 1] ^= 1
    for data, error in [
        (full[: 171 + tail], TruncatedFile),
        (cut, TruncatedFile),
        (full + bytes(tail), UnsealFailed),
        (damaged, UnsealFailed),
    ]:
        with (
            VAULT.unsealed(Pipe(data), context={}) as reader,
            pytest.raises(error) as failure,
        ):
            reader.read()
        assert type(failure.value) is error
        with pytest.raises(error) as failure:
            VAULT.unsealed(BytesIO(data), context={})
        assert type(failure.value) is error


@pytest.mark.req("US-012.AC3")
def test_seekable_open_limit_and_empty_final():
    from aegis import stream

    class Oversized(BytesIO):
        tail = 16

        def seek(self, offset, whence=0):
            if whence == 2:
                return 171 + 65552 * 2**32 + self.tail
            if offset >= 171:
                pytest.fail("Oversized input must fail before reading body blocks")
            return super().seek(offset, whence)

    blob = VAULT.seal_bytes(bytes(65537), context={})
    for tail in (5, 16):
        source = Oversized(blob)
        source.tail = tail
        with pytest.raises(UnsealFailed) as exc:
            VAULT.unsealed(source, context={})
        assert type(exc.value) is UnsealFailed
    key, *rest = VAULT._open_body(BytesIO(blob), context={}, key=None)
    tag = stream.encrypt_chunk(stream.body_cipher(key), *rest, b"", index=1, last=True)
    with pytest.raises(UnsealFailed) as exc:
        VAULT.unsealed(BytesIO(blob[:-17] + tag), context={})
    assert type(exc.value) is UnsealFailed


@pytest.mark.req("US-012.AC5")
@pytest.mark.parametrize("mode", ["seal", "pipe", "seek"])
@pytest.mark.parametrize(
    "exit_kind", ["close", "exhaust", "abandon", "dispose", "context"]
)
def test_reader_lifetime(mode, exit_kind):
    data = bytes(65538)
    if mode == "seal":
        src = BytesIO(data)
        reader = VAULT.sealed(src, context={})
    else:
        src = (Pipe if mode == "pipe" else BytesIO)(VAULT.seal_bytes(data, context={}))
        reader = VAULT.unsealed(src, context={})
    assert not hasattr(reader, "name")
    if exit_kind == "close":
        reader.close()
        reader.close()
    elif exit_kind == "context":
        with reader:
            reader.read(1)
    else:
        assert hasattr(reader, "chunks")
        chunks = reader.chunks(257)
        first = next(chunks)
        assert len(first) == 257
        if exit_kind == "exhaust":
            value = first + b"".join(chunks)
            assert (
                VAULT.unseal_bytes(value, context={}) if mode == "seal" else value
            ) == data
        elif exit_kind == "abandon":
            chunks.close()
        else:
            del chunks
    assert reader.closed
    assert src.closed
    with pytest.raises(ValueError):  # noqa: PT011 - check type only
        reader.read(1)


@pytest.mark.req("US-012.AC5")
def test_reader_lifetime_chunk_failure():
    src = Pipe(VAULT.seal_bytes(b"data", context={})[:-1])
    reader = VAULT.unsealed(src, context={})
    assert hasattr(reader, "chunks")
    with pytest.raises(UnsealFailed):
        list(reader.chunks())
    assert reader.closed
    assert src.closed
    with VAULT.sealed(BytesIO(bytes(131072)), context={}) as reader:
        with pytest.raises(ValueError):  # noqa: PT011 - check type only
            next(reader.chunks(0))
        assert max(map(len, reader.chunks(100000))) == 65536


@pytest.mark.req("US-012.AC2")
def test_failed_read_cannot_be_retried_as_eof():
    blob = VAULT.seal_bytes(b"content", context={})
    damaged = blob[:-1] + bytes([blob[-1] ^ 1])
    with VAULT.unsealed(Pipe(damaged), context={}) as reader:
        with pytest.raises(UnsealFailed):
            reader.read()
        with pytest.raises(ValueError):  # noqa: PT011 - unusable stream
            reader.read(1)


@pytest.mark.req("US-012.AC1", "US-012.AC3")
def test_reader_metadata_is_read_only():
    blob = VAULT.seal_bytes(b"content", context={})
    with VAULT.unsealed(BytesIO(blob), context={}) as reader:
        with pytest.raises(AttributeError):
            reader.size = 0
        assert reader.read() == b"content"
    with VAULT.sealed(BytesIO(b"content"), context={}) as reader:
        with pytest.raises(AttributeError):
            reader.receipt = object()
        assert reader.receipt is None


@pytest.mark.req("US-012.AC5")
@pytest.mark.parametrize("mode", ["seal", "pipe", "seek"])
@pytest.mark.parametrize("explicit", [True, False])
def test_abandon_chunks_before_first_read(mode, explicit):
    if mode == "seal":
        src = BytesIO(b"plain")
        reader = VAULT.sealed(src, context={})
    else:
        src = (Pipe if mode == "pipe" else BytesIO)(
            VAULT.seal_bytes(b"plain", context={})
        )
        reader = VAULT.unsealed(src, context={})
    position = src.tell()
    chunks = reader.chunks()
    assert src.tell() == position
    if explicit:
        chunks.close()
    else:
        del chunks
    assert reader.closed
    assert src.closed


@pytest.mark.req("US-012.AC5")
@pytest.mark.parametrize(
    ("context", "damage", "error"),
    [({"wrong": True}, 0, ContextMismatch), ({}, 1, UnsealFailed)],
)
def test_failed_open_leaves_source_with_caller(context, damage, error):
    import gc

    src = BytesIO(VAULT.seal_bytes(b"data", context={}))
    src.getbuffer()[-1] ^= damage
    with pytest.raises(error) as exc:
        VAULT.unsealed(src, context=context)
    assert type(exc.value) is error
    del exc
    gc.collect()
    assert not src.closed
    src.getbuffer()[-1] ^= damage
    src.seek(0)
    with VAULT.unsealed(src, context={}) as reader:
        assert reader.read() == b"data"
    assert src.closed


@pytest.mark.req("US-012.AC2", "US-012.AC4")
@pytest.mark.parametrize("stream_type", [Pipe, BytesIO])
def test_readinto_releases_buffer_even_on_failure(stream_type):
    blob = bytearray(VAULT.seal_bytes(b"d" * 131073, context={}))
    blob[171 + 65552] ^= 1
    with VAULT.unsealed(stream_type(blob), context={}) as reader:
        buf = bytearray(100000)
        with pytest.raises(UnsealFailed) as failure:
            reader.readinto(buf)
        assert type(failure.value) is UnsealFailed
        assert buf[:65536] == b"d" * 65536
        assert not any(buf[65536:])
        buf.clear()  # The exception traceback is still alive here.


@pytest.mark.req("NFR-007")
@pytest.mark.parametrize("seekable", [False, True])
def test_reader_uses_one_cipher(seekable, monkeypatch):
    from aegis import stream

    source = BytesIO(VAULT.seal_bytes(bytes(3 * 65536), context={}))
    source.seekable = lambda: seekable
    cipher = Mock(wraps=stream.AESGCM)
    monkeypatch.setattr(stream, "AESGCM", cipher)
    assert len(VAULT.unsealed(source, context={}).read()) == 3 * 65536
    assert cipher.call_count == 1


@pytest.mark.req("US-012.AC2")
def test_pipe_has_no_position():
    with VAULT.unsealed(Pipe(VAULT.seal_bytes(b"data", context={})), context={}) as r:
        assert r.read(2) == b"da"
        with pytest.raises(UnsupportedOperation):
            r.tell()


@pytest.mark.req("US-012.AC5")
@pytest.mark.parametrize("source", [BytesIO, Pipe])
@pytest.mark.parametrize(
    "use",
    [
        lambda r: r.readable(),
        lambda r: r.seekable(),
        lambda r: r.tell(),
        lambda r: r.seek(0),
        lambda r: r.read(1),
    ],
    ids=["readable", "seekable", "tell", "seek", "read"],
)
def test_closed_reader(source, use):
    reader = VAULT.unsealed(source(VAULT.seal_bytes(b"data", context={})), context={})
    reader.close()
    # UnsupportedOperation is a ValueError too, and says something else.
    with pytest.raises(ValueError) as caught:  # noqa: PT011
        use(reader)
    assert type(caught.value) is ValueError


@pytest.mark.req("US-012.AC5")
def test_chunks_of_one_byte():
    reader = VAULT.unsealed(BytesIO(VAULT.seal_bytes(b"data", context={})), context={})
    assert list(reader.chunks(1)) == [b"d", b"a", b"t", b"a"]


@pytest.mark.req("US-012.AC4")
@pytest.mark.parametrize("offset", [1.0, "1", None])
def test_seek_takes_only_integers(offset):
    blob = VAULT.seal_bytes(b"data", context={})
    with VAULT.unsealed(BytesIO(blob), context={}) as reader:
        with pytest.raises(TypeError):
            reader.seek(offset)
        assert reader.tell() == 0


@pytest.mark.req("US-012.AC5")
def test_source_that_has_only_read():
    vault = Vault(key=BytesKey(bytes(range(32))))
    blob = vault.seal_bytes(b"data", context={})
    for data, start in [(b"data", vault.sealed), (blob, vault.unsealed)]:
        source = SimpleNamespace(read=BytesIO(data).read)
        with start(source, context={}) as reader:
            assert reader.read()
        assert reader.closed
