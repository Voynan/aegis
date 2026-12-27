import codecs
from io import BytesIO, StringIO
from tempfile import SpooledTemporaryFile
from unittest.mock import Mock

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from aegis import stream
from aegis.errors import TruncatedFile, UnsealFailed, UsageError

KEY = bytes(range(32))
PREFIX = bytes(range(7))
AAD = bytes(range(64))


class _SingleEOF(BytesIO):
    """Fail immediately if a reader tries again after reaching EOF."""

    ended = False

    def read(self, size=-1):
        assert not self.ended, "read past EOF"
        part = super().read(size)
        self.ended = size != 0 and not part
        return part


@pytest.mark.req("US-008.AC1")
def test_stream_read_exactly(fragmented_reader):
    assert stream.read_exactly(_SingleEOF(), 1) == b""
    src = fragmented_reader(b"abcdef", [1, 2])
    assert stream.read_exactly(src, 0) == b""
    assert src.calls == 0
    assert stream.read_exactly(src, 4) == b"abcd"
    assert stream.read_exactly(src, 4) == b"ef"


@pytest.mark.req("US-008.AC1")
def test_short_reads_are_filled():
    parts = [b"a", b"b" * 65_535, b"next"]
    src = Mock(read=Mock(side_effect=parts))
    assert stream.read_exactly(src, 65_536) == parts[0] + parts[1]
    assert [call.args for call in src.read.call_args_list] == [(65_536,), (65_535,)]


@pytest.mark.req("US-008.AC1")
def test_oversized_second_read_is_rejected():
    with pytest.raises(UsageError) as caught:
        stream.read_exactly(Mock(read=Mock(side_effect=[b"ab", b"cde"])), 4)
    assert (caught.value.field, caught.value.reason) == ("src", "invalid_read")


@pytest.mark.req("US-008.AC1")
def test_partial_write_resumes_at_the_next_byte():
    # Three writes at most: a wrong offset must fail here, not repeat for ever.
    dst = Mock(write=Mock(side_effect=[3, 3, 2, AssertionError("wrote too often")]))
    stream.write_all(dst, b"abcdefgh")
    seen = [call.args[0] for call in dst.write.call_args_list]
    assert [bytes(part) for part in seen] == [b"abcdefgh", b"defgh", b"gh"]
    assert [type(part) for part in seen] == [bytes, memoryview, memoryview]


@pytest.mark.req("US-008.AC1")
def test_stream_write_all(partial_sink):
    dst = partial_sink(2)
    stream.write_all(dst, b"abcdef")
    assert bytes(dst.data) == b"abcdef"


@pytest.mark.req("US-008.AC1")
@pytest.mark.parametrize("value", [None, "a", bytearray(b"a"), b"excess"])
def test_stream_rejects_invalid_read(value):
    src = Mock(read=Mock(side_effect=[value, AssertionError("read again")]))
    with pytest.raises(UsageError) as caught:
        stream.read_exactly(src, 1)
    assert (caught.value.field, caught.value.reason) == ("src", "invalid_read")


@pytest.mark.req("US-008.AC1")
@pytest.mark.parametrize("count", [None, 0, -1, 2])
def test_stream_rejects_invalid_write(count):
    dst = Mock(write=Mock(side_effect=[count, AssertionError("retried invalid write")]))
    with pytest.raises(UsageError) as caught:
        stream.write_all(dst, b"a")
    assert (caught.value.field, caught.value.reason) == ("dst", "invalid_write")


@pytest.mark.req("US-008.AC1")
def test_stream_rejects_text_sink():
    with pytest.raises(UsageError) as caught:
        stream.write_all(StringIO(), b"a")
    assert (caught.value.field, caught.value.reason) == ("dst", "invalid_write")


@pytest.mark.req("US-008.AC1")
@pytest.mark.parametrize("empty", [False, True])
def test_wrapped_text_sink_is_rejected(empty):
    operation = stream.decrypt if empty else stream.encrypt
    src = BytesIO(reference_chunk(b"", 0, last=True) if empty else b"abc")
    with SpooledTemporaryFile(mode="w+", encoding="utf-8") as dst:
        with pytest.raises(UsageError) as caught:
            operation(KEY, PREFIX, AAD, src, dst)
        assert caught.value.field == "dst"


@pytest.mark.req("US-008.AC1")
def test_wrapped_binary_sink_accepts_bytes():
    with SpooledTemporaryFile(mode="w+b") as dst:
        stream.write_all(dst, b"abc")
        dst.seek(0)
        assert dst.read() == b"abc"


@pytest.mark.req("US-008.AC1")
@pytest.mark.parametrize("data", [b"abc", b""])
def test_text_protocol_without_encoding_attribute(data):
    dst = codecs.getwriter("utf-8")(BytesIO())
    with pytest.raises(UsageError):
        stream.write_all(dst, data)


@pytest.mark.req("US-008.AC1")
def test_sink_oserror_propagates():
    dst = Mock(write=Mock(side_effect=OSError("write failed")))
    with pytest.raises(OSError, match="write failed"):
        stream.write_all(dst, b"abc")


@pytest.mark.req("US-008.AC2")
def test_indexed_chunk_literal():
    index = 0x01020304
    payload = bytes.fromhex("efc294388af4dca1cee1cf28f0d9113ea04b")
    assert (
        stream.encrypt_chunk(
            stream.body_cipher(KEY), PREFIX, AAD, b"M2", index=index, last=True
        )
        == payload
    )
    assert (
        stream.decrypt_chunk(
            stream.body_cipher(KEY), PREFIX, AAD, payload, index=index, last=True
        )
        == b"M2"
    )


@pytest.mark.req("US-008.AC2")
@pytest.mark.parametrize("change", ["index", "flag", "header", "context", "prefix"])
def test_indexed_chunk_binds_inputs(change):
    aad = bytearray(AAD)
    if change in ("header", "context"):
        aad[0 if change == "header" else 32] ^= 1
    prefix = bytes(7) if change == "prefix" else PREFIX
    index = 0x01020304 + (change == "index")
    with pytest.raises(UnsealFailed) as caught:
        stream.decrypt_chunk(
            stream.body_cipher(KEY),
            prefix,
            bytes(aad),
            bytes.fromhex("efc294388af4dca1cee1cf28f0d9113ea04b"),
            index=index,
            last=change != "flag",
        )
    assert type(caught.value) is UnsealFailed


@pytest.mark.req("US-008.AC2")
@pytest.mark.parametrize(("last", "flag"), [(False, b"\x00"), (True, b"\x01")])
def test_nonce_layout(last, flag):
    nonce = stream._nonce(PREFIX, 0x01020304, last)
    assert nonce == PREFIX + b"\x01\x02\x03\x04" + flag


@pytest.mark.req("US-008.AC2")
@pytest.mark.parametrize("index", [0, 2**32 - 1])
def test_chunk_counter_boundary(index):
    payload = stream.encrypt_chunk(
        stream.body_cipher(KEY), PREFIX, AAD, b"x", index=index, last=True
    )
    assert (
        stream.decrypt_chunk(
            stream.body_cipher(KEY), PREFIX, AAD, payload, index=index, last=True
        )
        == b"x"
    )


@pytest.mark.req("US-008.AC2")
def test_authentic_chunk_beyond_the_limit_is_rejected():
    # An invalid tag would hide the limit, because both raise the same error.
    args = stream.body_cipher(KEY), PREFIX, AAD
    payload = stream.encrypt_chunk(*args, b"x", index=2, last=True)
    opened = stream.decrypt_chunk(*args, payload, index=2, last=True, max_chunks=3)
    assert opened == b"x"
    with pytest.raises(UnsealFailed) as caught:
        stream.decrypt_chunk(*args, payload, index=2, last=True, max_chunks=2)
    assert type(caught.value) is UnsealFailed


@pytest.mark.req("US-008.AC2")
@pytest.mark.parametrize(("index", "limit"), [(-1, 2), (2, 2), (2**32, 2**32 + 1)])
def test_chunk_counter_rejection(index, limit):
    with pytest.raises(UsageError) as rejected:
        stream.encrypt_chunk(
            stream.body_cipher(KEY),
            PREFIX,
            AAD,
            b"x",
            index=index,
            last=True,
            max_chunks=limit,
        )
    assert (rejected.value.field, rejected.value.reason) == ("size", "chunk_limit")
    with pytest.raises(UnsealFailed) as caught:
        stream.decrypt_chunk(
            stream.body_cipher(KEY),
            PREFIX,
            AAD,
            b"x",
            index=index,
            last=True,
            max_chunks=limit,
        )
    assert type(caught.value) is UnsealFailed


@pytest.mark.req("US-008.AC3")
@pytest.mark.parametrize("size", [0, 1, 65535, 65536, 65537, 131072])
def test_encrypt_framing(size):
    data = b"x" * size
    chunks = stream.iter_encrypt(KEY, PREFIX, AAD, _SingleEOF(data))
    total = max(1, (size + 65535) // 65536)
    for index in range(total):
        block = next(chunks)
        nonce = PREFIX + index.to_bytes(4, "big") + bytes([index == total - 1])
        expected = data[index * 65536 : (index + 1) * 65536]
        assert len(block) == len(expected) + 16
        assert AESGCM(KEY).decrypt(nonce, block, AAD) == expected
    with pytest.raises(StopIteration):
        next(chunks)


@pytest.mark.req("US-008.AC3")
def test_encrypt_framing_limit():
    assert (
        len(
            list(
                stream.iter_encrypt(
                    KEY, PREFIX, AAD, BytesIO(bytes(65536)), max_chunks=1
                )
            )
        )
        == 1
    )
    with pytest.raises(UsageError) as caught:
        list(stream.iter_encrypt(KEY, PREFIX, AAD, BytesIO(bytes(65537)), max_chunks=1))
    assert (caught.value.field, caught.value.reason) == ("size", "chunk_limit")


def reference_chunk(data, index, *, last):
    nonce = PREFIX + index.to_bytes(4, "big") + bytes([last])
    return AESGCM(KEY).encrypt(nonce, data, AAD)


FULL = b"x" * 65536
NONFINAL = reference_chunk(FULL, 0, last=False)
FINAL = reference_chunk(FULL, 0, last=True)
SHORT = reference_chunk(b"partial", 1, last=True)


@pytest.mark.req("US-008.AC4")
@pytest.mark.parametrize(
    ("body", "expected", "failure", "limit"),
    [
        (b"", b"", TruncatedFile, 2),
        (bytes(1), b"", TruncatedFile, 2),
        (bytes(15), b"", TruncatedFile, 2),
        (NONFINAL, b"", TruncatedFile, 2),
        (NONFINAL + bytes(4), FULL, TruncatedFile, 2),
        (NONFINAL + SHORT[:-1], FULL, UnsealFailed, 2),
        (bytes(65552), b"", UnsealFailed, 2),
        (FINAL + bytes(1), b"", UnsealFailed, 2),
        (NONFINAL + reference_chunk(b"", 1, last=True), FULL, UnsealFailed, 2),
        (reference_chunk(b"", 0, last=True), b"", None, 2),
        (reference_chunk(b"short", 0, last=True), b"short", None, 2),
        (FINAL, FULL, None, 1),
        (NONFINAL + SHORT, FULL + b"partial", None, 2),
        (NONFINAL + SHORT, FULL, UnsealFailed, 1),
        (NONFINAL + b"x", FULL, UnsealFailed, 1),
    ],
    ids=[
        "bare",
        "one",
        "fifteen",
        "boundary",
        "tiny-tail",
        "partial",
        "bad-full",
        "extra",
        "trailing-empty",
        "empty",
        "short",
        "full",
        "two",
        "limit",
        "limit-before-length",
    ],
)
def test_decrypt_ending(body, expected, failure, limit):
    out = bytearray()
    chunks = stream.iter_decrypt(KEY, PREFIX, AAD, _SingleEOF(body), max_chunks=limit)
    if failure is None:
        first = next(chunks, None)
        assert first is not None
        out.extend(first)
        for chunk in chunks:
            out.extend(chunk)
    else:

        def consume():
            for chunk in chunks:
                out.extend(chunk)

        with pytest.raises(failure) as caught:
            consume()
        assert type(caught.value) is failure
    assert out == expected


@pytest.mark.req("US-008.AC4")
def test_decrypt_limit_stops_before_next_read(fragmented_reader):
    src = fragmented_reader(NONFINAL * 3, [65552])
    chunks = stream.iter_decrypt(KEY, PREFIX, AAD, src, max_chunks=1)
    assert next(chunks) == FULL
    assert src.position == 2 * 65552
    with pytest.raises(UnsealFailed) as caught:
        next(chunks)
    assert type(caught.value) is UnsealFailed
    assert src.position == 2 * 65552


@pytest.mark.req("US-008.AC4")
@pytest.mark.parametrize(
    ("body", "flags"),
    [(FINAL + b"x", [False]), (bytes(23), [True]), (bytes(65552), [True, False])],
    ids=["nonfinal", "short-final", "full-final"],
)
def test_retry_only_for_full_block_at_eof(body, flags, monkeypatch):
    decrypt = Mock(wraps=stream.decrypt_chunk)
    monkeypatch.setattr(stream, "decrypt_chunk", decrypt)
    with pytest.raises(UnsealFailed) as caught:
        list(stream.iter_decrypt(KEY, PREFIX, AAD, BytesIO(body)))
    assert type(caught.value) is UnsealFailed
    assert [call.kwargs["last"] for call in decrypt.call_args_list] == flags


@pytest.mark.req("US-008.AC5")
@pytest.mark.parametrize("reading", [False, True])
def test_push_forwards_limit(reading):
    src = BytesIO(NONFINAL + SHORT if reading else FULL + b"x")
    dst = BytesIO()
    operation = stream.decrypt if reading else stream.encrypt
    failure = UnsealFailed if reading else UsageError
    with pytest.raises(failure) as caught:
        operation(KEY, PREFIX, AAD, src, dst, max_chunks=1)
    assert type(caught.value) is failure
    assert dst.getvalue() == (FULL if reading else NONFINAL)


@pytest.mark.req("US-008.AC3")
def test_short_segment_needs_no_second_eof_probe():
    src = Mock(read=Mock(side_effect=[b"x", b"", AssertionError("read past EOF")]))
    assert list(stream.iter_encrypt(KEY, PREFIX, AAD, src)) == [
        reference_chunk(b"x", 0, last=True)
    ]


@pytest.mark.req("NFR-007")
def test_full_read_is_not_copied():
    part = bytes(8)
    assert stream.read_exactly(Mock(read=Mock(return_value=part)), 8) is part


@pytest.mark.req("NFR-007")
def test_full_write_is_not_wrapped():
    data, dst = bytes(8), Mock(write=Mock(return_value=8))
    stream.write_all(dst, data)
    assert dst.write.call_args.args[0] is data


@pytest.mark.req("NFR-007")
def test_bytes_subclass_is_normalised():
    class Custom(bytes):
        pass

    part = stream.read_exactly(Mock(read=Mock(return_value=Custom(b"ab"))), 2)
    assert type(part) is bytes
    assert part == b"ab"


@pytest.mark.req("NFR-007")
@pytest.mark.parametrize("opening", [False, True])
def test_one_cipher_per_body(opening, monkeypatch):
    data = NONFINAL + SHORT if opening else FULL + b"partial"
    cipher = Mock(wraps=AESGCM)
    monkeypatch.setattr(stream, "AESGCM", cipher)
    operation = stream.iter_decrypt if opening else stream.iter_encrypt
    assert len(list(operation(KEY, PREFIX, AAD, BytesIO(data)))) == 2
    cipher.assert_called_once_with(KEY)
