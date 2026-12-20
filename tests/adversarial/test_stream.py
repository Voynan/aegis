from io import BytesIO

import pytest
from hypothesis import given
from hypothesis import strategies as st

from aegis import stream
from aegis.errors import TruncatedFile, UnsealFailed, UsageError

KINDS = (
    "ciphertext",
    "tag",
    "append",
    "drop",
    "duplicate",
    "reorder",
    "header",
    "context",
    "cut",
)


@pytest.mark.req("US-008.AC5")
@pytest.mark.parametrize("kind", KINDS)
@given(st.binary(min_size=1, max_size=32), st.integers(0, 2**31 - 1))
def test_body_mutation(kind, seed, position):
    data = (seed * (131080 // len(seed) + 1))[:131080]
    key, prefix, aad = bytes(range(32)), bytes(range(7)), bytes(range(64))
    blocks = list(stream.iter_encrypt(key, prefix, aad, BytesIO(data)))
    body = b"".join(blocks)
    failure = UnsealFailed
    if kind == "cut":
        offset = position % len(body)
        body = body[:offset]
        if offset % 65552 < 16:
            failure = TruncatedFile
    elif kind in ("ciphertext", "tag"):
        offset = position % 65536 if kind == "ciphertext" else len(body) - 1
        body = body[:offset] + bytes([body[offset] ^ 1]) + body[offset + 1 :]
    elif kind == "append":
        body += seed
    elif kind == "drop":
        body = blocks[0] + blocks[2]
    elif kind == "duplicate":
        body = blocks[0] + blocks[1] + blocks[1] + blocks[2]
    elif kind == "reorder":
        body = blocks[1] + blocks[0] + blocks[2]
    else:
        offset = 0 if kind == "header" else 32
        aad = aad[:offset] + bytes([aad[offset] ^ 1]) + aad[offset + 1 :]
    dst = BytesIO()
    with pytest.raises(failure) as caught:
        stream.decrypt(key, prefix, aad, BytesIO(body), dst)
    assert type(caught.value) is failure
    assert data.startswith(dst.getvalue())


@pytest.mark.req("US-008.AC1")
@given(st.binary(max_size=128), st.booleans())
def test_boolean_write_count(data, flag):
    class Sink(BytesIO):
        def write(self, block):
            super().write(block)
            return flag

    dst = Sink()
    with pytest.raises(UsageError) as caught:
        stream.write_all(dst, data)
    assert caught.value.field == "dst"
    assert caught.value.reason == "invalid_write"
    assert dst.getvalue() == data
