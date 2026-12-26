"""The final flag reveals a cut file. Check it against independent oracles."""

from io import BytesIO, RawIOBase
from itertools import islice, product

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from hypothesis import given
from hypothesis import strategies as st

from aegis import BytesKey, Vault, stream
from aegis.errors import TruncatedFile, UnsealFailed

KEY, PREFIX, AAD = bytes(range(32)), bytes(range(7)), bytes(range(64))
SEGMENT, BLOCK = 65_536, 65_552
READS = ([10**6], [1, 70_000], [SEGMENT], [BLOCK], [SEGMENT - 1, 1], [8192])
NEAR = st.builds(
    lambda count, delta: max(0, count * SEGMENT + delta),
    st.integers(0, 3),
    st.integers(-17, 17),
)


def reference(data, index, final):
    nonce = PREFIX + index.to_bytes(4, "big") + bytes([final])
    return AESGCM(KEY).encrypt(nonce, data, AAD)


def flags_of(body):
    """Recover each chunk's flag by trying both, without using the library."""
    found = []
    for index, start in enumerate(range(0, len(body), BLOCK)):
        matches = []
        for final in (False, True):
            nonce = PREFIX + index.to_bytes(4, "big") + bytes([final])
            try:
                AESGCM(KEY).decrypt(nonce, body[start : start + BLOCK], AAD)
            except InvalidTag:
                continue
            matches.append(final)
        assert len(matches) == 1
        found += matches
    return found


def expected_flags(size):
    count = max(1, -(-size // SEGMENT))
    return [False] * (count - 1) + [True]


def seal_body(source):
    """Collect a sealed body, so that a writer that never stops fails here."""
    blocks = list(islice(stream.iter_encrypt(KEY, PREFIX, AAD, source), 5))
    assert len(blocks) < 5
    return b"".join(blocks)


def open_body(source):
    out = bytearray()
    try:
        for part in stream.iter_decrypt(KEY, PREFIX, AAD, source):
            out += part
    except (TruncatedFile, UnsealFailed) as error:
        return bytes(out), type(error)
    return bytes(out), None


@pytest.mark.req("US-008.AC8")
@pytest.mark.parametrize("reads", READS, ids=str)
@pytest.mark.parametrize(
    "size",
    [0, 1, 65535, 65536, 65537, 131071, 131072, 131073, 196608, 196609],
)
def test_only_the_last_chunk_is_final(size, reads, fragmented_reader):
    source = fragmented_reader(bytes(size), reads)
    body = seal_body(source)
    assert flags_of(body) == expected_flags(size)


@pytest.mark.req("US-008.AC8")
@given(NEAR, st.lists(st.integers(1, 70_000), min_size=1, max_size=6))
def test_final_flag_near_boundaries(fragmented_reader, size, reads):
    source = fragmented_reader(bytes(size), reads)
    body = seal_body(source)
    assert flags_of(body) == expected_flags(size)


@pytest.mark.req("US-008.AC8")
@pytest.mark.parametrize("reads", READS, ids=str)
@pytest.mark.parametrize("tail", [1, 65535, 65536])
@pytest.mark.parametrize("count", [1, 2, 3, 4])
def test_only_canonical_flags_open(count, tail, reads, fragmented_reader):
    parts = [b"x" * SEGMENT] * (count - 1) + [b"y" * tail]
    for flags in product([False, True], repeat=count):
        blocks = map(reference, parts, range(count), flags)
        out, error = open_body(fragmented_reader(b"".join(blocks), reads))
        wrong = [i for i, flag in enumerate(flags) if flag != (i == count - 1)]
        if not wrong:
            assert (out, error) == (b"".join(parts), None)
            continue
        cut = wrong[0] == count - 1 and tail == SEGMENT
        assert out == b"".join(parts[: wrong[0]])
        assert error is (TruncatedFile if cut else UnsealFailed)


@pytest.mark.req("US-008.AC8")
@pytest.mark.parametrize("reads", READS, ids=str)
@pytest.mark.parametrize("size", [1, 65536, 65537, 131072, 196608, 196609])
def test_no_proper_prefix_opens(size, reads, fragmented_reader):
    data = bytes(size)
    body = seal_body(BytesIO(data))
    edges = {k * BLOCK + d for k in range(5) for d in (-16, -1, 0, 1, 15, 16, 17)}
    for cut in sorted(edge for edge in edges if 0 <= edge < len(body)):
        out, error = open_body(fragmented_reader(body[:cut], reads))
        whole, rest = divmod(cut, BLOCK)
        # A cut on a boundary withholds the block that turned out to be the last one.
        delivered = max(0, whole - 1) if rest == 0 else whole
        assert out == data[: delivered * SEGMENT]
        assert error is (TruncatedFile if rest < 16 else UnsealFailed)


@pytest.mark.req("US-008.AC8")
@pytest.mark.parametrize("extra", [1, 15, 16, 17, BLOCK])
@pytest.mark.parametrize("size", [0, 1, 65536, 65537, 131072])
def test_nothing_may_follow_the_final_chunk(size, extra, fragmented_reader):
    data = bytes(size)
    body = seal_body(BytesIO(data))
    for reads in READS:
        out, error = open_body(fragmented_reader(body + bytes(extra), reads))
        assert out == data[: (len(expected_flags(size)) - 1) * SEGMENT]
        assert error is UnsealFailed


class _Failing(RawIOBase):
    """Serve data up to a point, then lose the connection."""

    def __init__(self, data, stop, step):
        super().__init__()
        self.data, self.stop, self.step, self.at = data, stop, step, 0

    def read(self, size=-1):
        if self.at >= self.stop:
            raise OSError("connection lost")
        end = min(self.at + size, self.at + self.step, self.stop)
        part, self.at = self.data[self.at : end], end
        return part


STOPS = (0, 1, 65535, 65536, 65537, 131071, 131072, 131073, 196607)


@pytest.mark.req("US-008.AC8")
@pytest.mark.parametrize("step", [10**6, 8192])
@pytest.mark.parametrize("stop", STOPS)
def test_interrupted_seal_never_looks_complete(stop, step):
    data = bytes(196_608)
    sink = BytesIO()
    with pytest.raises(OSError, match="connection lost"):
        stream.encrypt(KEY, PREFIX, AAD, _Failing(data, stop, step), sink)
    body = sink.getvalue()
    assert len(body) == max(0, stop // SEGMENT - 1) * BLOCK
    assert True not in flags_of(body)
    out, error = open_body(BytesIO(body))
    assert error is TruncatedFile
    assert data.startswith(out)


@pytest.mark.req("US-008.AC8")
@pytest.mark.parametrize("step", [10**6, 8192])
@pytest.mark.parametrize("stop", STOPS)
def test_interrupted_open_propagates_the_source_error(stop, step):
    data = bytes(range(256)) * 768
    body = seal_body(BytesIO(data))
    sink = BytesIO()
    with pytest.raises(OSError, match="connection lost"):
        stream.decrypt(KEY, PREFIX, AAD, _Failing(body, stop, step), sink)
    assert data.startswith(sink.getvalue())
    assert len(sink.getvalue()) < len(data)


@pytest.mark.req("US-008.AC6")
def test_failed_look_ahead_withholds_the_current_block():
    data = bytes(3 * SEGMENT)
    body = seal_body(BytesIO(data))
    sink = BytesIO()
    with pytest.raises(OSError, match="connection lost"):
        stream.decrypt(KEY, PREFIX, AAD, _Failing(body, 2 * BLOCK + 100, 10**6), sink)
    assert sink.getvalue() == data[:SEGMENT]


class _Pipe(RawIOBase):
    def __init__(self, data):
        super().__init__()
        self.source = BytesIO(data)

    def read(self, size=-1):
        return self.source.read(size)


def _unseal(vault, blob, tmp_path):
    sink = BytesIO()
    vault.unseal(BytesIO(blob), sink, context={})


def _unseal_bytes(vault, blob, tmp_path):
    vault.unseal_bytes(blob, context={})


def _unseal_to_path(vault, blob, tmp_path):
    target = tmp_path / "out"
    target.write_bytes(b"earlier")
    try:
        vault.unseal_to_path(BytesIO(blob), target, context={})
    finally:
        assert target.read_bytes() == b"earlier"
        assert list(tmp_path.iterdir()) == [target]


def _read_pipe(vault, blob, tmp_path):
    vault.unsealed(_Pipe(blob), context={}).read()


def _read_seekable(vault, blob, tmp_path):
    vault.unsealed(BytesIO(blob), context={}).read()


@pytest.mark.req("US-008.AC8")
@pytest.mark.parametrize(
    "operation",
    [_unseal, _unseal_bytes, _unseal_to_path, _read_pipe, _read_seekable],
)
@pytest.mark.parametrize("kept", [0, 1, 2])
def test_every_public_reader_reports_a_boundary_cut(operation, kept, tmp_path):
    vault = Vault(key=BytesKey(KEY))
    blob = vault.seal_bytes(bytes(3 * SEGMENT), context={})
    with pytest.raises(TruncatedFile) as caught:
        operation(vault, blob[: 139 + kept * BLOCK], tmp_path)
    assert type(caught.value) is TruncatedFile
