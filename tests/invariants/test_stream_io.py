import tracemalloc
from io import BytesIO

import pytest
from hypothesis import example, given
from hypothesis import strategies as st

from aegis import stream
from aegis.format import Core, CustodyRecord, Header

ARGS = bytes(range(32)), bytes(range(7)), bytes(range(64))
HEADERS = (
    Header(Core(0, bytes(32), bytes(32), bytes(32), 0), None),
    Header(
        Core(1, bytes(32), bytes(32), bytes(32), 66),
        CustodyRecord(b"k" * 16, bytes(48)),
    ),
    Header(
        Core(2, bytes(32), bytes(32), bytes(32), 100), CustodyRecord(b"k" * 16, b"wrap")
    ),
)


@pytest.mark.req("US-008.AC6")
@given(st.integers(0, 200000))
@example(0)
@example(1)
@example(15)
@example(16)
@example(17)
@example(65535)
@example(65536)
@example(65537)
@example(131071)
@example(131072)
@example(131073)
def test_overhead(n):
    length = sum(map(len, stream.iter_encrypt(*ARGS, BytesIO(bytes(n)))))
    for header in HEADERS:
        assert len(header.to_bytes()) + length - n == (
            105 + header.core.custody_len + 16 * max(1, (n + 65535) // 65536)
        )


@pytest.mark.req("US-008.AC6")
@pytest.mark.parametrize("reads", [[1000000], [1, 71, 2048]])
def test_first_byte(fragmented_reader, reads):
    plaintext = bytes(range(256)) * 768
    src = fragmented_reader(plaintext, reads)
    chunks = stream.iter_encrypt(*ARGS, src)
    dst = BytesIO()
    header = HEADERS[0].to_bytes()
    stream.write_all(dst, header)
    assert src.calls == 0
    stream.write_all(dst, next(chunks))
    assert src.position == 2 * 65536
    for chunk in chunks:
        stream.write_all(dst, chunk)
    body = fragmented_reader(dst.getvalue()[len(header) :], reads)
    opened = stream.iter_decrypt(*ARGS, body)
    assert next(opened) == plaintext[:65536]
    assert body.position == 2 * 65552


@pytest.mark.req("US-008.AC6")
@pytest.mark.parametrize("opening", [False, True])
def test_previous_input_released_before_next_fill(opening):
    data = bytes(3 * 65536)
    if opening:
        data = b"".join(stream.iter_encrypt(*ARGS, BytesIO(data)))
    width = 65552 if opening else 65536
    samples = []

    class Source(BytesIO):
        def read(self, n):
            # Compare the same point halfway through consecutive segment fills.
            if self.tell() in (width + width // 2, 2 * width + width // 2):
                samples.append(tracemalloc.get_traced_memory()[0])
            return super().read(min(n, width // 2))

    chunks = (stream.iter_decrypt if opening else stream.iter_encrypt)(
        *ARGS, Source(data)
    )
    tracing = tracemalloc.is_tracing()
    if not tracing:
        tracemalloc.start()
    try:
        next(chunks)
        next(chunks)
    finally:
        if not tracing:
            tracemalloc.stop()
    assert len(samples) == 2
    first, second = samples
    # Allow bookkeeping variation, but never a retained previous input segment.
    assert second - first < width // 2


@pytest.mark.req("US-008.AC6")
@pytest.mark.parametrize("opening", [False, True])
def test_paused_body_releases_the_processed_block(opening):
    data = bytes(3 * 65536)
    if opening:
        data = b"".join(stream.iter_encrypt(*ARGS, BytesIO(data)))
    blocks = (stream.iter_decrypt if opening else stream.iter_encrypt)(
        *ARGS, BytesIO(data)
    )
    tracing = tracemalloc.is_tracing()
    if not tracing:
        tracemalloc.start()
    try:
        before = tracemalloc.get_traced_memory()[0]
        output = next(blocks)
        held = tracemalloc.get_traced_memory()[0] - before
    finally:
        if not tracing:
            tracemalloc.stop()
    assert len(output) == (65536 if opening else 65552)
    # The output and the block read ahead, but not the block already processed.
    assert held < 2 * 65552 + 32768
