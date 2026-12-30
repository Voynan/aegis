"""Measure P8 on a fresh old-key header each time, without filesystem I/O."""

from statistics import median, quantiles
from time import perf_counter_ns

import cryptography
import pytest

from aegis import BytesKey, Vault, rotate
from aegis import format as fmt


def _timer() -> float:
    return perf_counter_ns() / 1_000_000_000


def _rotate_header(rotation, old):
    outcome, selected = rotation.prepare(fmt.Header.from_bytes(old))
    return (
        outcome,
        rotate._encode_header(selected),
        rotate._journal_bytes(old[fmt.RECORD_OFFSET :]),
    )


@pytest.mark.req("NFR-003")
@pytest.mark.benchmark(timer=_timer)
def test_rotation_cpu(benchmark):
    """Time only the local record change and check its effects after timing."""
    previous = bytes(range(32))
    primary = bytes(range(100, 132))
    data = b"rotation benchmark"
    vault = Vault(key=BytesKey(primary, previous=[previous]))
    new_only = Vault(key=BytesKey(primary))
    original = Vault(key=BytesKey(previous)).seal_bytes(data, context={})
    old = original[:171]
    expected_journal = rotate._journal_bytes(old[105:])
    outcome, header, journal = benchmark.pedantic(
        _rotate_header,
        args=(vault._rotation(), old),
        rounds=20_000,
        iterations=1,
        warmup_rounds=100,
    )
    assert outcome == "rotated"
    assert len(header) == 171
    assert header[:105] == old[:105]
    assert header[105:] != old[105:]
    assert len(journal) == 116
    assert journal == expected_journal
    assert old == original[:171]
    assert new_only.unseal_bytes(header + original[171:], context={}) == data
    if not benchmark.disabled:
        samples = benchmark.stats.stats.data
        assert len(samples) >= 20_000
        benchmark.extra_info.update(
            p50_us=median(samples) * 1_000_000,
            p99_us=quantiles(samples, n=100)[-1] * 1_000_000,
            cryptography=cryptography.__version__,
        )
