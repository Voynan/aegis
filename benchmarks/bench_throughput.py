"""Compare paired raw and public 512 MiB operations for P1 and P2."""

from statistics import median
from time import perf_counter_ns

import cryptography
import pytest

ROUNDS = 21
SIZE = 512 * 2**20


def _pair(operation, raw, public):
    order = []

    def measure(label, run):
        order.append(label)
        start = perf_counter_ns()
        count = run()
        return count, perf_counter_ns() - start

    baseline = measure("raw", raw)
    measured = measure(operation, public)
    return order, baseline, measured


def _rounds(operation, raw, public):
    return [_pair(operation, raw, public) for _ in range(ROUNDS)]


def summarize(raw_ns, public_ns):
    """Reduce paired times to the P1 and P2 verdicts."""
    ratios = [raw / public for raw, public in zip(raw_ns, public_ns, strict=True)]
    seconds = median(public_ns) / 1e9
    return {"efficiency": median(ratios), "gib_s": SIZE / 2**30 / seconds}


@pytest.mark.req("NFR-004")
@pytest.mark.parametrize("operation", ["seal", "unseal"])
def test_stream_throughput(benchmark, throughput_case, operation):
    """Report the median of repeated pairs after warming both paths."""
    _pair(operation, *throughput_case(operation, 16 * 2**20))
    case = throughput_case(operation, SIZE)
    pairs = benchmark.pedantic(_rounds, args=(operation, *case), rounds=1, iterations=1)
    assert len(pairs) == ROUNDS >= 21
    for order, (raw_bytes, raw_ns), (public_bytes, public_ns) in pairs:
        assert order == ["raw", operation]
        assert raw_bytes == public_bytes == SIZE
        assert min(raw_ns, public_ns) > 0
    raw_ns = [raw for _, (_, raw), _ in pairs]
    public_ns = [public for _, _, (_, public) in pairs]
    benchmark.extra_info.update(
        operation=operation,
        bytes_per_sample=SIZE,
        raw_ns=raw_ns,
        public_ns=public_ns,
        cryptography=cryptography.__version__,
        **summarize(raw_ns, public_ns),
    )
