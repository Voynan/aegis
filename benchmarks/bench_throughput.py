"""Compare paired raw and public 512 MiB operations for P1 and P2."""

from time import perf_counter_ns

import cryptography
import pytest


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


@pytest.mark.req("NFR-004")
@pytest.mark.parametrize("operation", ["seal", "unseal"])
def test_stream_throughput(benchmark, throughput_case, operation):
    """Time matching directions after warming both paths."""
    _pair(operation, *throughput_case(operation, 16 * 2**20))
    case = throughput_case(operation, 512 * 2**20)
    result = benchmark.pedantic(_pair, args=(operation, *case), rounds=1, iterations=1)
    order, (raw_bytes, raw_ns), (public_bytes, public_ns) = result
    assert order == ["raw", operation]
    assert raw_bytes == public_bytes == 512 * 2**20
    assert raw_ns > 0
    assert public_ns > 0
    gib_s = (public_bytes / 2**30) / (public_ns / 1e9)
    efficiency = (public_bytes / public_ns) / (raw_bytes / raw_ns)
    assert gib_s == pytest.approx(public_bytes * 1e9 / public_ns / 2**30)
    assert efficiency == pytest.approx(raw_ns / public_ns)
    benchmark.extra_info.update(
        operation=operation,
        raw_bytes=raw_bytes,
        public_bytes=public_bytes,
        raw_ns=raw_ns,
        public_ns=public_ns,
        gib_s=gib_s,
        efficiency=efficiency,
        cryptography=cryptography.__version__,
    )
