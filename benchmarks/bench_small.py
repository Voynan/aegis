"""Measure P5 with one public operation per timed sample."""

from statistics import median, quantiles
from time import perf_counter_ns

import cryptography
import pytest

from aegis import BytesKey, Vault


def _timer() -> float:
    return perf_counter_ns() / 1_000_000_000


@pytest.mark.req("NFR-002")
@pytest.mark.benchmark(timer=_timer)
@pytest.mark.parametrize("operation", ["seal", "unseal"])
def test_small_payload(benchmark, operation):
    """Record latency and check the actual result outside the timed section."""
    vault = Vault(key=BytesKey(bytes(range(32))))
    data = bytes(1024)
    target = vault.seal_bytes if operation == "seal" else vault.unseal_bytes
    argument = data if operation == "seal" else vault.seal_bytes(data, context={})
    result = benchmark.pedantic(
        target,
        args=(argument,),
        kwargs={"context": {}},
        rounds=20_000,
        iterations=1,
        warmup_rounds=100,
    )
    plain = vault.unseal_bytes(result, context={}) if operation == "seal" else result
    assert plain == data
    if not benchmark.disabled:
        samples = benchmark.stats.stats.data
        assert len(samples) >= 20_000
        benchmark.extra_info.update(
            p50_us=median(samples) * 1_000_000,
            p99_us=quantiles(samples, n=100)[-1] * 1_000_000,
            cryptography=cryptography.__version__,
        )
