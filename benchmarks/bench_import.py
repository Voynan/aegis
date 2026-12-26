"""Measure P13 inside fresh interpreters, excluding interpreter startup."""

import subprocess
import sys
from statistics import median

import cryptography
import pytest


def measure_import() -> int:
    """Return the time to load Aegis in a new process, in nanoseconds."""
    code = """
import sys
from time import perf_counter_ns
assert "aegis" not in sys.modules and "cryptography" not in sys.modules
start = perf_counter_ns()
import aegis
elapsed = perf_counter_ns() - start
assert "aegis" in sys.modules and "cryptography" in sys.modules
print(elapsed)
"""
    child = subprocess.run(  # noqa: S603 — fixed interpreter and literal script
        [sys.executable, "-c", code], capture_output=True, text=True, check=True
    )
    return int(child.stdout)


def _batch():
    return [measure_import() for _ in range(10)]


@pytest.mark.req("NFR-006")
def test_import_latency(benchmark):
    """Report the median of ten independent cold imports."""
    samples_ns = benchmark.pedantic(_batch, rounds=1, iterations=1)
    assert len(samples_ns) == 10
    assert all(value > 0 for value in samples_ns)
    median_ms = median(value / 1_000_000 for value in samples_ns)
    assert median_ms == pytest.approx(median(samples_ns) / 1_000_000)
    benchmark.extra_info.update(
        samples_ns=samples_ns,
        median_ms=median_ms,
        cryptography=cryptography.__version__,
    )
