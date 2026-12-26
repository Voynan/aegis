"""The benchmark verdicts, computed on fixed samples instead of timings."""

import importlib.util
from pathlib import Path

import pytest

BENCHMARKS = Path(__file__).parents[2] / "benchmarks"


def load(name):
    spec = importlib.util.spec_from_file_location(name, BENCHMARKS / f"{name}.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.req("NFR-004")
def test_throughput_verdict_is_the_median_of_ratios():
    # Ratios: 0.9 0.4 0.25 0.5 0.8 0.2 0.5. The first, the maximum, the mean and the
    # ratio of the two medians (0.48) all differ from the median.
    raw_ms = [90, 40, 50, 60, 100, 30, 70]
    public_ms = [100, 100, 200, 120, 125, 150, 140]
    verdict = load("bench_throughput").summarize(
        [value * 10**6 for value in raw_ms], [value * 10**6 for value in public_ms]
    )
    assert verdict == {"efficiency": pytest.approx(0.5), "gib_s": pytest.approx(4.0)}


@pytest.mark.req("NFR-005")
def test_parallel_verdict_uses_wall_time_of_the_right_columns():
    # Each row is seal x1, seal x4, raw x1, raw x4 as (bytes, wall, cpu).
    samples = [
        [(1, 100, 70), (4, 200, 900), (1, 50, 45), (4, 50, 300)],
        [(1, 100, 80), (4, 400, 700), (1, 40, 35), (4, 80, 200)],
        [(1, 90, 60), (4, 240, 800), (1, 60, 55), (4, 80, 250)],
    ]
    assert load("bench_parallel").summarize(samples) == {
        "speedup": 1.5,
        "speedups": [2.0, 1.0, 1.5],
        "raw_speedup": 3.0,
        "raw_speedups": [4.0, 2.0, 3.0],
    }
