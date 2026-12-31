"""Compare whole calls with `cryptography` alone on the same job, for P1 and P2."""

from statistics import median
from time import perf_counter_ns

import cryptography
import pytest

ROUNDS = 22  # even, so that each side of the ratio runs first equally often
SIZE = 512 * 2**20


def _round(order, runs):
    """Time each run once, in the given order, under its own name."""
    results = {}
    for name in order:
        start = perf_counter_ns()
        count = runs[name]()
        results[name] = count, perf_counter_ns() - start
    return results


def _rounds(runs):
    """Repeat the rounds, swapping which side of the ratio runs first."""
    orders = ("public", "same_job", "raw"), ("same_job", "public", "raw")
    return [_round(orders[index % 2], runs) for index in range(ROUNDS)]


def summarize(times):
    """Reduce the times of each round to the P1 and P2 verdicts."""

    def ratio(reference):
        pairs = zip(times[reference], times["public"], strict=True)
        return median(other / public for other, public in pairs)

    seconds = median(times["public"]) / 1e9
    return {
        "ratio": ratio("same_job"),
        "raw_ratio": ratio("raw"),
        "gib_s": SIZE / 2**30 / seconds,
    }


@pytest.mark.req("NFR-004")
@pytest.mark.parametrize("operation", ["seal", "unseal"])
def test_stream_throughput(benchmark, throughput_case, operation):
    """Report the medians of repeated rounds after warming every path."""
    for run in throughput_case(operation, 16 * 2**20).values():
        run()
    runs = throughput_case(operation, SIZE)
    rows = benchmark.pedantic(_rounds, args=(runs,), rounds=1, iterations=1)
    assert len(rows) == ROUNDS
    assert {count for row in rows for count, _ in row.values()} == {SIZE}
    times = {name: [row[name][1] for row in rows] for name in runs}
    assert min(min(column) for column in times.values()) > 0
    benchmark.extra_info.update(
        operation=operation,
        bytes_per_sample=SIZE,
        **{f"{name}_ns": column for name, column in times.items()},
        cryptography=cryptography.__version__,
        **summarize(times),
    )
