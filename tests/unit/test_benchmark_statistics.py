"""The benchmark verdicts, computed on fixed samples instead of timings."""

import importlib.util
from io import BytesIO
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
    # Each name holds one and four workers as (bytes, wall, cpu). The first ratio, the
    # maximum, the mean, the ratio of medians and the one-worker ratio all miss 0.8.
    samples = [
        {
            "seal": [(1, 100, 70), (4, 200, 900)],
            "same_job": [(1, 99, 80), (4, 180, 500)],
            "raw": [(1, 50, 45), (4, 50, 300)],
        },
        {
            "seal": [(1, 95, 80), (4, 380, 700)],
            "same_job": [(1, 76, 70), (4, 190, 600)],
            "raw": [(1, 40, 35), (4, 80, 200)],
        },
        {
            "seal": [(1, 90, 60), (4, 240, 800)],
            "same_job": [(1, 96, 90), (4, 192, 650)],
            "raw": [(1, 60, 55), (4, 80, 250)],
        },
    ]
    assert load("bench_parallel").summarize(samples) == {
        "ratio": 0.8,
        "ratios": [0.9, 0.5, 0.8],
        "speedup": 1.5,
        "speedups": [2.0, 1.0, 1.5],
        "same_job_speedup": 2.0,
        "same_job_speedups": [2.2, 1.6, 2.0],
        "raw_speedup": 3.0,
        "raw_speedups": [4.0, 2.0, 3.0],
    }


@pytest.mark.req("NFR-005")
def test_parallel_reference_does_the_whole_job(monkeypatch):
    bench = load("bench_parallel")
    sources, sinks = [], []

    class Source(BytesIO):
        def __init__(self, data):
            super().__init__(data)
            self.reads = []
            sources.append(self)

        def read(self, size=-1):
            self.reads.append(size)
            return super().read(size)

    class Sink:
        def __init__(self):
            self.writes = []
            sinks.append(self)

        def write(self, data):
            self.writes.append(bytes(data))
            return len(data)

    monkeypatch.setattr(bench, "BytesIO", Source)
    monkeypatch.setattr(bench, "_Counter", Sink)
    size = 3 * 65_536
    assert bench.measure_same_job(2, size)[0] == 2 * size
    assert [source.reads for source in sources] == [[65_536] * 4] * 2
    assert [source.tell() for source in sources] == [size] * 2
    assert [[len(data) for data in sink.writes] for sink in sinks] == [[65_552] * 3] * 2
    # Separate keys and nonces: no two blocks of the same plaintext are equal.
    assert len({data for sink in sinks for data in sink.writes}) == 6
