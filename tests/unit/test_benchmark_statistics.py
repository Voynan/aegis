"""The benchmark verdicts, computed on fixed samples instead of timings."""

import importlib.util
import subprocess
import sys
from io import BytesIO
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag

from aegis import BytesKey, Vault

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
    same_job_ms = [90, 40, 50, 60, 100, 30, 70]
    # Ratios: 0.1 0.2 0.05 0.3 0.24 0.1 0.25, so the raw cipher gives another median.
    raw_ms = [10, 20, 10, 36, 30, 15, 35]
    public_ms = [100, 100, 200, 120, 125, 150, 140]
    columns = {"public": public_ms, "raw": raw_ms, "same_job": same_job_ms}
    verdict = load("bench_throughput").summarize(
        {name: [value * 10**6 for value in column] for name, column in columns.items()}
    )
    assert verdict == {
        "ratio": pytest.approx(0.5),
        "raw_ratio": pytest.approx(0.2),
        "gib_s": pytest.approx(4.0),
    }


@pytest.mark.req("NFR-004")
def test_throughput_rounds_swap_sides_and_keep_their_names(monkeypatch):
    calls, now = [], [0]
    # Only the runs move the clock. A real one can stand still during a run this short.
    costs = {"public": 5, "same_job": 3, "raw": 2}

    def fake(name):
        def run():
            calls.append(name)
            now[0] += costs[name]
            return len(calls)

        return run

    bench = load("bench_throughput")
    monkeypatch.setattr(bench, "perf_counter_ns", lambda: now[0])
    rows = bench._rounds({name: fake(name) for name in costs})
    assert len(rows) == bench.ROUNDS
    assert len(calls) == 3 * len(rows)
    for index, row in enumerate(rows):
        ran = calls[3 * index : 3 * index + 3]
        # The raw cipher decides nothing, so it never runs between the two sides.
        assert ran[2] == "raw"
        counts = {name: 3 * index + 1 + place for place, name in enumerate(ran)}
        assert {name: count for name, (count, _) in row.items()} == counts
        assert {name: elapsed for name, (_, elapsed) in row.items()} == costs
    first = calls[::3]
    assert first.count("public") == first.count("same_job") == len(rows) / 2


@pytest.mark.req("NFR-004")
@pytest.mark.parametrize("operation", ["seal", "unseal"])
def test_throughput_reference_does_the_whole_job(monkeypatch, operation):
    case = load("conftest")
    sources, sinks, returned, taken = [], [], [], []
    aesgcm = case.AESGCM

    class Cipher:
        def __init__(self, key):
            self.cipher = aesgcm(key)

        def encrypt(self, nonce, data, associated_data):
            taken.append(data)
            return self.cipher.encrypt(nonce, data, associated_data)

        def decrypt(self, nonce, data, associated_data):
            taken.append(data)
            return self.cipher.decrypt(nonce, data, associated_data)

    class Source(BytesIO):
        def __init__(self, data):
            super().__init__(data)
            self.reads = []
            sources.append(self)

        def read(self, size=-1):
            self.reads.append(size)
            returned.append(super().read(size))
            return returned[-1]

    class Sink:
        size = 0

        def __init__(self):
            self.writes = []
            sinks.append(self)

        def write(self, data):
            self.writes.append(bytes(data))
            self.size += len(data)
            return len(data)

    monkeypatch.setattr(case, "AESGCM", Cipher)
    monkeypatch.setattr(case, "BytesIO", Source)
    monkeypatch.setattr(case, "_Counter", Sink)
    data = b"".join(bytes([index]) * 65_536 for index in range(3))
    run = case._same_job_case(operation, data)
    taken.clear()
    assert run() == len(data)
    block, output = (65_536, 65_552) if operation == "seal" else (65_552, 65_536)
    # Every segment is read from the source, and one more read finds the end.
    assert [source.reads for source in sources] == [[block] * 4]
    # The cipher takes each segment as the source returned it, without a copy.
    assert [id(part) for part in taken] == [id(part) for part in returned[:3]]
    assert [len(part) for part in sinks[0].writes] == [output] * 3
    assert len(set(sinks[0].writes)) == 3
    if operation == "unseal":
        assert b"".join(sinks[0].writes) == data


@pytest.mark.req("NFR-002")
def test_small_verdict_is_the_median_of_ratios():
    # Ratios: 0.9 0.4 0.25 0.5 0.8 0.2 0.5. The first, the maximum, the mean and the
    # ratio of the two medians (0.48) all differ from the median.
    verdict = load("bench_small").summarize(
        [value * 1000 for value in (100, 100, 200, 120, 125, 150, 140)],
        [value * 1000 for value in (90, 40, 50, 60, 100, 30, 70)],
    )
    assert verdict == {
        "ratio": pytest.approx(0.5),
        # The slowest calls of each side, wherever they fell, and not a pair of them.
        "p99_ratio": pytest.approx(109.2 / 246),
        "p50_us": 125.0,
        "p99_us": pytest.approx(246.0),
        "reference_p50_us": 60.0,
        "reference_p99_us": pytest.approx(109.2),
    }


@pytest.mark.req("NFR-002")
def test_small_pairs_swap_sides_and_keep_their_names(monkeypatch):
    bench, now, calls = load("bench_small"), [0], []
    monkeypatch.setattr(bench, "perf_counter_ns", lambda: now[0])

    def fake(name, cost):
        def run():
            calls.append(name)
            now[0] += cost

        return run

    public, reference = bench._pairs(fake("public", 7), fake("reference", 3))
    assert bench.PAIRS >= 20_000
    assert bench.PAIRS % 2 == 0
    assert (public, reference) == ([7] * bench.PAIRS, [3] * bench.PAIRS)
    assert len(calls) == 2 * bench.PAIRS
    first = calls[::2]
    assert first[:4] == ["public", "reference"] * 2
    assert first.count("public") == first.count("reference") == bench.PAIRS / 2


KEK = bytes(range(32))


@pytest.mark.req("NFR-002")
@pytest.mark.parametrize("size", [0, 1, 1024, 65_536])
def test_small_reference_writes_a_real_file(size):
    bench, vault, data = load("bench_small"), Vault(key=BytesKey(KEK)), b"x" * size
    blobs = [bench.reference_seal(KEK, data) for _ in range(2)]
    assert [vault.unseal_bytes(blob, context={}) for blob in blobs] == [data] * 2
    # A new data key and a new salt for each file, as Aegis draws them.
    wraps = [(*bench._custody(KEK, blob[:105]), blob[123:171]) for blob in blobs]
    keys = {cipher.decrypt(bytes(12), wrap, aad) for cipher, aad, wrap in wraps}
    assert len(keys) == len({blob[7:39] for blob in blobs}) == 2
    assert bench.reference_unseal(KEK, vault.seal_bytes(data, context={})) == data


@pytest.mark.req("NFR-002")
@pytest.mark.parametrize(
    ("index", "error"),
    [(40, ValueError), (72, ValueError), (130, InvalidTag), (-1, InvalidTag)],
    ids=["commitment", "context tag", "wrapped key", "body"],
)
def test_small_reference_checks_what_aegis_checks(monkeypatch, index, error):
    bench, vault = load("bench_small"), Vault(key=BytesKey(KEK))
    blob = bytearray(vault.seal_bytes(b"x" * 1024, context={}))
    if error is ValueError:
        # The wrap covers the core, so it would refuse first and hide the comparison.
        intact = bench._custody(KEK, bytes(blob[:105]))
        monkeypatch.setattr(bench, "_custody", lambda *_: intact)
    blob[index] ^= 1
    with pytest.raises(error):
        bench.reference_unseal(KEK, bytes(blob))


@pytest.mark.req("NFR-005")
def test_parallel_verdict_uses_wall_time_of_the_right_columns():
    # Each name holds one and four workers as (bytes, wall, cpu). No position holds the
    # median of every value, and the mean and the ratio of medians differ from it.
    samples = [
        {
            "seal": [(1, 100, 70), (4, 200, 900)],
            "same_job": [(1, 99, 80), (4, 180, 500)],
            "raw": [(1, 60, 55), (4, 80, 250)],
        },
        {
            "seal": [(1, 90, 60), (4, 240, 800)],
            "same_job": [(1, 96, 90), (4, 192, 650)],
            "raw": [(1, 50, 45), (4, 50, 300)],
        },
        {
            "seal": [(1, 95, 80), (4, 380, 700)],
            "same_job": [(1, 76, 70), (4, 190, 600)],
            "raw": [(1, 40, 35), (4, 80, 200)],
        },
    ]
    assert load("bench_parallel").summarize(samples) == {
        "ratio": 0.8,
        "ratios": [0.9, 0.8, 0.5],
        "speedup": 1.5,
        "speedups": [2.0, 1.5, 1.0],
        "same_job_speedup": 2.0,
        "same_job_speedups": [2.2, 2.0, 1.6],
        "raw_speedup": 3.0,
        "raw_speedups": [3.0, 4.0, 2.0],
    }


@pytest.mark.req("NFR-005")
def test_parallel_rounds_keep_each_result_under_its_name(monkeypatch):
    bench = load("bench_parallel")
    expected = {
        "seal": bench.measure_workers,
        "same_job": bench.measure_same_job,
        "raw": bench.measure_raw_workers,
    }
    assert expected == bench.MEASURES
    calls = []

    def fake(name):
        def measure(workers, size):
            calls.append((name, workers, size))
            return calls[-1]

        return measure

    names = list(bench.MEASURES)
    monkeypatch.setattr(bench, "MEASURES", {name: fake(name) for name in names})
    rows = bench._rounds()
    assert calls == [
        (name, workers, 2**29)
        for row in rows
        for workers in (1, 4)
        for name in row["order"]
    ]
    for row in rows:
        assert [row[name] for name in names] == [
            [(name, 1, 2**29), (name, 4, 2**29)] for name in names
        ]
    # Each side runs first equally often, so neither gets the quieter moment.
    first = [row["order"][0] for row in rows]
    assert first.count("seal") == first.count("same_job") == len(rows) / 2


@pytest.mark.req("NFR-005")
def test_parallel_reference_does_the_whole_job(monkeypatch):
    bench = load("bench_parallel")
    sources, sinks, ciphers, batches = [], [], [], []
    returned, encrypted = [], []
    measure, aesgcm = bench._measure, bench.AESGCM

    class Cipher:
        def __init__(self, key):
            self.cipher, self.segments = aesgcm(key), []
            ciphers.append(self)

        def encrypt(self, nonce, data, associated_data):
            self.segments.append(len(data))
            encrypted.append(data)
            return self.cipher.encrypt(nonce, data, associated_data)

    def spy(jobs):
        batches.append(len(jobs))
        return measure(jobs)

    class Source(BytesIO):
        def __init__(self, data):
            super().__init__(data)
            self.reads = []
            sources.append(self)

        def read(self, size=-1):
            self.reads.append(size)
            returned.append(super().read(size))
            return returned[-1]

    class Sink:
        def __init__(self):
            self.writes = []
            sinks.append(self)

        def write(self, data):
            self.writes.append(bytes(data))
            return len(data)

    monkeypatch.setattr(bench, "BytesIO", Source)
    monkeypatch.setattr(bench, "_Counter", Sink)
    monkeypatch.setattr(bench, "AESGCM", Cipher)
    monkeypatch.setattr(bench, "_measure", spy)
    size = 3 * 65_536
    assert bench.measure_same_job(2, size)[0] == 2 * size
    assert [source.reads for source in sources] == [[65_536] * 4] * 2
    assert [source.tell() for source in sources] == [size] * 2
    assert [[len(data) for data in sink.writes] for sink in sinks] == [[65_552] * 3] * 2
    # One cipher per worker, one call per segment, and the workers in one timed batch.
    assert [cipher.segments for cipher in ciphers] == [[65_536] * 3] * 2
    assert batches == [2]
    # The segment reaches the cipher as the source returned it, without a copy.
    assert {id(data) for data in encrypted} <= {id(data) for data in returned}
    # Separate keys and nonces: no two blocks of the same plaintext are equal.
    assert len({data for sink in sinks for data in sink.writes}) == 6


@pytest.mark.req("NFR-004")
def test_throughput_takes_enough_pairs():
    rounds = load("bench_throughput").ROUNDS
    assert rounds >= 21
    assert rounds % 2 == 0


@pytest.mark.req("NFR-005")
def test_parallel_takes_enough_rounds():
    assert load("bench_parallel").ROUNDS >= 12


@pytest.mark.req("NFR-006")
def test_import_verdict_is_the_median_of_each_case():
    # Neither the first, the last, the middle nor the mean gives both medians.
    rows = [
        {"aegis": ours * 10**6, "cryptography": reference * 10**6}
        for ours, reference in ((90, 20), (50, 10), (30, 60))
    ]
    verdict = load("bench_import").summarize(rows)
    assert verdict == {"median_ms": 50.0, "reference_ms": 20.0, "valid_host": False}


@pytest.mark.req("NFR-006")
@pytest.mark.parametrize(
    ("aegis_ms", "reference_ms", "valid"),
    [(99, 15, True), (10, 15.001, False), (49, 9, True)],
)
def test_only_the_reference_decides_if_the_host_counts(aegis_ms, reference_ms, valid):
    # A slow Aegis on a good host counts, and a fast one on a slow host does not.
    row = {"aegis": aegis_ms * 10**6, "cryptography": reference_ms * 10**6}
    assert load("bench_import").summarize([row])["valid_host"] is valid


@pytest.mark.req("NFR-006")
def test_import_cases_alternate_and_keep_their_names(monkeypatch):
    bench, calls = load("bench_import"), []

    def record(statement, module):
        calls.append((statement, module))
        return len(calls)

    monkeypatch.setattr(bench, "measure_import", record)
    rows = bench._batch()
    assert len(rows) >= 20
    assert len(calls) == 2 * len(rows)
    for index, row in enumerate(rows):
        pair = calls[2 * index : 2 * index + 2]
        assert sorted(pair) == sorted(bench.CASES.values())
        modules = [module for _, module in pair]
        assert row == {modules[0]: 2 * index + 1, modules[1]: 2 * index + 2}
    first = [module for _, module in calls[::2]]
    assert first.count("aegis") == first.count("cryptography") == len(rows) / 2


@pytest.mark.req("NFR-006")
def test_import_time_covers_the_whole_import():
    # Fails if the clock starts late or if the module is loaded before it starts.
    statement = """
import sys, time
assert "cryptography" not in sys.modules
time.sleep(0.05)
import cryptography
"""
    elapsed = load("bench_import").measure_import(statement, "cryptography")
    assert elapsed >= 20_000_000


@pytest.mark.req("NFR-006")
def test_import_reference_loads_what_aegis_loads():
    def loaded(statement):
        code = f"import sys\n{statement}\nprint(*sorted(sys.modules))"
        child = subprocess.run(  # noqa: S603 — fixed interpreter and literal script
            [sys.executable, "-c", code], capture_output=True, text=True, check=True
        )
        return set(child.stdout.split())

    cases = load("bench_import").CASES
    ours, reference = (loaded(cases[name][0]) for name in ("aegis", "cryptography"))
    assert "aegis" in ours - reference
    assert reference <= ours
    assert not {name for name in ours - reference if "cryptography" in name}
