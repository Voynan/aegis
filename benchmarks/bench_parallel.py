"""Measure aggregate throughput of independent whole seals for P11."""

from concurrent.futures import ThreadPoolExecutor
from io import BytesIO
from statistics import median
from time import perf_counter_ns, process_time_ns

import cryptography
import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from aegis import BytesKey, Vault

ROUNDS = 12  # even, so that each side of the ratio runs first equally often


class _Counter:
    size = 0

    def write(self, data):
        """Discard each write after counting its bytes."""
        self.size += len(data)
        return len(data)


def _measure(jobs):
    with ThreadPoolExecutor(max_workers=len(jobs)) as pool:
        start = perf_counter_ns()
        cpu = process_time_ns()
        futures = [pool.submit(job) for job in jobs]
        sizes = [future.result() for future in futures]
        cpu_ns = process_time_ns() - cpu
        wall_ns = perf_counter_ns() - start
    return sum(sizes), wall_ns, cpu_ns


def measure_workers(workers: int, size: int) -> tuple[int, int, int]:
    """Return total plaintext bytes, elapsed nanoseconds and CPU nanoseconds."""
    vault = Vault(key=BytesKey(Vault.generate_kek()))
    data = b"x" * size

    def prepare():
        src, dst = BytesIO(data), _Counter()

        def seal():
            receipt = vault.seal(src, dst, context={})
            assert src.tell() == receipt.size == size
            assert dst.size == 171 + size + 16 * max(1, (size + 65535) // 65536)
            return receipt.size

        return seal

    return _measure([prepare() for _ in range(workers)])


def measure_raw_workers(workers: int, size: int) -> tuple[int, int, int]:
    """Return bytes and both timings for raw AES-GCM.

    All workers share one segment, so this is the ceiling of the cipher. It does
    not include the memory bandwidth that whole seals also need.
    """
    segment = bytes(65_536)
    assert size > 0
    assert size % len(segment) == 0
    nonces = [index.to_bytes(12, "big") for index in range(size // len(segment))]

    def prepare():
        cipher = AESGCM(Vault.generate_kek())

        def encrypt():
            count = sum(len(cipher.encrypt(n, segment, None)) - 16 for n in nonces)
            assert count == size
            return count

        return encrypt

    return _measure([prepare() for _ in range(workers)])


def measure_same_job(workers: int, size: int) -> tuple[int, int, int]:
    """Return bytes and both timings for cryptography doing the work of a seal.

    Each worker reads, encrypts and writes its own stream, and allocates each output,
    like a whole seal. It has no header, associated data, read-ahead or final flag.
    """
    data = b"x" * size

    def prepare():
        src, dst, cipher = BytesIO(data), _Counter(), AESGCM(Vault.generate_kek())

        def encrypt():
            index = 0
            while segment := src.read(65_536):
                dst.write(cipher.encrypt(index.to_bytes(12, "big"), segment, None))
                index += 1
            assert src.tell() == size
            return size

        return encrypt

    return _measure([prepare() for _ in range(workers)])


MEASURES = {
    "seal": measure_workers,
    "same_job": measure_same_job,
    "raw": measure_raw_workers,
}


def _round(order):
    """Time every measure with one worker, then every measure with four."""
    results = {name: [] for name in order}
    for workers in (1, 4):
        for name in order:
            results[name].append(MEASURES[name](workers, 512 * 2**20))
    return {"order": order, **results}


def _rounds():
    """Repeat the rounds, swapping which side of the ratio runs first."""
    orders = ["seal", "same_job", "raw"], ["same_job", "seal", "raw"]
    return [_round(orders[index % 2]) for index in range(ROUNDS)]


def summarize(samples):
    """Reduce the rounds to the P11 ratio and the reported speedups."""

    def speedups(name):
        # Four workers do four times the bytes, so equal wall times mean 4.
        return [4 * row[name][0][1] / row[name][1][1] for row in samples]

    values = {
        # Both sides process the same bytes, so the wall times give the ratio.
        "ratio": [row["same_job"][1][1] / row["seal"][1][1] for row in samples],
        "speedup": speedups("seal"),
        "same_job_speedup": speedups("same_job"),
        "raw_speedup": speedups("raw"),
    }
    return {name: median(value) for name, value in values.items()} | {
        f"{name}s": value for name, value in values.items()
    }


@pytest.mark.req("NFR-005")
def test_parallel_seal(benchmark):
    """Report whole seals relative to cryptography on the same job."""
    for measure in MEASURES.values():
        for workers in (1, 4):
            assert measure(workers, 16 * 2**20)[0] == workers * 16 * 2**20
    samples = benchmark.pedantic(_rounds, rounds=1, iterations=1)
    assert len(samples) == ROUNDS >= 12
    orders = [row["order"][:2] for row in samples[:2]]
    assert orders == [["seal", "same_job"], ["same_job", "seal"]]
    for row in samples:
        for name in MEASURES:
            assert [count for count, _, _ in row[name]] == [2**29, 2**31]
            assert all(min(wall, cpu) > 0 for _, wall, cpu in row[name])
    benchmark.extra_info.update(
        samples=samples, cryptography=cryptography.__version__, **summarize(samples)
    )
