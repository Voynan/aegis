"""Measure aggregate throughput of independent whole seals for P11."""

from concurrent.futures import ThreadPoolExecutor
from io import BytesIO
from statistics import median
from time import perf_counter_ns, process_time_ns

import cryptography
import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from aegis import BytesKey, Vault

ROUNDS = 5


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
            assert dst.size == 139 + size + 16 * max(1, (size + 65535) // 65536)
            return receipt.size

        return seal

    return _measure([prepare() for _ in range(workers)])


def measure_raw_workers(workers: int, size: int) -> tuple[int, int, int]:
    """Return bytes and both timings for raw AES-GCM.

    Each worker reuses one segment, so this is the ceiling of the cipher. It does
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


MEASURES = (measure_workers, measure_raw_workers)


def _rounds():
    """Time seal x1, seal x4, raw x1 and raw x4, in that order, in every round."""
    return [
        [measure(workers, 512 * 2**20) for measure in MEASURES for workers in (1, 4)]
        for _ in range(ROUNDS)
    ]


def summarize(samples):
    """Reduce the rounds to the P11 verdict and its raw reference."""
    # Four workers do four times the bytes, so equal wall times mean a speedup of 4.
    speedups = [4 * one[1] / four[1] for one, four, _, _ in samples]
    raw_speedups = [4 * one[1] / four[1] for _, _, one, four in samples]
    return {
        "speedup": median(speedups),
        "speedups": speedups,
        "raw_speedup": median(raw_speedups),
        "raw_speedups": raw_speedups,
    }


@pytest.mark.req("NFR-005")
def test_parallel_seal(benchmark):
    """Report the median speedup of whole seals beside that of raw encryption."""
    for measure in MEASURES:
        for workers in (1, 4):
            assert measure(workers, 16 * 2**20)[0] == workers * 16 * 2**20
    samples = benchmark.pedantic(_rounds, rounds=1, iterations=1)
    assert len(samples) == ROUNDS >= 5
    for row in samples:
        assert [count for count, _, _ in row] == [2**29, 2**31, 2**29, 2**31]
        assert all(min(wall, cpu) > 0 for _, wall, cpu in row)
    benchmark.extra_info.update(
        samples=samples, cryptography=cryptography.__version__, **summarize(samples)
    )
