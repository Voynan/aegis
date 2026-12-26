"""Measure aggregate throughput of independent whole seals for P11."""

from concurrent.futures import ThreadPoolExecutor
from io import BytesIO
from time import perf_counter_ns, process_time_ns

import cryptography
import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from aegis import BytesKey, Vault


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
    """Return bytes and both timings for raw encryption at the version floor."""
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


def _pair():
    return measure_workers(1, 512 * 2**20), measure_workers(4, 512 * 2**20)


@pytest.mark.req("NFR-005")
def test_parallel_seal(benchmark):
    """Check complete results for one worker and four before reporting speedup."""
    for workers in (1, 4):
        measure_workers(workers, 16 * 2**20)
    one, four = benchmark.pedantic(_pair, rounds=1, iterations=1)
    one_bytes, one_ns, one_cpu_ns = one
    four_bytes, four_ns, four_cpu_ns = four
    assert one_bytes == 512 * 2**20
    assert four_bytes == 4 * one_bytes
    assert min(one_ns, four_ns, one_cpu_ns, four_cpu_ns) > 0
    speedup = 4 * one_ns / four_ns
    assert speedup == pytest.approx((four_bytes / four_ns) / (one_bytes / one_ns))
    benchmark.extra_info.update(
        one_bytes=one_bytes,
        four_bytes=four_bytes,
        one_ns=one_ns,
        four_ns=four_ns,
        one_cpu_ns=one_cpu_ns,
        four_cpu_ns=four_cpu_ns,
        speedup=speedup,
        cryptography=cryptography.__version__,
    )
    for workers in (1, 4):
        count, wall_ns, cpu_ns = measure_raw_workers(workers, 16 * 2**20)
        assert count == workers * 16 * 2**20
        assert wall_ns > 0
        assert cpu_ns > 0
