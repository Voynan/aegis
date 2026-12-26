"""Bound Python allocations independently of input length (P3 and P4)."""

import tracemalloc
from contextlib import nullcontext

import pytest

from aegis import Vault

MIB = 1024 * 1024


class Synthetic:
    def __init__(self, size):
        self.remaining = size

    def read(self, size):
        assert 0 < size <= 65536
        count = min(self.remaining, size)
        self.remaining -= count
        return bytes(count)


class Discard:
    def write(self, data):
        return len(data)


class ForwardOnly:
    def __init__(self, source):
        self.read = source.read
        self.close = source.close


def exercise(vault, operation, src, size, key, path):
    if operation == "seal":
        assert vault.seal(src, Discard(), context={}).size == size
    elif operation == "unseal":
        vault.unseal(src, Discard(), context={}, key=key)
    elif operation == "rewrap":
        vault.rewrap(src, Discard())
    elif operation == "path":
        vault.unseal_to_path(src, path, context={}, key=key)
        assert path.stat().st_size == size
    else:
        if operation == "sealed":
            reader = vault.sealed(src, context={})
        else:
            reader = vault.unsealed(src, context={}, key=key)
        with reader:
            if operation == "seek":
                reader.seek(65535)
                assert reader.read(2) == bytes(2)
                reader.seek(0)
            count = 0
            while block := reader.read(65536):
                count += len(block)
            if operation == "sealed":
                assert reader.receipt.size == size
            else:
                assert count == size


def peak_bytes(vault, operation, size, tmp_path):
    path = tmp_path / "plaintext"
    encrypted = tmp_path / "container"
    sealing = operation in {"seal", "sealed"}
    key = None
    if not sealing:
        with encrypted.open("wb") as dst:
            key = vault.seal(Synthetic(size), dst, context={}).key
    try:
        with nullcontext(Synthetic(size)) if sealing else encrypted.open("rb") as src:
            if operation == "pipe":
                src = ForwardOnly(src)
            tracemalloc.start()
            try:
                exercise(vault, operation, src, size, key, path)
                return tracemalloc.get_traced_memory()[1]
            finally:
                tracemalloc.stop()
    finally:
        encrypted.unlink(missing_ok=True)
        path.unlink(missing_ok=True)


@pytest.mark.req("US-013.AC5")
@pytest.mark.slow
@pytest.mark.parametrize("mode", ["local", "caller", "external"])
@pytest.mark.parametrize(
    "operation", ["seal", "sealed", "unseal", "path", "pipe", "seek", "rewrap"]
)
def test_memory_bounds(operation, mode, custody_source, tmp_path, record_property):
    vault = Vault(key=custody_source[mode])
    peak_16 = peak_bytes(vault, operation, 16 * MIB, tmp_path)
    peak_512 = peak_bytes(vault, operation, 512 * MIB, tmp_path)
    record_property("peak_16", peak_16)
    record_property("peak_512", peak_512)
    # Architecture §7 allows two input blocks plus transient crypto and Python buffers.
    assert peak_512 <= MIB
    assert peak_512 - peak_16 <= 65536
