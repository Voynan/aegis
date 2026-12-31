"""Measure P13 inside fresh interpreters, excluding interpreter startup."""

import subprocess
import sys
from statistics import median

import cryptography
import pytest

ROUNDS = 20  # even, so that each case runs first equally often

REFERENCE_LIMIT_MS = 15  # on a slower host the whole run does not count (ADR-0088)

# What importing Aegis loads from cryptography. It shows how much of P13 is not ours.
REFERENCE = """
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
"""

CASES = {
    "aegis": ("import aegis", "aegis"),
    "cryptography": (REFERENCE, "cryptography"),
}


def measure_import(statement: str, module: str) -> int:
    """Return the time to run an import in a new process, in nanoseconds."""
    code = f"""
import sys
from time import perf_counter_ns
assert "aegis" not in sys.modules and "cryptography" not in sys.modules
start = perf_counter_ns()
{statement}
elapsed = perf_counter_ns() - start
assert "cryptography" in sys.modules
assert ("aegis" in sys.modules) == ({module!r} == "aegis")
print(elapsed)
"""
    child = subprocess.run(  # noqa: S603 — fixed interpreter and literal script
        [sys.executable, "-c", code], capture_output=True, text=True, check=True
    )
    return int(child.stdout)


def _batch():
    """Time both cases in every round, swapping which one runs first."""
    orders = list(CASES), list(CASES)[::-1]
    return [
        {name: measure_import(*CASES[name]) for name in orders[index % 2]}
        for index in range(ROUNDS)
    ]


def summarize(rows):
    """Reduce the rounds to P13, its reference and whether the host counts."""
    medians = {name: median(row[name] for row in rows) / 1_000_000 for name in CASES}
    reference = medians["cryptography"]
    return {
        "median_ms": medians["aegis"],
        "reference_ms": reference,
        "valid_host": reference <= REFERENCE_LIMIT_MS,
    }


@pytest.mark.req("NFR-006")
def test_import_latency(benchmark):
    """Report the median of independent cold imports."""
    rows = benchmark.pedantic(_batch, rounds=1, iterations=1)
    assert len(rows) == ROUNDS >= 20
    assert all(value > 0 for row in rows for value in row.values())
    benchmark.extra_info.update(
        samples_ns=rows, cryptography=cryptography.__version__, **summarize(rows)
    )
