"""Compare one public operation on 1 KiB with `cryptography` alone, for P5."""

import hmac
from hashlib import sha256
from os import urandom  # noqa: TID251 — the reference draws what Aegis draws
from statistics import median, quantiles
from time import perf_counter_ns

import cryptography
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand

from aegis import BytesKey, Vault

PAIRS = 20_000  # even, so that each side of the ratio runs first equally often

# The reference takes nothing from Aegis: these are the values of docs/file-format.md.
_SHA256 = hashes.SHA256()
_CONTEXT_HASH = sha256(b"aegis-ctx-v2\x00").digest()  # the empty context
_OUTPUTS = (
    (b"aegis-body-key-v2", 32),
    (b"aegis-nonce-prefix-v2", 7),
    (b"aegis-commitment-v2", 32),
    (b"aegis-context-v2" + _CONTEXT_HASH, 32),
)
_ONLY_CHUNK = bytes(4) + b"\x01"


def _file_keys(dek, salt):
    prk = HKDF.extract(_SHA256, salt, dek)
    return [HKDFExpand(_SHA256, size, info).derive(prk) for info, size in _OUTPUTS]


def _custody(kek, core):
    """Return the cipher that wraps the data key, and its associated data."""
    digest = sha256(b"aegis-custody-v2\x00" + core).digest()
    info = b"aegis-dek-wrap-v2" + digest
    wrapping_key = HKDF(_SHA256, 32, core[7:39], info).derive(kek)
    key_id = sha256(b"aegis-kek-id\x00" + kek).digest()[:16]
    return AESGCM(wrapping_key), digest + key_id


def _body_aad(core):
    return sha256(b"aegis-hdr-v2\x00" + core).digest() + _CONTEXT_HASH


def reference_seal(kek, data):
    """Write a container of one chunk with `cryptography` and `hashlib` alone."""
    dek, salt = urandom(32), urandom(32)
    body_key, prefix, commitment, tag = _file_keys(dek, salt)
    core = b"AEG\x00\x02\x01\x01" + salt + commitment + tag + b"\x00\x42"
    cipher, aad = _custody(kek, core)
    record = aad[32:] + b"\x00\x30" + cipher.encrypt(bytes(12), dek, aad)
    nonce = prefix + _ONLY_CHUNK
    return core + record + AESGCM(body_key).encrypt(nonce, data, _body_aad(core))


def reference_unseal(kek, blob):
    """Open a container of one chunk, comparing what Aegis compares."""
    core = blob[:105]
    cipher, aad = _custody(kek, core)
    dek = cipher.decrypt(bytes(12), blob[123:171], aad)
    body_key, prefix, commitment, tag = _file_keys(dek, core[7:39])
    if not hmac.compare_digest(commitment, core[39:71]):
        raise ValueError
    if not hmac.compare_digest(tag, core[71:103]):
        raise ValueError
    nonce = prefix + _ONLY_CHUNK
    return AESGCM(body_key).decrypt(nonce, blob[171:], _body_aad(core))


def _pairs(public, reference):
    """Time both sides next to each other, swapping which one runs first."""
    public_ns, reference_ns = [], []
    sides = (public, public_ns), (reference, reference_ns)
    orders = sides, sides[::-1]
    for index in range(PAIRS):
        for run, samples in orders[index % 2]:
            start = perf_counter_ns()
            run()
            samples.append(perf_counter_ns() - start)
    return public_ns, reference_ns


def summarize(public_ns, reference_ns):
    """Reduce the pairs to the P5 verdicts and the times of both sides."""
    pairs = zip(reference_ns, public_ns, strict=True)
    p99, reference_p99 = (
        quantiles(samples, n=100)[-1] for samples in (public_ns, reference_ns)
    )
    return {
        "ratio": median(reference / public for reference, public in pairs),
        "p99_ratio": reference_p99 / p99,
        "p50_us": median(public_ns) / 1000,
        "p99_us": p99 / 1000,
        "reference_p50_us": median(reference_ns) / 1000,
        "reference_p99_us": reference_p99 / 1000,
    }


@pytest.mark.req("NFR-002")
@pytest.mark.parametrize("operation", ["seal", "unseal"])
def test_small_payload(benchmark, operation):
    """Record the ratio and the latency, and check both results outside the timing."""
    kek, data = Vault.generate_kek(), bytes(1024)
    vault = Vault(key=BytesKey(kek))
    blob = vault.seal_bytes(data, context={})
    assert reference_unseal(kek, blob) == data
    assert vault.unseal_bytes(reference_seal(kek, data), context={}) == data
    sides = {
        "seal": (
            lambda: vault.seal_bytes(data, context={}),
            lambda: reference_seal(kek, data),
        ),
        "unseal": (
            lambda: vault.unseal_bytes(blob, context={}),
            lambda: reference_unseal(kek, blob),
        ),
    }[operation]
    for _ in range(100):
        for run in sides:
            run()
    times = benchmark.pedantic(_pairs, args=sides, rounds=1, iterations=1)
    assert [len(samples) for samples in times] == [PAIRS] * 2
    benchmark.extra_info.update(
        operation=operation, cryptography=cryptography.__version__, **summarize(*times)
    )
