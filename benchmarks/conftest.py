"""In-memory workloads for the P1 and P2 measurements."""

from io import BytesIO

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from aegis import BytesKey, Vault

_SEGMENT = 65_536


class _Counter:
    size = 0

    def write(self, data):
        """Count bytes while discarding the output."""
        self.size += len(data)
        return len(data)


def _raw_case(operation, data):
    plain = memoryview(data)
    segments = [
        (index.to_bytes(12, "big"), plain[offset : offset + _SEGMENT])
        for index, offset in enumerate(range(0, len(data), _SEGMENT))
    ]
    if operation == "seal":

        def seal():
            cipher = AESGCM(Vault.generate_kek())
            return sum(
                len(cipher.encrypt(n, block, None)) - 16 for n, block in segments
            )

        return seal

    cipher = AESGCM(Vault.generate_kek())
    blocks = [(n, cipher.encrypt(n, block, None)) for n, block in segments]

    def unseal():
        return sum(len(cipher.decrypt(n, block, None)) for n, block in blocks)

    return unseal


def _same_job_case(operation, data):
    """`cryptography` alone reads, encrypts or decrypts, and writes a whole stream.

    It allocates each output, as Aegis does. It has no header, associated data,
    read-ahead or final flag.
    """
    size = len(data)
    cipher = AESGCM(Vault.generate_kek())
    block, step = _SEGMENT, cipher.encrypt
    if operation == "unseal":
        parts = [
            cipher.encrypt(index.to_bytes(12, "big"), data[at : at + _SEGMENT], None)
            for index, at in enumerate(range(0, size, _SEGMENT))
        ]
        data, block, step = b"".join(parts), _SEGMENT + 16, cipher.decrypt

    def run():
        src, dst, index = BytesIO(data), _Counter(), 0
        while part := src.read(block):
            dst.write(step(index.to_bytes(12, "big"), part, None))
            index += 1
        assert src.tell() == len(data)
        return dst.size if operation == "unseal" else dst.size - 16 * index

    return run


def _public_case(vault, operation, data):
    size = len(data)
    encoded_size = 171 + size + 16 * (size // _SEGMENT)
    if operation == "unseal":
        prepared = BytesIO()
        receipt = vault.seal(BytesIO(data), prepared, context={})
        assert receipt.size == size
        data = prepared.getvalue()
        assert len(data) == encoded_size

    def run():
        src, dst = BytesIO(data), _Counter()
        if operation == "seal":
            receipt = vault.seal(src, dst, context={})
            assert receipt.size == size
            assert dst.size == encoded_size
            consumed = receipt.size
        else:
            vault.unseal(src, dst, context={})
            consumed = dst.size
        assert src.tell() == len(data)
        assert src.read(1) == b""
        return consumed

    return run


@pytest.fixture
def throughput_case():
    """Prepare each direction before timing and check a small round trip."""
    vault = Vault(key=BytesKey(Vault.generate_kek()))
    sample = b"paired benchmark"
    sealed = vault.seal_bytes(sample, context={})
    assert vault.unseal_bytes(sealed, context={}) == sample

    def prepare(operation, size):
        assert operation in ("seal", "unseal")
        assert size > 0
        assert size % _SEGMENT == 0
        data = b"x" * size
        return {
            "public": _public_case(vault, operation, data),
            "same_job": _same_job_case(operation, data),
            "raw": _raw_case(operation, data),
        }

    return prepare
