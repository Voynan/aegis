"""In-memory workloads for the paired P1 and P2 measurements."""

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


def _public_case(vault, operation, data):
    size = len(data)
    encoded_size = 139 + size + 16 * (size // _SEGMENT)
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
        return _raw_case(operation, data), _public_case(vault, operation, data)

    return prepare
