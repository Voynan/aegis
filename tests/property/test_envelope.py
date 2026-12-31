"""The key schedule against its definition in docs/file-format.md §§ 3.2 and 3.6."""

import pytest
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from hypothesis import given
from hypothesis import strategies as st

from aegis import envelope

BYTES32 = st.binary(min_size=32, max_size=32)


@pytest.mark.req("US-007.AC1")
@given(dek=BYTES32, salt=BYTES32, digest=BYTES32)
def test_schedule_matches_the_format(dek, salt, digest):
    def output(info, length):
        return HKDF(SHA256(), length, salt, info).derive(dek)

    expected = (
        output(b"aegis-body-key-v2", 32),
        output(b"aegis-nonce-prefix-v2", 7),
        output(b"aegis-commitment-v2", 32),
        output(b"aegis-context-v2" + digest, 32),
    )
    assert tuple(map(bytes, envelope.schedule(dek, salt, digest))) == expected
    assert envelope.commitment(dek, salt) == expected[2]
