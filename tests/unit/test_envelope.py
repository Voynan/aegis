"""Synthetic v1 values calculated from literal core bytes with Node HKDF and AES-GCM."""

import hmac

import pytest

from aegis import envelope
from aegis.errors import KeyMismatch
from aegis.format import Core, CustodyRecord, Header

KEK = bytes(range(32, 64))
SALT = bytes(range(128, 160))
KEY_ID = bytes.fromhex("67213dea0b731c07fe8093bce5bc8737")
CASES = [
    (
        0,
        "9bab09ded3876abe3545b2a33e749b5448a7a37f2a791fee6b9063c6f35f3cae",
        "248a3152d0c2f8",
        "0d933471f1fc1cb176a9cd1ef078593190917599d8b78a3a0c0fa5403280b722",
        "c7fb01822ca7c192c49ca2ab2cbc39a7e9caef5a4c72c620cb8b4edd221ef14500f5be2a3a0daacc880a2e09795c1f52",
    ),
    (
        64,
        "1432aa4e79aaed925ccf6cedf007d642295437fc27d7367e3c7118a8ea8df9b0",
        "3f862ffeadb8b6",
        "f21e48cfed731736e3e968e13697b930c09e0c35a6f98385387647923f1e0712",
        "09af6bde0348eed11940493fec0ea1cbd3c9bd7685058699d35676ccd8c8d97fbec1c54e6c642a4c69ec9654596c26ef",
    ),
]


@pytest.fixture(params=CASES, ids=["A", "B"])
def case(request):
    start, body, prefix, commitment, wrap = request.param
    expected = tuple(bytes.fromhex(value) for value in (body, prefix, commitment))
    core = Core(1, SALT, expected[2], 66)
    return bytes(range(start, start + 32)), expected, core, bytes.fromhex(wrap)


@pytest.mark.req("US-007.AC1")
def test_schedule_literals(case):
    dek, expected, _, _ = case
    keys = envelope.schedule(dek, SALT)
    assert tuple(keys) == expected
    assert (keys.body_key, keys.nonce_prefix, keys.commitment) == expected


@pytest.mark.req("US-007.AC1")
def test_schedule_rendering(case):
    dek, expected, _, _ = case
    keys = envelope.FileKeys(*expected)
    for rendered in (str(keys), repr(keys)):
        for secret in (dek, *expected[:2]):
            assert secret.hex() not in rendered
            assert repr(secret) not in rendered


@pytest.mark.req("US-007.AC2")
@pytest.mark.parametrize("offset", [None, 0, 31])
def test_commitment(monkeypatch, offset):
    original = hmac.compare_digest
    seen = []

    def compare(left, right):
        seen.append((left, right))
        return original(left, right)

    monkeypatch.setattr(hmac, "compare_digest", compare)
    actual = bytes(32)
    expected = bytearray(actual)
    if offset is not None:
        expected[offset] = 1
        with pytest.raises(KeyMismatch) as caught:
            envelope.check_commitment(actual, bytes(expected))
        assert caught.value.reason == "commitment"
    else:
        assert envelope.check_commitment(actual, actual) is None
    assert seen == [(actual, bytes(expected))]


@pytest.mark.req("US-007.AC3")
def test_kek_id():
    assert envelope.kek_id(KEK) == KEY_ID


@pytest.mark.req("US-007.AC3")
def test_wrap_local_payload(case):
    dek, _, core, expected = case
    assert envelope.wrap_local(KEK, core, dek) == expected
    other_start = 64 if dek[0] == 0 else 0
    other = bytes(range(other_start, other_start + 32))
    other_core = Core(1, SALT, envelope.schedule(other, SALT).commitment, 66)
    envelope.wrap_local(KEK, other_core, other)
    payload = envelope.wrap_local(KEK, core, dek)
    assert Header(core, CustodyRecord(KEY_ID, payload)).to_bytes()[73:] == (
        KEY_ID + bytes.fromhex("0030") + expected
    )


@pytest.mark.req("US-007.AC4")
def test_unwrap_local_literals(case):
    dek, _, core, expected = case
    assert envelope.unwrap_local(KEK, core, expected) == dek


@pytest.mark.req("US-007.AC4")
@pytest.mark.parametrize("transplant", [False, True])
def test_unwrap_local_rejection(case, transplant):
    dek, _, core, payload = case
    if transplant:
        other = CASES[0 if dek[0] else 1]
        core = Core(1, SALT, bytes.fromhex(other[3]), 66)
    else:
        payload = payload[:-1] + bytes([payload[-1] ^ 1])
    with pytest.raises(KeyMismatch) as caught:
        envelope.unwrap_local(KEK, core, payload)
    assert caught.value.reason == "unwrap"
    for secret in (dek, KEK):
        assert secret.hex() not in str(caught.value)
        assert repr(secret) not in repr(caught.value)
