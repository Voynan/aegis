"""Synthetic v2 values calculated from literal core bytes with Node HKDF and AES-GCM."""

import hmac
import pickle
from pickle import PicklingError

import pytest

from aegis import envelope
from aegis.errors import ContextMismatch, KeyMismatch
from aegis.format import Core, CustodyRecord, Header

KEK = bytes(range(32, 64))
SALT = bytes(range(128, 160))
KEY_ID = bytes.fromhex("67213dea0b731c07fe8093bce5bc8737")
# The hash of the canonical context {"file": 42}.
DIGEST = bytes.fromhex(
    "4be57076eb5edc0390614920665534b05f8d0ebccd3f10dc0dcad28a3b2dc1b8"
)
CASES = [
    (
        0,
        "29fd362fa44d46817287f99e31fb135151ecdcba0d8356d589d2cdd6946fff91",
        "0ac47a70d79c2e",
        "81bd688f3e50e10def2f185d35a8bb4d987a172c0afa7b094d23753433d4607d",
        "3bd7f7cb5062750df1e051adfc4d116e8ea5fc30c2be3e301cec8a23ab17cde1",
        "4dfa2b74abe60aa8d327482493f14493bc33ec2e181ad9253f1ba7f552c7651a40711c1b3b68d0f68e1c0ecc99050df0",
    ),
    (
        64,
        "959001f8fb95f344a1aec875a6d5fa6afcc45fc0373e7fcdc473f9e6c92770d0",
        "c7e15838dd8c91",
        "87649f3a0628ad9f7cccecc6df251331a6c769c35f53739f40d5ae76eb59a6f2",
        "e85a30571385e1c5e6c4aca18119b7beb10c9b0d8800760c29618a1893aa2e6a",
        "88c46d340bf58be60bd5ea2e6a7120b438153f58597d47a9bc2554058b5c5f3a2ef0cc041605355392ba4b5f95624d0a",
    ),
]


@pytest.fixture(params=CASES, ids=["A", "B"])
def case(request):
    start, body, prefix, commitment, tag, wrap = request.param
    expected = tuple(bytes.fromhex(value) for value in (body, prefix, commitment))
    core = Core(1, SALT, expected[2], bytes.fromhex(tag), 66)
    return bytes(range(start, start + 32)), expected, core, bytes.fromhex(wrap)


@pytest.mark.req("US-007.AC1")
def test_schedule_literals(case):
    dek, expected, core, _ = case
    keys = envelope.schedule(dek, SALT, DIGEST)
    assert tuple(map(bytes, keys)) == (*expected, core.context_tag)
    assert tuple(map(bytes, (keys.body_key, keys.nonce_prefix))) == expected[:2]
    # The header holds the commitment, so it is not a secret.
    assert keys.commitment == expected[2]


@pytest.mark.req("US-007.AC1")
def test_commitment_alone(case):
    dek, expected, _, _ = case
    assert envelope.commitment(dek, SALT) == expected[2]


@pytest.mark.req("NFR-002")
def test_schedule_extracts_once(monkeypatch, case):
    dek, expected, core, _ = case
    real, calls = envelope.HKDF, []

    class Counted:
        """Count the two ways to run the first step of HKDF, and do the real work."""

        def __new__(cls, *args):
            calls.append("whole derivation")
            return real(*args)

        @staticmethod
        def extract(*args):
            calls.append("extract")
            return real.extract(*args)

    monkeypatch.setattr(envelope, "HKDF", Counted)
    keys = envelope.schedule(dek, SALT, DIGEST)
    assert calls == ["extract"]
    assert tuple(map(bytes, keys)) == (*expected, core.context_tag)


@pytest.mark.req("US-007.AC1")
def test_schedule_rendering(case):
    dek, expected, _, _ = case
    keys = envelope.schedule(dek, SALT, DIGEST)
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


@pytest.mark.req("US-007.AC7")
@pytest.mark.parametrize("offset", [None, 0, 31])
def test_context_comparison(monkeypatch, offset):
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
        with pytest.raises(ContextMismatch):
            envelope.check_context(actual, bytes(expected))
    else:
        assert envelope.check_context(actual, actual) is None
    assert seen == [(actual, bytes(expected))]


@pytest.mark.req("US-007.AC6")
def test_context_tag(case):
    dek, _, core, _ = case
    keys = envelope.schedule(dek, SALT, DIGEST)
    # The header holds the tag, so it is not a secret.
    assert keys.context_tag == core.context_tag


@pytest.mark.req("US-007.AC3")
def test_kek_id():
    assert envelope.kek_id(KEK) == KEY_ID


@pytest.mark.req("US-007.AC3")
def test_wrap_local_payload(case):
    dek, _, core, expected = case
    assert envelope.wrap_local(KEK, core, dek) == expected
    other_start = 64 if dek[0] == 0 else 0
    other = bytes(range(other_start, other_start + 32))
    other_core = Core(1, SALT, envelope.commitment(other, SALT), core.context_tag, 66)
    envelope.wrap_local(KEK, other_core, other)
    payload = envelope.wrap_local(KEK, core, dek)
    assert Header(core, CustodyRecord(KEY_ID, payload)).to_bytes()[105:] == (
        KEY_ID + bytes.fromhex("0030") + expected
    )


@pytest.mark.req("US-007.AC4")
def test_unwrap_local_literals(case):
    dek, _, core, expected = case
    assert bytes(envelope.unwrap_local(KEK, core, expected)) == dek


@pytest.mark.req("US-007.AC4")
@pytest.mark.parametrize("transplant", [False, True])
def test_unwrap_local_rejection(case, transplant):
    dek, _, core, payload = case
    if transplant:
        other = CASES[0 if dek[0] else 1]
        core = Core(1, SALT, bytes.fromhex(other[3]), bytes.fromhex(other[4]), 66)
    else:
        payload = payload[:-1] + bytes([payload[-1] ^ 1])
    with pytest.raises(KeyMismatch) as caught:
        envelope.unwrap_local(KEK, core, payload)
    assert caught.value.reason == "unwrap"
    for secret in (dek, KEK):
        assert secret.hex() not in str(caught.value)
        assert repr(secret) not in repr(caught.value)


@pytest.mark.req("US-007.AC8")
def test_secret_renders_redacted():
    key = envelope.Secret(KEK)
    assert type(bytes(key)) is bytes
    assert bytes(key) == KEK
    assert len(key) == 32
    assert repr(key) == str(key) == f"{key}" == "<redacted>"
    assert repr([key]) == "[<redacted>]"


@pytest.mark.req("US-013.AC6")
def test_secret_is_not_readable():
    key = envelope.Secret(KEK)
    # Some trackers print the content of bytes and text without calling repr().
    assert not isinstance(key, (bytes, bytearray, str))
    with pytest.raises(TypeError):
        memoryview(key)
    with pytest.raises(TypeError):
        iter(key)
    with pytest.raises((TypeError, AttributeError, PicklingError)):
        pickle.dumps(key)


@pytest.mark.req("US-013.AC6")
def test_secret_equality():
    key = envelope.Secret(KEK)
    assert key == envelope.Secret(KEK)
    assert key != envelope.Secret(SALT)
    assert key != envelope.Secret(KEK[:-1])
    assert key != KEK
    with pytest.raises(TypeError):
        hash(key)


@pytest.mark.req("US-007.AC8")
@pytest.mark.parametrize(
    "value",
    [
        None,
        "x" * 32,
        bytearray(32),
        memoryview(bytes(32)),
        type("Other", (bytes,), {})(bytes(32)),
    ],
    ids=["none", "str", "bytearray", "memoryview", "subclass"],
)
def test_redact_refuses_other_types(value):
    assert bytes(envelope.redact(value)) == b""


@pytest.mark.req("US-007.AC8")
def test_redact_keeps_bytes():
    result = envelope.redact(KEK)
    assert type(result) is envelope.Secret
    assert bytes(result) == KEK
