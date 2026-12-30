"""End-to-end container properties through the push and bytes APIs."""

from io import BytesIO

import pytest
from hypothesis import HealthCheck, assume, example, given, settings
from hypothesis import strategies as st

from aegis import (
    BytesKey,
    CallerHeld,
    ContextMismatch,
    KeyMismatch,
    UsageError,
    Vault,
)
from aegis.context import canonicalize

VALUES = st.one_of(
    st.text(),
    st.binary(),
    st.integers(-(2**63), 2**63 - 1),
    st.booleans(),
    st.none(),
)
CONTEXTS = st.dictionaries(st.text(), VALUES, max_size=4)
BOUNDARIES = (0, 1, 15, 16, 17, 65535, 65536, 65537, 131071, 131072, 131073)


@pytest.mark.req("US-011.AC4")
@pytest.mark.parametrize("mode", ["caller", "local", "external"])
@pytest.mark.parametrize("size", BOUNDARIES)
def test_public_roundtrip(custody_source, size, mode):
    vault = Vault(key=custody_source[mode])
    data = b"S" * size
    src, dst = BytesIO(data), BytesIO()
    receipt = vault.seal(src, dst, context={"id": 1})
    blob = dst.getvalue()
    assert not src.closed
    header_len = 105 + int.from_bytes(blob[103:105], "big")
    assert len(blob) == header_len + size + 16 * max(1, (size + 65535) // 65536)
    assert vault.unseal_bytes(blob, context={"id": 1}, key=receipt.key) == data
    with pytest.raises(ContextMismatch):
        vault.unseal_bytes(blob, context={}, key=receipt.key)
    with pytest.raises(KeyMismatch):
        vault.unseal_bytes(
            blob[:39] + bytes([blob[39] ^ 1]) + blob[40:],
            context={"id": 1},
            key=receipt.key,
        )
    if mode != "caller":
        assert (
            vault.unseal_bytes(vault.seal_bytes(data, context={}), context={}) == data
        )


@pytest.mark.req("US-011.AC4")
def test_public_roundtrip_caller_refuses_bytes(monkeypatch):
    from aegis import vault

    monkeypatch.setattr(vault, "urandom", lambda n: pytest.fail("unexpected draw"))
    with pytest.raises(UsageError):
        Vault(key=CallerHeld()).seal_bytes(b"data", context={})


@pytest.mark.req("US-011.AC4")
@given(
    st.binary(max_size=200000),
    st.dictionaries(st.text(), st.one_of(st.binary(), st.booleans(), st.none())),
)
def test_public_roundtrip_generated(data, context):
    vault = Vault(key=BytesKey(bytes(range(32))))
    assert (
        vault.unseal_bytes(vault.seal_bytes(data, context=context), context=context)
        == data
    )


@pytest.mark.req("US-011.AC7")
@pytest.mark.parametrize("mode", ["caller", "local", "external"])
@settings(suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(sealed=CONTEXTS, opened=CONTEXTS)
@example(sealed={"id": 1}, opened={"id": True})
@example(sealed={"id": "1"}, opened={"id": b"1"})
@example(sealed={}, opened={"": None})
def test_other_contexts_are_refused(custody_source, mode, sealed, opened):
    assume(canonicalize(sealed) != canonicalize(opened))
    vault = Vault(key=custody_source[mode])
    dst = BytesIO()
    receipt = vault.seal(BytesIO(b"data"), dst, context=sealed)
    blob, out = dst.getvalue(), BytesIO()
    src = BytesIO(blob)
    with pytest.raises(ContextMismatch):
        vault.unseal(src, out, context=opened, key=receipt.key)
    assert src.tell() == len(blob) - len(b"data") - 16
    assert not out.getvalue()
    assert vault.unseal_bytes(blob, context=sealed, key=receipt.key) == b"data"
