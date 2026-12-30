"""End-to-end container properties through the push and bytes APIs."""

from io import BytesIO

import pytest
from hypothesis import given
from hypothesis import strategies as st

from aegis import BytesKey, CallerHeld, KeyMismatch, UnsealFailed, UsageError, Vault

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
    with pytest.raises(UnsealFailed) as exc:
        vault.unseal_bytes(blob, context={}, key=receipt.key)
    assert type(exc.value) is UnsealFailed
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
