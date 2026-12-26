"""Public streaming bytes consumed before output and on final failure."""

from io import BytesIO, StringIO

import pytest

from aegis import BytesKey, UnsealFailed, UsageError, Vault


@pytest.mark.req("US-011.AC5", "US-008.AC6")
def test_vault_first_byte(fragmented_reader):
    vault = Vault(key=BytesKey(bytes(range(32))))

    class Observer(BytesIO):
        def __init__(self, src):
            super().__init__()
            self.src = src
            self.positions = []

        def write(self, data):
            self.positions.append(self.src.position)
            return super().write(data)

    data = bytes(3 * 65536)
    src = fragmented_reader(data, [1, 257])
    sealed = Observer(src)
    vault.seal(src, sealed, context={})
    assert sealed.positions[0] == 0
    blob = sealed.getvalue()
    src = fragmented_reader(blob[:-1] + bytes([blob[-1] ^ 1]), [3, 211])
    dst = Observer(src)
    with pytest.raises(UnsealFailed) as exc:
        vault.unseal(src, dst, context={})
    assert type(exc.value) is UnsealFailed
    assert dst.getvalue() == data[: 2 * 65536]
    assert dst.positions[0] == 139 + 2 * 65552


@pytest.mark.req("US-011.AC5")
def test_vault_first_byte_bad_io():
    vault = Vault(key=BytesKey(bytes(range(32))))
    with pytest.raises(UsageError):
        vault.seal(StringIO("text"), BytesIO(), context={})

    class Sink:
        def write(self, data):
            return None

    with pytest.raises(UsageError):
        vault.seal(BytesIO(), Sink(), context={})


@pytest.mark.req("US-011.AC2")
@pytest.mark.parametrize("method", ["seal", "unseal"])
def test_same_stream_is_rejected_before_any_io(method, monkeypatch):
    from aegis import vault

    configured = Vault(key=BytesKey(bytes(range(32))))
    data = b"input"
    if method == "unseal":
        data = configured.seal_bytes(data, context={})
    source = BytesIO(data)
    draws = []
    draw = vault.urandom
    monkeypatch.setattr(vault, "urandom", lambda n: draws.append(n) or draw(n))
    with pytest.raises(UsageError) as exc:
        getattr(configured, method)(source, source, context={})
    assert exc.value.field == "dst"
    assert exc.value.reason == "same_stream"
    assert source.tell() == 0
    assert source.getvalue() == data
    assert not draws
