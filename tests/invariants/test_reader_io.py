"""Decryption count limits for authenticated random reads."""

from io import BytesIO

import pytest

from aegis import BytesKey, UnsealFailed, Vault, stream


@pytest.mark.req("US-012.AC4")
def test_random_access_cost(monkeypatch):
    vault = Vault(key=BytesKey(bytes(range(32))))
    plain = bytes(3 * 65536 + 1)
    blob = vault.seal_bytes(plain, context={})
    calls = []
    decrypt = stream.decrypt_chunk

    def counted(*args, **kwargs):
        calls.append(kwargs["index"])
        return decrypt(*args, **kwargs)

    monkeypatch.setattr(stream, "decrypt_chunk", counted)
    reader = vault.unsealed(BytesIO(blob), context={})
    assert calls == [3]
    assert reader.seekable()
    for start, length in [
        (0, 0),
        (65535, 2),
        (0, 1),
        (65536, 131073),
        (196608, 100),
        (0, 65536),
    ]:
        calls.clear()
        reader.seek(start)
        assert reader.read(length) == plain[start : start + length]
        assert len(calls) <= (length + 65535) // 65536 + 1
        if length == 0:
            assert not calls
    damaged = bytearray(blob)
    damaged[139 + 65552] ^= 1
    with vault.unsealed(BytesIO(damaged), context={}) as opened:
        opened.seek(65536)
        with pytest.raises(UnsealFailed) as exc:
            opened.read(1)
        assert type(exc.value) is UnsealFailed
