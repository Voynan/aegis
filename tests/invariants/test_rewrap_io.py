from io import BytesIO

import pytest

from aegis import BytesKey, UsageError, Vault, stream

KEY = bytes(range(32))
VAULT = Vault(key=BytesKey(KEY))


@pytest.mark.req("US-015.AC4")
def test_rewrap_io(fragmented_reader, partial_sink, monkeypatch):
    damaged = bytearray(VAULT.seal_bytes(bytes(65537), context={}))
    damaged[-1] ^= 1
    src = fragmented_reader(bytes(damaged), [1, 3, 513])
    sink = partial_sink(1)
    src.close = sink.close = lambda: pytest.fail("closed caller-owned stream")
    monkeypatch.setattr(
        stream, "decrypt_chunk", lambda *a, **kw: pytest.fail("decrypted")
    )
    read = src.read
    eof = False

    def bounded(size):
        nonlocal eof
        assert not eof
        assert size <= 65536
        part = read(size)
        eof = not part
        return part

    src.read = bounded
    Vault(key=BytesKey(bytes(range(100, 132)), previous=[KEY])).rewrap(src, sink)
    assert eof
    assert bytes(sink.data)[139:] == damaged[139:]


@pytest.mark.req("US-015.AC4")
@pytest.mark.parametrize(
    "fault",
    ["alias", "text", "none", "excess", "zero", "over", "blocked", "late", "boolean"],
)
def test_rewrap_io_errors(fault):
    blob = VAULT.seal_bytes(b"payload", context={})
    src, dst = BytesIO(blob), BytesIO()
    if fault == "alias":
        with pytest.raises(UsageError) as exc:
            VAULT.rewrap(src, src)
        assert exc.value.reason == "same_stream"
        assert src.tell() == 0
        return

    if fault in {"text", "none", "excess"}:
        read = src.read
        src.read = lambda n: (
            read(n)
            if src.tell() < 139
            else {"text": "x", "none": None, "excess": bytes(n + 1)}[fault]
        )
        reason = "invalid_read"
    else:
        write = dst.write

        def reject(data):
            if not dst.tell():
                return write(data)
            if fault == "late":
                raise PermissionError
            if fault == "boolean":
                return True
            return {"zero": 0, "over": len(data) + 1, "blocked": None}[fault]

        dst.write = reject
        reason = "invalid_write"
    if fault == "late":
        with pytest.raises(PermissionError):
            VAULT.rewrap(src, dst)
    else:
        with pytest.raises(UsageError) as exc:
            VAULT.rewrap(src, dst)
        assert exc.value.reason == reason
    assert dst.getvalue() == blob[:139]
