from io import BytesIO

import pytest

from aegis import BytesKey, KeyMismatch, RotationResult, UnknownKek, UsageError, Vault

OLD = bytes(range(32))
NEW = bytes(range(100, 132))
DATA = b"x" * 65537
CTX = {"file": 7}


@pytest.mark.req("US-015.AC1")
def test_rewrap_local():
    old = Vault(key=BytesKey(OLD))
    before = old.seal_bytes(DATA, context=CTX)
    src, dst = BytesIO(before), BytesIO()
    result = Vault(key=BytesKey(NEW, previous=[OLD])).rewrap(src, dst)
    after = dst.getvalue()
    assert result == RotationResult("rotated", False)
    assert after[:73] == before[:73]
    assert after[139:] == before[139:]
    assert after[73:139] != before[73:139]
    assert Vault(key=BytesKey(NEW)).unseal_bytes(after, context=CTX) == DATA
    with pytest.raises(UnknownKek):
        old.unseal_bytes(after, context=CTX)


@pytest.mark.req("US-015.AC2")
def test_rewrap_external(rotating_kms):
    from hashlib import sha256

    old, ring, current = rotating_kms
    before = old.seal_bytes(DATA, context=CTX)
    dst = BytesIO()
    result = Vault(key=ring).rewrap(BytesIO(before), dst)
    after = dst.getvalue()
    assert result == RotationResult("rotated", False)
    aad = sha256(b"aegis-custody-v1\0" + before[:73]).digest()
    assert ring.opened == [(before[73:89], before[91:100], aad)]
    assert after[:73] == before[:73]
    assert after[155:] == before[155:]
    assert after[73:89] == ring.key_id
    assert after[89:91] == b"\0\t"
    assert after[100:155] == bytes(55)
    assert current.unseal_bytes(after, context=CTX) == DATA


@pytest.mark.req("US-015.AC2")
@pytest.mark.parametrize(
    ("fault", "error", "reason"),
    [
        ("id", UnknownKek, "unknown_kek"),
        ("current", KeyMismatch, "unwrap"),
        ("short", KeyMismatch, "unwrap"),
        ("wrong", KeyMismatch, "commitment"),
        ("smaller", UsageError, "capacity"),
        ("larger", UsageError, "capacity"),
        ("empty", UsageError, "invalid_wrap"),
        ("excess", UsageError, "invalid_wrap"),
        ("text", UsageError, "invalid_wrap"),
        ("outage", PermissionError, None),
    ],
)
def test_rewrap_rejects_record(rotating_kms, fault, error, reason):
    old, ring, current = rotating_kms
    sender = current if fault in {"current", "wrong"} else old
    blob = bytearray(sender.seal_bytes(DATA, context=CTX))
    outage = PermissionError()
    if fault == "id":
        blob[73] ^= 1
    elif fault == "current":
        blob[91] ^= 1
    elif fault in {"short", "wrong"}:
        ring.unwrap = lambda *_: bytes(31 if fault == "short" else 32)
    elif fault in {"larger", "smaller"}:
        ring.capacity += 1 if fault == "larger" else -1
    elif fault == "outage":

        def unavailable(*args):
            raise outage

        ring.unwrap = unavailable
    else:
        ring.wrap = lambda *_: {"empty": b"", "excess": bytes(65), "text": "x"}[fault]
    src, dst = BytesIO(blob), BytesIO()
    with pytest.raises(error) as exc:
        Vault(key=ring).rewrap(src, dst)
    assert type(exc.value) is error
    if reason is None:
        assert exc.value is outage
    else:
        assert exc.value.reason == reason
    assert src.tell() == 155
    assert dst.getvalue() == b""


@pytest.mark.req("US-015.AC2")
def test_rewrap_rejects_record_local_tag():
    vault = Vault(key=BytesKey(NEW))
    damaged = bytearray(vault.seal_bytes(DATA, context=CTX))
    damaged[138] ^= 1
    src, dst = BytesIO(damaged), BytesIO()
    with pytest.raises(KeyMismatch) as exc:
        vault.rewrap(src, dst)
    assert exc.value.reason == "unwrap"
    assert src.tell() == 139
    assert dst.getvalue() == b""


@pytest.mark.req("US-015.AC3")
@pytest.mark.parametrize("mode", ["local", "external", "caller"])
@pytest.mark.parametrize("size", [0, 65537])
def test_rewrap_unchanged(mode, size, rotating_kms, custody_source, monkeypatch):
    _, ring, primary = rotating_kms
    sender = primary if mode == "external" else Vault(key=custody_source[mode])
    vault = sender if mode == "local" else Vault(key=ring)
    original, dst = BytesIO(), BytesIO()
    sender.seal(BytesIO(DATA[:size]), original, context=CTX)
    monkeypatch.setattr(Vault, "_wrap_record", lambda *_: pytest.fail("wrapped again"))
    result = vault.rewrap(BytesIO(original.getvalue()), dst)
    expected = "skipped_caller_held" if mode == "caller" else "already_current"
    assert result == RotationResult(expected, False)
    assert dst.getvalue() == original.getvalue()
    assert len(ring.opened) == (1 if mode == "external" else 0)
