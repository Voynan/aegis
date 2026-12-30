from io import BytesIO

import pytest

from aegis import (
    BytesKey,
    ConfigurationError,
    KeyMismatch,
    MalformedHeader,
    RotationResult,
    UnknownKek,
    UsageError,
    Vault,
    rotate,
)
from aegis import format as fmt

OLD = bytes(range(32))
NEW = bytes(range(100, 132))
DATA = bytes(65537)
CTX = {"part": 1}


class InconsistentBytes(bytes):
    def __len__(self):
        return super().__len__() - 1


@pytest.mark.req("US-011.AC3")
def test_provider_id_size(rotating_kms):
    _, ring, _ = rotating_kms
    ring.key_id = InconsistentBytes(b"K" * 17)
    with pytest.raises(ConfigurationError) as exc:
        Vault(key=ring)
    assert exc.value.field == "key_id"


@pytest.mark.req("US-015.AC2", "US-016.AC1", "US-016.AC4")
@pytest.mark.parametrize("operation", ["rotate", "rewrap"])
@pytest.mark.parametrize(
    ("fault", "error", "reason"),
    [
        ("payload", UsageError, "invalid_wrap"),
        ("key_id", UsageError, "invalid_wrap"),
        ("dek", KeyMismatch, "unwrap"),
        ("oversize", UsageError, "invalid_wrap"),
        ("undersize", UsageError, "invalid_wrap"),
    ],
)
def test_rotation_record_size(
    tmp_path, rotating_kms, monkeypatch, operation, fault, error, reason
):
    old, ring, _ = rotating_kms
    before = old.seal_bytes(DATA, context=CTX)
    path = tmp_path / "sealed"
    path.write_bytes(before)
    src, dst = BytesIO(before), BytesIO()
    vault = Vault(key=ring)
    if fault == "payload":
        ring.wrap = lambda *_: (ring.key_id, InconsistentBytes(bytes(64)))
    elif fault == "key_id":
        ring.wrap = lambda *_: (InconsistentBytes(b"K" * 17), b"x")
    elif fault == "dek":
        ring.unwrap = lambda *_: InconsistentBytes(bytes(33))
    else:
        encode = fmt.Header.to_bytes

        def malformed(header):
            encoded = encode(header)
            if header.record.key_id != ring.key_id:
                return encoded
            return encoded + b"x" if fault == "oversize" else encoded[:-1]

        monkeypatch.setattr(fmt.Header, "to_bytes", malformed)
    call, args = (
        (vault.rotate, (path,)) if operation == "rotate" else (vault.rewrap, (src, dst))
    )
    with pytest.raises(error) as exc:
        call(*args)
    assert type(exc.value) is error
    assert exc.value.reason == reason
    assert dst.getvalue() == b""
    assert path.read_bytes() == before
    assert list(tmp_path.iterdir()) == [path]


@pytest.fixture
def protected_path(tmp_path, monkeypatch):
    def forbidden(*args):
        pytest.fail("attempted to change a protected file")

    monkeypatch.setattr(rotate, "_commit", forbidden)
    monkeypatch.setattr(rotate, "_write_record", forbidden)
    return tmp_path / "sealed"


@pytest.mark.req("US-016.AC1")
@pytest.mark.parametrize("mode", ["local", "external", "caller"])
def test_rotate_unchanged(protected_path, mode, rotating_kms, custody_source):
    _, ring, current = rotating_kms
    sender = current if mode == "external" else Vault(key=custody_source[mode])
    vault = sender if mode == "local" else Vault(key=ring)
    dst = BytesIO()
    sender.seal(BytesIO(DATA), dst, context=CTX)
    protected_path.write_bytes(dst.getvalue())
    expected = "skipped_caller_held" if mode == "caller" else "already_current"
    assert vault.rotate(str(protected_path)) == RotationResult(expected, False)
    assert protected_path.read_bytes() == dst.getvalue()
    assert list(protected_path.parent.iterdir()) == [protected_path]
    assert len(ring.opened) == (1 if mode == "external" else 0)


@pytest.mark.req("US-016.AC1")
@pytest.mark.parametrize(
    ("fault", "error", "reason"),
    [
        ("core", MalformedHeader, "invalid"),
        ("short", MalformedHeader, "short"),
        ("id", UnknownKek, "unknown_kek"),
        ("forged", KeyMismatch, "unwrap"),
        ("tag", KeyMismatch, "unwrap"),
        ("capacity", UsageError, "capacity"),
        ("commitment", KeyMismatch, "commitment"),
        ("payload", UsageError, "invalid_wrap"),
    ],
)
def test_rotate_rejection(protected_path, rotating_kms, fault, error, reason):
    old, ring, current = rotating_kms
    sender = current if fault == "commitment" else old
    blob = bytearray(sender.seal_bytes(DATA, context=CTX))
    if fault == "core":
        blob[6] = 3
    elif fault == "short":
        del blob[186:]
    elif fault == "id":
        blob[105] ^= 1
    elif fault == "forged":
        blob[105:121] = ring.key_id
    elif fault == "tag":
        blob[123] ^= 1
    elif fault == "capacity":
        ring.capacity += 1
    elif fault == "commitment":
        ring.unwrap = lambda *_: bytes(32)
    else:
        ring.wrap = lambda *_: (ring.key_id, bytes(65))
    protected_path.write_bytes(blob)
    with pytest.raises(error) as exc:
        Vault(key=ring).rotate(protected_path)
    assert type(exc.value) is error
    assert exc.value.reason == reason
    assert protected_path.read_bytes() == blob
    assert list(protected_path.parent.iterdir()) == [protected_path]


@pytest.mark.req("US-016.AC2")
@pytest.mark.parametrize("n", [66, 82])
def test_rotate_replaces_record(tmp_path, rotating_kms, n):
    if n == 66:
        old = Vault(key=BytesKey(OLD))
        vault = Vault(key=BytesKey(NEW, previous=[OLD]))
        current = Vault(key=BytesKey(NEW))
    else:
        old, ring, current = rotating_kms
        vault = Vault(key=ring)
    path = tmp_path / "sealed"
    before = old.seal_bytes(DATA, context=CTX)
    path.write_bytes(before)
    assert vault.rotate(path) == RotationResult("rotated", False)
    after = path.read_bytes()
    assert after[:105] == before[:105]
    assert after[105 : 105 + n] != before[105 : 105 + n]
    assert after[105 + n :] == before[105 + n :]
    assert current.unseal_bytes(after, context=CTX) == DATA
    with pytest.raises(UnknownKek):
        old.unseal_bytes(after, context=CTX)
    assert vault.rotate(path) == RotationResult("already_current", False)
    assert path.read_bytes() == after
    assert list(tmp_path.iterdir()) == [path]
