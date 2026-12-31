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
    envelope,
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


class ProviderBytes(bytes):
    """What a client library may return in place of plain bytes."""


@pytest.mark.req("US-011.AC3")
def test_provider_with_its_own_bytes_type(fake_kms):
    wrap, unwrap = fake_kms.wrap, fake_kms.unwrap
    fake_kms.key_id = ProviderBytes(fake_kms.key_id)
    fake_kms.wrap = lambda *args: tuple(map(ProviderBytes, wrap(*args)))
    fake_kms.unwrap = lambda *args: ProviderBytes(unwrap(*args))
    vault = Vault(key=fake_kms)
    receipt = vault.seal(BytesIO(DATA), dst := BytesIO(), context=CTX)
    assert type(receipt.key_id) is bytes
    assert vault.unseal_bytes(dst.getvalue(), context=CTX) == DATA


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
    if error is UsageError:
        assert exc.value.field == {"capacity": "key", "invalid_wrap": "payload"}[reason]
    assert dst.getvalue() == b""
    assert path.read_bytes() == before
    assert list(tmp_path.iterdir()) == [path]


def change(vault, operation, path, dst):
    if operation == "rotate":
        return vault.rotate(path)
    return vault.rewrap(BytesIO(path.read_bytes()), dst)


def broken_wrap(monkeypatch, ring, fault, outage):
    """Make the source, or the local wrap, return a record that does not open."""
    wrap, unwrap, wrap_local = ring.wrap, ring.unwrap, envelope.wrap_local
    results = {
        "lost byte": lambda dek, aad: (ring.key_id, wrap(dek, aad)[1][:-1]),
        "another key": lambda dek, aad: wrap(bytes(32), aad),
        "unknown id": lambda dek, aad: (b"?" * 16, wrap(dek, aad)[1]),
        "outage": wrap,
    }
    if fault == "local":

        def damaged(*args):
            payload = wrap_local(*args)
            # A fixed byte would already be there once in 256 runs.
            return payload[:-1] + bytes([payload[-1] ^ 1])

        monkeypatch.setattr(envelope, "wrap_local", damaged)
        return

    def refuse_new(key_id, payload, aad):
        if key_id == ring.key_id:
            raise outage
        return unwrap(key_id, payload, aad)

    ring.wrap = results[fault]
    if fault == "outage":
        ring.unwrap = refuse_new


@pytest.mark.req("US-016.AC7", "US-015.AC2")
@pytest.mark.parametrize("operation", ["rotate", "rewrap"])
@pytest.mark.parametrize(
    "fault", ["lost byte", "another key", "unknown id", "outage", "local"]
)
@pytest.mark.parametrize("check_wraps", [True, False])
def test_new_record_is_opened_first(
    tmp_path, rotating_kms, monkeypatch, operation, fault, check_wraps
):
    # The switch is for sealing. Rotation would replace a record that works.
    old, ring, _ = rotating_kms
    vault = Vault(key=ring, check_wraps=check_wraps)
    if fault == "local":
        old = Vault(key=BytesKey(OLD))
        vault = Vault(key=BytesKey(NEW, previous=[OLD]), check_wraps=check_wraps)
    before = old.seal_bytes(DATA, context=CTX)
    path, dst = tmp_path / "sealed", BytesIO()
    path.write_bytes(before)
    outage = PermissionError()
    broken_wrap(monkeypatch, ring, fault, outage)
    with pytest.raises(PermissionError if fault == "outage" else UsageError) as exc:
        change(vault, operation, path, dst)
    if fault == "outage":
        assert exc.value is outage
    else:
        assert (exc.value.field, exc.value.reason) == ("payload", "invalid_wrap")
        # The cause tells the author of the source what the new record failed.
        expected = UnknownKek if fault == "unknown id" else KeyMismatch
        assert type(exc.value.__cause__) is expected
    assert path.read_bytes() == before
    assert dst.getvalue() == b""
    assert list(tmp_path.iterdir()) == [path]
    assert old.unseal_bytes(before, context=CTX) == DATA


@pytest.mark.req("US-016.AC7", "US-015.AC2")
@pytest.mark.parametrize("operation", ["rotate", "rewrap"])
def test_old_key_id_is_refused(tmp_path, fake_kms, operation):
    # "rotated" would invite the user to delete a key that the file still needs.
    old = Vault(key=fake_kms)

    class Stuck(type(fake_kms)):
        key_id = b"C" * 16
        wrap, unwrap = fake_kms.wrap, fake_kms.unwrap

    before = old.seal_bytes(DATA, context=CTX)
    path, dst = tmp_path / "sealed", BytesIO()
    path.write_bytes(before)
    with pytest.raises(UsageError) as exc:
        change(Vault(key=Stuck()), operation, path, dst)
    assert (exc.value.field, exc.value.reason) == ("payload", "invalid_wrap")
    assert path.read_bytes() == before
    assert dst.getvalue() == b""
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
    assert vault.rotate(str(protected_path)) == RotationResult(
        outcome=expected, recovered=False
    )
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
    if error is UsageError:
        assert exc.value.field == {"capacity": "key", "invalid_wrap": "payload"}[reason]
    assert protected_path.read_bytes() == blob
    assert list(protected_path.parent.iterdir()) == [protected_path]


@pytest.mark.req("US-007.AC1")
@pytest.mark.parametrize("operation", ["rotate", "rewrap"])
def test_rotation_derives_only_the_commitment(tmp_path, monkeypatch, operation):
    path, real, labels = tmp_path / "file", envelope.HKDFExpand, []
    path.write_bytes(Vault(key=BytesKey(OLD)).seal_bytes(DATA, context=CTX))

    def record(algorithm, length, info):
        labels.append(info)
        return real(algorithm, length, info)

    monkeypatch.setattr(envelope, "HKDFExpand", record)
    vault = Vault(key=BytesKey(NEW, previous=[OLD]))
    if operation == "rotate":
        assert vault.rotate(path).outcome == "rotated"
    else:
        with path.open("rb") as src:
            vault.rewrap(src, BytesIO())
    # Rotation never opens the body, so the key of the body never exists.
    assert set(labels) == {fmt.INFO_COMMITMENT}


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
    assert vault.rotate(path) == RotationResult(outcome="rotated", recovered=False)
    after = path.read_bytes()
    assert after[:105] == before[:105]
    assert after[105 : 105 + n] != before[105 : 105 + n]
    assert after[105 + n :] == before[105 + n :]
    assert current.unseal_bytes(after, context=CTX) == DATA
    with pytest.raises(UnknownKek):
        old.unseal_bytes(after, context=CTX)
    assert vault.rotate(path) == RotationResult(
        outcome="already_current", recovered=False
    )
    assert path.read_bytes() == after
    assert list(tmp_path.iterdir()) == [path]
