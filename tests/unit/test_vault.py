"""Seal orchestration and early errors at the public boundary."""

from hashlib import sha256
from io import BytesIO

import pytest

import aegis
from aegis import context, envelope, errors, stream
from aegis import format as fmt

DATA = b"sealed payload"
CTX = {"file": 42}


@pytest.mark.req("US-011.AC1")
@pytest.mark.parametrize("mode", ["caller", "local", "external"])
def test_seal_material(mode, custody_source, monkeypatch, partial_sink):
    from aegis import vault as module

    draws = []

    def draw(size):
        draws.append(size)
        return bytes([len(draws)]) * size

    monkeypatch.setattr(module, "urandom", draw)
    source = custody_source[mode]
    vault = module.Vault(key=source)
    for index in (1, 3):
        dek, salt = bytes([index]) * 32, bytes([index + 1]) * 32
        dst = partial_sink(7)
        receipt = vault.seal(BytesIO(DATA), dst, context=CTX)
        assert receipt is not None
        raw = bytes(dst.data)
        core = fmt.Core.from_bytes(raw[:105])
        header_len = 105 + core.custody_len
        header = fmt.Header.from_bytes(raw[:header_len])
        filekeys = envelope.schedule(dek, salt)
        assert (core.salt, core.commitment) == (salt, filekeys.commitment)
        digest = context.context_hash(context.canonicalize(CTX))
        assert core.context_tag == envelope.context_tag(dek, salt, digest)
        aad = sha256(fmt.L_HDR + raw[:105]).digest() + digest
        assert (
            stream.decrypt_chunk(
                stream.body_cipher(filekeys.body_key),
                filekeys.nonce_prefix,
                aad,
                raw[header_len:],
                index=0,
                last=True,
            )
            == DATA
        )
        assert (receipt.size, receipt.algorithm, receipt.version) == (
            len(DATA),
            "AES-256-GCM/STREAM",
            2,
        )
        assert receipt.key == (dek if mode == "caller" else None)
        assert receipt.key_id == (header.record.key_id if header.record else None)
        if mode == "local":
            assert (
                bytes(
                    envelope.unwrap_local(bytes(range(32)), core, header.record.payload)
                )
                == dek
            )
        if mode == "external":
            assert (
                source.unwrap(
                    header.record.key_id,
                    header.record.payload,
                    sha256(fmt.L_CUSTODY + raw[:105]).digest(),
                )
                == dek
            )
        if mode != "external":
            fixed = b"".join(
                vault._seal_parts(BytesIO(DATA), context.canonicalize(CTX), dek, salt)
            )
            assert fixed == raw
    assert draws == [32] * 4


@pytest.mark.req("US-011.AC2")
@pytest.mark.parametrize(
    ("mode", "ctx", "key"),
    [
        ("local", {"x": 1.5}, None),
        ("local", {}, bytes(32)),
        ("external", {}, b""),
        ("caller", {}, None),
        ("caller", {}, b"x"),
        ("caller", {}, "x" * 32),
    ],
)
def test_open_order_arguments(custody_source, mode, ctx, key):
    from aegis.vault import Vault

    src, dst = BytesIO(b"anything"), BytesIO()
    with pytest.raises(errors.UsageError):
        Vault(key=custody_source[mode]).unseal(src, dst, context=ctx, key=key)
    assert src.tell() == 0
    assert not dst.getvalue()


@pytest.mark.req("US-011.AC2", "US-004.AC3")
@pytest.mark.parametrize(
    ("sealed", "opened", "expected"),
    [
        ("caller", "local", errors.UsageError),
        ("caller", "external", errors.UsageError),
        ("local", "caller", errors.UsageError),
        ("external", "caller", errors.UsageError),
        ("local", "external", errors.UnknownKek),
        ("external", "local", errors.UnknownKek),
        ("local", "unknown", errors.UnknownKek),
        ("local", "damaged", errors.KeyMismatch),
        ("caller", "wrong_key", errors.KeyMismatch),
        ("caller", "wrong_key_and_context", errors.KeyMismatch),
    ],
)
def test_open_order_header(custody_source, sealed, opened, expected):
    from aegis.vault import Vault

    dst = BytesIO()
    Vault(key=custody_source[sealed]).seal(BytesIO(DATA), dst, context=CTX)
    raw = bytearray(dst.getvalue())
    header_len = 105 + int.from_bytes(raw[103:105], "big")
    if opened == "damaged":
        raw[header_len - 1] ^= 1
        source = custody_source["local"]
    elif opened == "unknown":
        source = aegis.BytesKey(bytes(range(1, 33)))
    else:
        source = custody_source["caller" if opened.startswith("wrong_key") else opened]
    key = bytes(32) if isinstance(source, aegis.CallerHeld) else None
    ctx = {} if opened == "wrong_key_and_context" else CTX
    src, out = BytesIO(raw), BytesIO()
    with pytest.raises(expected) as exc:
        Vault(key=source).unseal(src, out, context=ctx, key=key)
    assert type(exc.value) is expected
    assert src.tell() == header_len
    assert not out.getvalue()
    if expected is errors.UnknownKek:
        assert exc.value.file_custody == raw[6]
    if expected is errors.KeyMismatch:
        assert exc.value.reason == ("unwrap" if opened == "damaged" else "commitment")


@pytest.mark.req("US-011.AC3")
@pytest.mark.parametrize(
    ("attribute", "value"),
    [
        ("capacity", 0),
        ("capacity", 4079),
        ("capacity", True),
        ("key_id", bytes(16)),
        ("key_id", b"x"),
        ("wrap", None),
        ("unwrap", None),
    ],
)
def test_external_contract_configuration(fake_kms, attribute, value):
    setattr(fake_kms, attribute, value)
    with pytest.raises(errors.ConfigurationError) as exc:
        aegis.Vault(key=fake_kms)
    assert "keygen" not in str(exc.value)


@pytest.mark.req("US-011.AC3")
@pytest.mark.parametrize(
    "result",
    [
        b"x",
        b"ab",
        None,
        (b"P" * 16,),
        [b"P" * 16, b"x"],
        (b"P" * 16, b"x", b"y"),
        (b"P" * 15, b"x"),
        (b"P" * 17, b"x"),
        (bytes(16), b"x"),
        ("P" * 16, b"x"),
        (None, b"x"),
        (b"P" * 16, b""),
        (b"P" * 16, bytes(65)),
        (b"P" * 16, "text"),
        (b"P" * 16, None),
    ],
)
def test_external_contract_wrap(fake_kms, result):
    fake_kms.wrap = lambda dek, aad: result
    dst = BytesIO()
    with pytest.raises(errors.UsageError) as exc:
        aegis.Vault(key=fake_kms).seal(BytesIO(DATA), dst, context=CTX)
    assert (exc.value.field, exc.value.reason) == ("payload", "invalid_wrap")
    assert not dst.getvalue()


@pytest.mark.req("US-011.AC3")
def test_seal_records_the_returned_id(fake_kms):
    # The service starts to use another key after Aegis has read key_id.
    current = type(fake_kms)()
    current.key_id = b"C" * 16

    class Moving(type(fake_kms)):
        def wrap(self, dek, aad):
            return current.wrap(dek, aad)

        def unwrap(self, key_id, payload, aad):
            return current.unwrap(key_id, payload, aad)

    vault = aegis.Vault(key=Moving())
    dst = BytesIO()
    receipt = vault.seal(BytesIO(DATA), dst, context=CTX)
    assert receipt.key_id == current.key_id
    assert dst.getvalue()[105:121] == current.key_id
    assert vault.unseal_bytes(dst.getvalue(), context=CTX) == DATA


def _seal(vault, src, dst):
    vault.seal(src, dst, context=CTX)


def _sealed(vault, src, dst):
    with vault.sealed(src, context=CTX) as reader:
        while part := reader.read(16):
            dst.write(part)


def _seal_bytes(vault, src, dst):
    dst.write(vault.seal_bytes(src.getvalue(), context=CTX))


SEALS = pytest.mark.parametrize("seal", [_seal, _sealed, _seal_bytes])


@pytest.mark.req("US-011.AC9")
@SEALS
@pytest.mark.parametrize("fault", ["payload", "key", "aad", "id", "length"])
def test_seal_refuses_a_wrap_that_does_not_open(fake_kms, seal, fault):
    class Broken(type(fake_kms)):
        def wrap(self, dek, aad):
            if fault == "payload":
                return self.key_id, b"not a token"
            if fault == "key":
                return super().wrap(bytes(32), aad)
            if fault == "aad":
                return super().wrap(dek, bytes(32))
            key_id, payload = super().wrap(dek, aad)
            return (b"?" * 16 if fault == "id" else key_id), payload

        def unwrap(self, key_id, payload, aad):
            dek = super().unwrap(key_id, payload, aad)
            return dek[:31] if fault == "length" else dek

    class Unread(BytesIO):
        def read(self, size=-1, /):
            raise AssertionError("read the plaintext before the check")

    dst = BytesIO()
    with pytest.raises(errors.UsageError) as exc:
        seal(aegis.Vault(key=Broken()), Unread(DATA), dst)
    assert (exc.value.field, exc.value.reason) == ("payload", "invalid_wrap")
    assert not dst.getvalue()


class _SealOnly:
    """A service that has the permission to wrap and not the one to unwrap."""

    def __init__(self, kms):
        self.key_id, self.capacity, self.wrap = kms.key_id, kms.capacity, kms.wrap

    def unwrap(self, key_id, payload, aad):
        raise PermissionError


@pytest.mark.req("US-011.AC9")
@SEALS
def test_seal_without_permission_to_unwrap(fake_kms, seal):
    dst = BytesIO()
    with pytest.raises(PermissionError):
        seal(aegis.Vault(key=_SealOnly(fake_kms)), BytesIO(DATA), dst)
    assert not dst.getvalue()
    seal(aegis.Vault(key=_SealOnly(fake_kms), check_wraps=False), BytesIO(DATA), dst)
    assert aegis.Vault(key=fake_kms).unseal_bytes(dst.getvalue(), context=CTX) == DATA


@pytest.mark.req("US-011.AC9")
def test_seal_opens_only_external_wraps(custody_source, monkeypatch):
    def forbidden(*args):
        raise AssertionError("opened a wrap that Aegis made")

    monkeypatch.setattr(envelope, "unwrap_local", forbidden)
    for mode in ("caller", "local"):
        aegis.Vault(key=custody_source[mode]).seal(BytesIO(DATA), BytesIO(), context={})


@pytest.mark.req("US-011.AC3")
@pytest.mark.parametrize(
    "result",
    [
        bytes(31),
        "A" * 32,
        bytes(32),
        PermissionError("denied"),
        errors.KeyMismatch(reason="unwrap"),
        None,
    ],
)
def test_external_contract_recovery(fake_kms, result):
    vault = aegis.Vault(key=fake_kms)
    blob = BytesIO()
    vault.seal(BytesIO(DATA), blob, context=CTX)
    blob.seek(0)
    dst = BytesIO()
    original = fake_kms.unwrap

    def unwrap(key_id, payload, aad):
        assert len(payload) == 9
        assert payload[-1:] == b"\0"
        if isinstance(result, BaseException):
            raise result
        if result is None:
            return original(key_id, payload, aad)
        return result

    fake_kms.unwrap = unwrap
    if result is None:
        vault.unseal(blob, dst, context=CTX)
        assert dst.getvalue() == DATA
    else:
        expected = (
            type(result) if isinstance(result, BaseException) else errors.KeyMismatch
        )
        with pytest.raises(expected) as exc:
            vault.unseal(blob, dst, context=CTX)
        if isinstance(result, BaseException):
            assert exc.value is result
        else:
            assert exc.value.reason == (
                "commitment" if result == bytes(32) else "unwrap"
            )
        assert blob.tell() == 105 + 18 + fake_kms.capacity
        assert not dst.getvalue()


@pytest.mark.req("US-011.AC3")
def test_external_provider_opens_file_under_previous_key(fake_kms):
    previous = fake_kms
    current = type(fake_kms)()
    current.key_id = b"C" * 16
    providers = {previous.key_id: previous, current.key_id: current}
    opened_ids = []

    class Keyring:
        key_id = current.key_id
        capacity = current.capacity

        def wrap(self, dek, aad):
            return current.wrap(dek, aad)

        def unwrap(self, key_id, payload, aad):
            opened_ids.append(key_id)
            return providers[key_id].unwrap(key_id, payload, aad)

    original = aegis.Vault(key=previous).seal_bytes(DATA, context=CTX)
    vault = aegis.Vault(key=Keyring())
    assert vault.unseal_bytes(original, context=CTX) == DATA
    assert opened_ids == [previous.key_id]

    fresh = BytesIO()
    receipt = vault.seal(BytesIO(DATA), fresh, context=CTX)
    assert receipt.key_id == current.key_id
    assert vault.unseal_bytes(fresh.getvalue(), context=CTX) == DATA
    # The seal opens its new record once before it writes (ADR-0081).
    assert opened_ids == [previous.key_id, current.key_id, current.key_id]


@pytest.mark.req("US-009.AC3", "US-011.AC4")
def test_previous_key_opens_old_files_but_never_wraps_new_files():
    first, second = bytes(range(32)), bytes(range(100, 132))
    old = aegis.Vault(key=aegis.BytesKey(first))
    current = aegis.Vault(key=aegis.BytesKey(second))
    rotated = aegis.Vault(key=aegis.BytesKey(second, previous=[first]))
    blob = old.seal_bytes(DATA, context=CTX)
    assert rotated.unseal_bytes(blob, context=CTX) == DATA
    fresh = rotated.seal_bytes(DATA, context=CTX)
    assert current.unseal_bytes(fresh, context=CTX) == DATA
    with pytest.raises(errors.UnknownKek):
        old.unseal_bytes(fresh, context=CTX)


@pytest.mark.req("US-011.AC3")
@pytest.mark.parametrize(
    ("offset", "error"), [(105, errors.UnknownKek), (123, errors.KeyMismatch)]
)
def test_external_rejected_record(fake_kms, offset, error):
    vault = aegis.Vault(key=fake_kms)
    blob = bytearray(vault.seal_bytes(DATA, context=CTX))
    blob[offset] ^= 1
    src, dst = BytesIO(blob), BytesIO()
    with pytest.raises(error) as exc:
        vault.unseal(src, dst, context=CTX)
    assert type(exc.value) is error
    assert src.tell() == 105 + 18 + fake_kms.capacity
    assert not dst.getvalue()


@pytest.mark.req("US-011.AC2")
@pytest.mark.parametrize(
    "method",
    [
        "seal",
        "sealed",
        "seal_bytes",
        "unseal",
        "unsealed",
        "unseal_bytes",
        "unseal_to_path",
    ],
)
def test_context_required_before_io(method, tmp_path):
    src, dst = BytesIO(DATA), BytesIO()
    path = tmp_path / "out"
    vault = aegis.Vault(key=aegis.BytesKey(bytes(range(32))))
    call = getattr(vault, method)
    if method.endswith("_bytes"):
        args = (DATA,)
    elif method == "unseal_to_path":
        args = (src, path)
    elif method in {"seal", "unseal"}:
        args = (src, dst)
    else:
        args = (src,)
    with pytest.raises(TypeError):
        call(*args)
    with pytest.raises(errors.UsageError):
        call(*args, context=None)
    assert src.tell() == 0
    assert not dst.getvalue()
    assert not path.exists()


@pytest.mark.req("US-017.AC1")
def test_generate_kek(monkeypatch):
    from aegis import vault

    sizes = []
    draws = iter([bytes(32), bytes(range(32)), bytes(range(100, 132))])

    def draw(size):
        sizes.append(size)
        value = next(draws, None)
        if value is None:
            raise BlockingIOError
        return value

    monkeypatch.setattr(vault, "urandom", draw)
    first, second = aegis.Vault.generate_kek(), aegis.Vault.generate_kek()
    assert sizes == [32, 32, 32]
    assert (first, second) == (bytes(range(32)), bytes(range(100, 132)))
    assert isinstance(aegis.BytesKey(first), aegis.BytesKey)
    with pytest.raises(BlockingIOError):
        aegis.Vault.generate_kek()


@pytest.mark.req("US-011.AC3")
@pytest.mark.parametrize("capacity", [1, 4078])
def test_external_capacity_limits(filling_kms, capacity):
    vault = aegis.Vault(key=filling_kms(capacity))
    blob = vault.seal_bytes(DATA, context=CTX)
    assert int.from_bytes(blob[103:105], "big") == 18 + capacity
    assert vault.unseal_bytes(blob, context=CTX) == DATA
