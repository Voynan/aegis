"""The `field` and `reason` of each refusal, which callers may compare (ADR-0079)."""

import base64
from io import BytesIO
from types import SimpleNamespace

import pytest

from aegis import (
    BytesKey,
    CallerHeld,
    ConfigurationError,
    EnvKey,
    FileKey,
    Receipt,
    UnknownKek,
    UnsealFailed,
    UsageError,
    Vault,
)
from aegis.envelope import kek_id

KEY = bytes(range(32))
OTHER = bytes(range(100, 132))
LOCAL = Vault(key=BytesKey(KEY))
CALLER = Vault(key=CallerHeld())


def source(**changes):
    fields = {"key_id": b"K" * 16, "capacity": 64, "wrap": print, "unwrap": print}
    return SimpleNamespace(**{**fields, **changes})


def source_without(name):
    provider = source()
    delattr(provider, name)
    return provider


def env(monkeypatch, value):
    monkeypatch.setenv("TEST_AEGIS_KEY", value)
    return EnvKey("TEST_AEGIS_KEY")


@pytest.mark.req("US-013.AC7")
@pytest.mark.parametrize(
    ("field", "reason", "call"),
    [
        ("key", "length", lambda: BytesKey(KEY[1:])),
        ("key", "entropy", lambda: BytesKey(bytes(32))),
        ("key", "duplicate", lambda: BytesKey(KEY, previous=[KEY])),
        ("key", "missing", lambda: EnvKey("TEST_AEGIS_NOT_SET")),
        ("key", "missing", lambda: EnvKey(["TEST_AEGIS_NOT_SET"])),
        ("key", "unreadable", lambda: FileKey("test-aegis-no-file")),
        ("key", "unreadable", lambda: FileKey(7)),
        ("key_id", "invalid", lambda: Vault(key=source(key_id=bytes(16)))),
        ("key_id", "invalid", lambda: Vault(key=object())),
        ("capacity", "invalid", lambda: Vault(key=source(capacity=0))),
        ("key", "protocol", lambda: Vault(key=source(wrap=None))),
        ("key", "protocol", lambda: Vault(key=source(unwrap=None))),
        ("capacity", "invalid", lambda: Vault(key=source_without("capacity"))),
        ("key", "protocol", lambda: Vault(key=source_without("wrap"))),
        ("key", "protocol", lambda: Vault(key=source_without("unwrap"))),
    ],
)
def test_configuration_reasons(field, reason, call):
    with pytest.raises(ConfigurationError) as caught:
        call()
    assert (caught.value.field, caught.value.reason) == (field, reason)


@pytest.mark.req("US-013.AC7")
@pytest.mark.parametrize("text", ["A", base64.b64encode(KEY).decode() + "\n"])
def test_encoding_reason(monkeypatch, text):
    with pytest.raises(ConfigurationError) as caught:
        env(monkeypatch, text)
    assert (caught.value.field, caught.value.reason) == ("key", "encoding")


@pytest.mark.req("US-013.AC7")
@pytest.mark.parametrize(
    ("reason", "call"),
    [
        ("receipt_required", lambda blob: CALLER.seal_bytes(b"", context={})),
        ("caller_key_required", lambda blob: CALLER.unseal_bytes(blob, context={})),
        ("unexpected_key", lambda blob: LOCAL.unseal_bytes(blob, context={}, key=KEY)),
        ("custody", lambda blob: CALLER.unseal_bytes(blob, context={}, key=KEY)),
    ],
)
def test_key_usage_reasons(reason, call):
    with pytest.raises(UsageError) as caught:
        call(LOCAL.seal_bytes(b"", context={}))
    assert (caught.value.field, caught.value.reason) == ("key", reason)


@pytest.mark.req("US-013.AC7")
def test_saved_key_reason(tmp_path):
    (tmp_path / "key").write_bytes(KEY + b"\n")
    with pytest.raises(UsageError) as caught:
        CallerHeld.read_key(tmp_path / "key")
    assert (caught.value.field, caught.value.reason) == ("key", "caller_key_required")


@pytest.mark.req("US-013.AC7")
def test_unknown_key_names_the_available_ones(fake_kms):
    blob = LOCAL.seal_bytes(b"", context={})
    ring = Vault(key=BytesKey(OTHER, previous=[OTHER[::-1]]))
    ring_ids = (kek_id(OTHER), kek_id(OTHER[::-1]))
    for vault, available in [(ring, ring_ids), (Vault(key=fake_kms), (b"P" * 16,))]:
        with pytest.raises(UnknownKek) as caught:
            vault.unseal_bytes(blob, context={})
        assert caught.value.file_key_id == kek_id(KEY)
        assert caught.value.file_custody == 1
        assert caught.value.available_key_ids == available
    external = Vault(key=fake_kms).seal_bytes(b"", context={})
    with pytest.raises(UnknownKek) as caught:
        ring.unseal_bytes(external, context={})
    assert caught.value.file_key_id == b"P" * 16
    assert caught.value.file_custody == 2
    assert caught.value.available_key_ids == ring_ids


@pytest.mark.req("US-011.AC1")
@pytest.mark.parametrize("size", [0, 1, 65536, 65537, 3 * 65536 + 5])
def test_receipt_size(size):
    receipt = LOCAL.seal(BytesIO(bytes(size)), BytesIO(), context={})
    assert receipt.size == size


@pytest.mark.req("US-013.AC3")
def test_texts_of_objects_that_hold_a_key(monkeypatch):
    held = Receipt(size=4, algorithm="A", version=2, key=KEY, key_id=None)
    wrapped = Receipt(size=4, algorithm="A", version=2, key=None, key_id=b"K" * 16)
    ring = env(monkeypatch, base64.b64encode(KEY).decode())
    assert repr(held) == "Receipt(size=4, version=2, key=<redacted 32 bytes>)"
    assert repr(wrapped) == "Receipt(size=4, version=2, key=None)"
    assert repr(ring) == "EnvKey(key=<redacted 32 bytes>)"
    assert repr(LOCAL) == "Vault(key=<redacted>)"


@pytest.mark.req("US-012.AC3")
def test_final_mark_of_a_short_block(monkeypatch):
    """Whoever has the key can write a short block without the final mark."""
    from aegis import stream

    encrypt = stream.encrypt_chunk
    monkeypatch.setattr(
        stream,
        "encrypt_chunk",
        lambda *args, index, last: encrypt(*args, index=index, last=False),
    )
    blob = LOCAL.seal_bytes(b"short", context={})
    for use in (
        LOCAL.unsealed,
        lambda src, context: LOCAL.unseal(src, BytesIO(), context=context),
    ):
        with pytest.raises(UnsealFailed) as caught:
            use(BytesIO(blob), context={})
        assert type(caught.value) is UnsealFailed


@pytest.mark.req("US-013.AC6")
def test_name_that_may_be_a_misplaced_key():
    """A frame shows neither the name of the variable nor what it held."""
    with pytest.raises(ConfigurationError) as caught:
        EnvKey("TEST_AEGIS_NOT_SET")
    frame = caught.traceback[-1].frame
    assert repr(frame.f_locals["name"]) == "<redacted>"
