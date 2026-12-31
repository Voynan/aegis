"""Independence of simultaneous calls and redaction of secret values."""

import base64
import logging
from concurrent.futures import ThreadPoolExecutor
from io import BytesIO

import pytest

from aegis import BytesKey, CallerHeld, ConfigurationError, KeyMismatch, Vault, envelope
from aegis.context import context_hash


@pytest.mark.req("US-013.AC2")
@pytest.mark.parametrize("mode", ["caller", "local", "external"])
def test_public_concurrency(custody_source, mode):
    vault = Vault(key=custody_source[mode])

    def roundtrip(index):
        data = bytes([index]) * (65536 + index)
        context = {"i": index}
        with BytesIO() as dst:
            receipt = vault.seal(BytesIO(data), dst, context=context)
            if index % 2:
                dst.seek(0)
                with pytest.raises(KeyMismatch):
                    vault.unseal(
                        BytesIO(dst.getvalue()[:39] + bytes(32) + dst.getvalue()[71:]),
                        BytesIO(),
                        context=context,
                        key=receipt.key,
                    )
            return vault.unseal_bytes(dst.getvalue(), context=context, key=receipt.key)

    with ThreadPoolExecutor(max_workers=4) as pool:
        for index, result in enumerate(pool.map(roundtrip, range(16))):
            assert result == bytes([index]) * (65536 + index)


@pytest.mark.req("US-013.AC3")
def test_public_secret_hygiene(caplog):
    caplog.set_level(logging.DEBUG, logger="aegis")
    secret = bytes(range(32))
    data = b"private text value that should stay hidden"
    source = BytesKey(secret)
    vault = Vault(key=CallerHeld())
    dst = BytesIO()
    receipt = vault.seal(BytesIO(data), dst, context={})
    key = receipt.key
    blob = dst.getvalue()
    schedule = envelope.schedule(key, blob[7:39], context_hash(b""))
    with pytest.raises(KeyMismatch) as wrong:
        vault.unseal_bytes(blob, context={}, key=secret)
    with pytest.raises(ConfigurationError) as invalid:
        BytesKey(secret, [secret])
    with (
        vault.sealed(BytesIO(data), context={}) as writer,
        vault.unsealed(BytesIO(blob), context={}, key=key) as reader,
    ):
        writer.read()
        rendered = caplog.text
        for obj in (
            source,
            vault,
            Vault(key=source),
            reader,
            writer,
            writer.receipt,
            receipt,
            wrong.value,
            invalid.value,
            schedule,
        ):
            rendered += str(obj) + repr(obj)
        for token in (
            secret,
            key,
            writer.receipt.key,
            data,
            bytes(schedule.body_key),
            bytes(schedule.nonce_prefix),
        ):
            assert repr(token) not in rendered
            assert token.hex() not in rendered
            assert base64.b64encode(token).decode() not in rendered
        assert data.decode() not in rendered
    assert not [r for r in caplog.records if r.name.startswith("aegis")]
    assert not logging.getLogger("aegis").handlers
