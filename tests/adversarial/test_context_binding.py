"""A data key must not be enough to make a file for another context.

The forged files use only AES-GCM, HMAC and SHA-256, never the library.
"""

import hmac
from hashlib import sha256
from io import BytesIO

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import aegis

OWN, OTHER = {"doc": "A"}, {"doc": "B"}
FORGED = b"forged"
CORE = 105


def derive(dek, salt, info, length):
    extracted = hmac.digest(salt, dek, "sha256")
    return hmac.digest(extracted, info + b"\x01", "sha256")[:length]


def context_digest(value):
    canonical = b"\0\0\0\x03doc\x01\0\0\0\x01" + value.encode()
    return sha256(b"aegis-ctx-v2\0" + canonical).digest()


def tag_for(dek, salt, value):
    return derive(dek, salt, b"aegis-context-v2" + context_digest(value), 32)


def forge(header, dek, value):
    """Encrypt a body that authenticates under this header and context."""
    core = header[:CORE]
    salt = core[7:39]
    nonce = derive(dek, salt, b"aegis-nonce-prefix-v2", 7) + bytes(4) + b"\x01"
    aad = sha256(b"aegis-hdr-v2\0" + core).digest() + context_digest(value)
    body_key = derive(dek, salt, b"aegis-body-key-v2", 32)
    return header + AESGCM(body_key).encrypt(nonce, FORGED, aad)


@pytest.fixture(params=["caller", "local", "external"])
def leaked(request, custody_source, monkeypatch):
    """A file sealed for its own context, whose data key the attacker knows."""
    from aegis import vault as module

    dek = bytes(range(1, 33))
    draws = iter([dek, bytes(range(65, 97))])
    monkeypatch.setattr(module, "urandom", lambda size: next(draws))
    vault = aegis.Vault(key=custody_source[request.param])
    dst = BytesIO()
    vault.seal(BytesIO(b"genuine"), dst, context=OWN)
    blob = dst.getvalue()
    header = blob[: CORE + int.from_bytes(blob[103:105], "big")]
    key = dek if request.param == "caller" else None
    return request.param, vault, header, dek, key


@pytest.mark.req("US-011.AC7")
def test_forgery_is_authentic_for_its_own_context(leaked):
    _, vault, header, dek, key = leaked
    assert header[71:103] == tag_for(dek, header[7:39], "A")
    assert vault.unseal_bytes(forge(header, dek, "A"), context=OWN, key=key) == FORGED


@pytest.mark.req("US-011.AC7")
def test_original_header_with_a_body_for_another_context(leaked, tmp_path):
    _, vault, header, dek, key = leaked
    forged = forge(header, dek, "B")
    target, out = tmp_path / "out", BytesIO()
    attempts = (
        lambda src: vault.unseal(src, out, context=OTHER, key=key),
        lambda src: vault.unsealed(src, context=OTHER, key=key),
        lambda src: vault.unseal_to_path(src, target, context=OTHER, key=key),
    )
    for attempt in attempts:
        src = BytesIO(forged)
        with pytest.raises(aegis.ContextMismatch):
            attempt(src)
        assert src.tell() == len(header)
    assert not out.getvalue()
    assert not list(tmp_path.iterdir())


@pytest.mark.req("US-011.AC7")
def test_tag_rewritten_for_another_context(leaked):
    mode, vault, header, dek, key = leaked
    tag = tag_for(dek, header[7:39], "B")
    forged = forge(header[:71] + tag + header[103:], dek, "B")
    if mode == "caller":
        # Whoever chooses the key chooses the file. The caller supplied it here.
        assert vault.unseal_bytes(forged, context=OTHER, key=key) == FORGED
        return
    with pytest.raises(aegis.KeyMismatch) as caught:
        vault.unseal_bytes(forged, context=OTHER, key=key)
    assert caught.value.reason == "unwrap"


@pytest.mark.req("US-011.AC7")
@pytest.mark.parametrize("offset", [71, 102])
def test_damaged_tag(leaked, offset):
    mode, vault, header, dek, key = leaked
    damaged = bytearray(header)
    damaged[offset] ^= 1
    forged = forge(bytes(damaged), dek, "A")
    expected = aegis.ContextMismatch if mode == "caller" else aegis.KeyMismatch
    with pytest.raises(expected) as caught:
        vault.unseal_bytes(forged, context=OWN, key=key)
    assert type(caught.value) is expected
    assert caught.value.reason == ("context" if mode == "caller" else "unwrap")
