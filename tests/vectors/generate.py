"""Produce the v1 reference once, by hand. All key material here is public test data."""

import hmac
import json
import os
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SEGMENT = 65536
MODES = ("caller-held", "local-kek", "external")
SIZES = (0, 1, 65535, 65536, 65537, 131072)
# Each non-ASCII key is intentional. Scalar order and UTF-16 order differ here.
TYPED_CONTEXT = [
    ["\U0001f600", "bool", True],
    ["\uff5e", "int", 1],
    ["bytes", "bytes", "00ff"],
    ["text", "str", "café"],
    ["missing", "null", None],
    ["signed", "int", -42],
]


def digest(data):
    return sha256(data).digest()


def derive(key, salt, info, length):
    # All four specified HKDF outputs fit in the first SHA-256 expand block.
    prk = hmac.digest(salt, key, "sha256")
    return hmac.digest(prk, info + b"\x01", "sha256")[:length]


def canonical(entries):
    encoders = {
        "str": (1, lambda s: s.encode("utf-8")),
        "bytes": (2, bytes.fromhex),
        "int": (3, lambda i: i.to_bytes(8, "big", signed=True)),
        "bool": (4, lambda b: bytes([int(b)])),
        "null": (5, lambda _: b""),
    }
    output = bytearray()
    for key, kind, value in sorted(entries, key=lambda row: row[0].encode("utf-8")):
        name = key.encode("utf-8")
        tag, encode = encoders[kind]
        content = encode(value)
        output += len(name).to_bytes(4, "big") + name + bytes([tag])
        output += len(content).to_bytes(4, "big") + content
    return bytes(output)


def encode_body(parts, key, prefix, core, context):
    aad = digest(b"aegis-hdr-v1\x00" + core) + digest(
        b"aegis-ctx-v1\x00" + canonical(context)
    )
    cipher = AESGCM(key)
    body = bytearray()
    for i, part in enumerate(parts):
        nonce = prefix + i.to_bytes(4, "big") + bytes([i == len(parts) - 1])
        body += cipher.encrypt(nonce, part, aad)
    return bytes(body)


def reference(mode, size):
    name = f"{mode}/{size}"
    dek = digest(b"kat-dek/" + name.encode("ascii"))
    salt = digest(b"kat-salt/" + name.encode("ascii"))
    key = derive(dek, salt, b"aegis-body-key-v1", 32)
    prefix = derive(dek, salt, b"aegis-nonce-prefix-v1", 7)
    commitment = derive(dek, salt, b"aegis-commitment-v1", 32)
    record_length = {"caller-held": 0, "local-kek": 66, "external": 58}[mode]
    core = b"AEG\0\x01\x01" + bytes([MODES.index(mode)]) + salt + commitment
    core += record_length.to_bytes(2, "big")
    custody_aad = digest(b"aegis-custody-v1\0" + core)
    extra = {}
    record = b""
    if mode == "local-kek":
        kek = bytes(range(32))
        key_id = digest(b"aegis-kek-id\0" + kek)[:16]
        wrap_key = derive(kek, salt, b"aegis-dek-wrap-v1" + custody_aad, 32)
        payload = AESGCM(wrap_key).encrypt(bytes(12), dek, custody_aad + key_id)
        record = key_id + len(payload).to_bytes(2, "big") + payload
        extra["kek_hex"] = kek.hex()
    elif mode == "external":
        key_id = b"Aegis KAT source"
        payload = digest(b"aegis-kat-external\0" + dek + custody_aad)
        record = key_id + len(payload).to_bytes(2, "big") + payload + bytes(8)
        extra.update(key_id_hex=key_id.hex(), capacity=40)
    plain = (bytes(range(256)) * ((size + 255) // 256))[:size]
    entries = TYPED_CONTEXT if size % 2 else []
    parts = [plain[i : i + SEGMENT] for i in range(0, size, SEGMENT)] or [b""]
    body = encode_body(parts, key, prefix, core, entries)
    return {
        "name": name,
        "mode": mode,
        "dek_hex": dek.hex(),
        "salt_hex": salt.hex(),
        **extra,
        "context": entries,
        "plaintext_hex": plain.hex(),
        "body_key_hex": key.hex(),
        "nonce_prefix_hex": prefix.hex(),
        "commitment_hex": commitment.hex(),
        "expected_container_hex": (core + record + body).hex(),
    }


def rejections(cases):
    by_name = {c["name"]: c for c in cases}
    small = "caller-held/1"
    local = "local-kek/1"
    external = "external/1"
    multi = "caller-held/65537"
    full = "caller-held/65536"

    def blob(name):
        return bytes.fromhex(by_name[name]["expected_container_hex"])

    def replace(name, offset, value):
        raw = blob(name)
        return raw[:offset] + value + raw[offset + len(value) :]

    c = by_name[full]
    core = blob(full)[:73]
    noncanonical = encode_body(
        [bytes.fromhex(c["plaintext_hex"]), b""],
        bytes.fromhex(c["body_key_hex"]),
        bytes.fromhex(c["nonce_prefix_hex"]),
        core,
        c["context"],
    )
    short_tail = blob(multi)[: 73 + SEGMENT + 16 + 5]
    damaged = bytearray(short_tail)
    damaged[73 + SEGMENT] ^= 1
    bad_commitment = bytes([blob(small)[39] ^ 1])
    rows = [
        ("empty-file", small, b"", "NotAnAegisFile"),
        ("magic-prefix", small, b"AE", "MalformedHeader"),
        ("bad-magic", small, b"???\0", "NotAnAegisFile"),
        ("unknown-version", small, b"AEG\0\x02", "UnsupportedVersion"),
        ("unknown-suite", small, b"AEG\0\x01\x02", "UnsupportedVersion"),
        ("unknown-custody", small, replace(small, 6, b"\x03"), "MalformedHeader"),
        ("caller-length", small, replace(small, 71, b"\0\x01"), "MalformedHeader"),
        ("local-length", local, replace(local, 71, b"\0\x41"), "MalformedHeader"),
        (
            "local-payload-length",
            local,
            replace(local, 89, b"\0\x2f"),
            "MalformedHeader",
        ),
        (
            "external-too-short",
            external,
            replace(external, 71, b"\0\x12"),
            "MalformedHeader",
        ),
        (
            "external-too-long",
            external,
            replace(external, 71, b"\x10\x01"),
            "MalformedHeader",
        ),
        ("empty-payload", external, replace(external, 89, b"\0\0"), "MalformedHeader"),
        (
            "oversized-payload",
            external,
            replace(external, 89, b"\0\x29"),
            "MalformedHeader",
        ),
        (
            "nonzero-padding",
            external,
            replace(external, 123, b"\x01"),
            "MalformedHeader",
        ),
        ("zero-key-id", local, replace(local, 73, bytes(16)), "MalformedHeader"),
        ("short-core", small, blob(small)[:72], "MalformedHeader"),
        ("short-record", local, blob(local)[:138], "MalformedHeader"),
        ("bare-header", small, blob(small)[:73], "TruncatedFile"),
        ("short-body", small, blob(small)[:88], "TruncatedFile"),
        ("boundary-cut", multi, blob(multi)[: 73 + SEGMENT + 16], "TruncatedFile"),
        ("nonfinal-short-tail", multi, short_tail, "TruncatedFile"),
        ("commitment", small, replace(small, 39, bad_commitment), "KeyMismatch"),
        ("wrong-caller-key", small, blob(small), "KeyMismatch"),
        ("empty-trailing-chunk", full, core + noncanonical, "UnsealFailed"),
        ("final-short-tail", full, blob(full) + bytes(5), "UnsealFailed"),
        ("invalid-short-tail", multi, bytes(damaged), "UnsealFailed"),
    ]
    out = []
    for name, source, data, error in rows:
        item = {
            "name": name,
            "inputs": source,
            "container_hex": data.hex(),
            "error": error,
        }
        if name == "wrong-caller-key":
            item["caller_key_hex"] = bytes(range(32)).hex()
        out.append(item)
    return out


def main():
    target = Path(__file__).with_name("v1.json")
    if target.exists():
        raise SystemExit("v1.json already exists")
    cases = [reference(mode, size) for mode in MODES for size in SIZES]
    corpus = {
        "format_version": 1,
        "generated": "2026-12-19",
        "note": (
            "FROZEN. Regenerating this file is a format change. "
            "See docs/file-format.md §8."
        ),
        "external_fixture": (
            "Public test lookup. Token = SHA256(ASCII(aegis-kat-external) || 00 || "
            "DEK || custody_aad). Capacity 40. Verify the ID and token against "
            "the case inputs, then return its DEK."
        ),
        "cases": cases,
        "negative": rejections(cases),
    }
    # Publish complete bytes exclusively, even if two manual invocations race.
    with TemporaryDirectory(dir=target.parent) as tmp:
        candidate = Path(tmp, "candidate")
        candidate.write_bytes((json.dumps(corpus, indent=2) + "\n").encode("utf-8"))
        os.link(candidate, target)


if __name__ == "__main__":
    main()
