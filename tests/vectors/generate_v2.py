"""Produce the v2 reference once, by hand. All key material here is public test data.

This file follows docs/file-format.md and never imports Aegis. The container of the
long case is not in the JSON. The tests build it here and check its SHA-256.
"""

import hmac
import json
import os
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SEGMENT = 65536
CORE = 105
MODES = ("caller-held", "local-kek", "external")
SIZES = (0, 1, 65535, 65536, 65537, 131072)
LARGE_SIZE = 299 * SEGMENT + 1
# Each non-ASCII key is intentional. Scalar order and UTF-16 order differ here.
TYPED_CONTEXT = [
    ["\U0001f600", "bool", True],
    ["\uff5e", "int", 1],
    ["bytes", "bytes", "00ff"],
    ["text", "str", "café"],
    # Decomposed on purpose: a reader that normalizes Unicode gets another hash.
    ["decomposed", "str", "e\u0301"],
    ["missing", "null", None],
    ["signed", "int", -42],
]
# The other bool, everything that can be empty, and both limits of an int. These are
# strings, because many JSON readers lose digits of a number above 2**53.
LIMITS_CONTEXT = [
    ["", "bool", False],
    ["empty text", "str", ""],
    ["empty bytes", "bytes", ""],
    ["largest", "int", str(2**63 - 1)],
    ["smallest", "int", str(-(2**63))],
]
# The same context with one type changed: True becomes 1.
OTHER_CONTEXT = [["\U0001f600", "int", 1], *TYPED_CONTEXT[1:]]
# Two keys that look the same. A reader that normalizes keys confuses them.
COMPOSED_KEY = [["caf\u00e9", "int", 1]]
DECOMPOSED_KEY = [["cafe\u0301", "int", 1]]


def digest(data):
    return sha256(data).digest()


def derive(key, salt, info, length):
    # All five specified HKDF outputs fit in the first SHA-256 expand block.
    prk = hmac.digest(salt, key, "sha256")
    return hmac.digest(prk, info + b"\x01", "sha256")[:length]


def canonical(entries):
    encoders = {
        "str": (1, lambda s: s.encode("utf-8")),
        "bytes": (2, bytes.fromhex),
        "int": (3, lambda i: int(i).to_bytes(8, "big", signed=True)),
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


def context_digest(entries):
    return digest(b"aegis-ctx-v2\0" + canonical(entries))


def plaintext(size):
    return (bytes(range(256)) * (size // 256 + 1))[:size]


def encode_body(parts, key, prefix, core, entries):
    aad = digest(b"aegis-hdr-v2\0" + core) + context_digest(entries)
    cipher = AESGCM(key)
    body = bytearray()
    for i, part in enumerate(parts):
        nonce = prefix + i.to_bytes(4, "big") + bytes([i == len(parts) - 1])
        body += cipher.encrypt(nonce, part, aad)
    return bytes(body)


def local_record(kek, dek, salt, core):
    custody_aad = digest(b"aegis-custody-v2\0" + core)
    key_id = digest(b"aegis-kek-id\0" + kek)[:16]
    wrap_key = derive(kek, salt, b"aegis-dek-wrap-v2" + custody_aad, 32)
    payload = AESGCM(wrap_key).encrypt(bytes(12), dek, custody_aad + key_id)
    return key_id + len(payload).to_bytes(2, "big") + payload


def build(mode, name, plain, entries, capacity=40, payload_len=32):
    """Return the inputs, the derived values and the container of one file."""
    dek = digest(b"kat-v2-dek/" + name.encode("ascii"))
    salt = digest(b"kat-v2-salt/" + name.encode("ascii"))
    key = derive(dek, salt, b"aegis-body-key-v2", 32)
    prefix = derive(dek, salt, b"aegis-nonce-prefix-v2", 7)
    commitment = derive(dek, salt, b"aegis-commitment-v2", 32)
    tag = derive(dek, salt, b"aegis-context-v2" + context_digest(entries), 32)
    record_length = {"caller-held": 0, "local-kek": 66, "external": 18 + capacity}[mode]
    core = b"AEG\0\x02\x01" + bytes([MODES.index(mode)]) + salt + commitment + tag
    core += record_length.to_bytes(2, "big")
    extra = {}
    record = b""
    if mode == "local-kek":
        kek = bytes(range(32))
        record = local_record(kek, dek, salt, core)
        extra["kek_hex"] = kek.hex()
    elif mode == "external":
        key_id = b"Aegis KAT source"
        custody_aad = digest(b"aegis-custody-v2\0" + core)
        token = digest(b"aegis-kat-external\0" + dek + custody_aad)
        payload = (token * (payload_len // 32 + 1))[:payload_len]
        record = key_id + payload_len.to_bytes(2, "big") + payload
        record += bytes(capacity - payload_len)
        extra.update(key_id_hex=key_id.hex(), capacity=capacity)
    parts = [plain[i : i + SEGMENT] for i in range(0, len(plain), SEGMENT)] or [b""]
    fields = {
        "name": name,
        "mode": mode,
        "dek_hex": dek.hex(),
        "salt_hex": salt.hex(),
        **extra,
        "context": entries,
        "body_key_hex": key.hex(),
        "nonce_prefix_hex": prefix.hex(),
        "commitment_hex": commitment.hex(),
        "context_tag_hex": tag.hex(),
    }
    return fields, core + record + encode_body(parts, key, prefix, core, entries)


def case(mode, name, plain, entries, **limits):
    fields, container = build(mode, name, plain, entries, **limits)
    return fields | {
        "plaintext_hex": plain.hex(),
        "expected_container_hex": container.hex(),
    }


def reference(mode, size):
    entries = TYPED_CONTEXT if size % 2 else []
    return case(mode, f"{mode}/{size}", plaintext(size), entries)


def limit_cases():
    """The smallest and the largest external record, and the limits of a context."""
    small = plaintext(4)
    for size in (1, 4078):
        name = f"external/capacity-{size}"
        yield case("external", name, small, [], capacity=size, payload_len=size)
    yield case("caller-held", "caller-held/context-limits", small, LIMITS_CONTEXT)


def _large():
    return build("caller-held", "caller-held/large", plaintext(LARGE_SIZE), [])


def large():
    """Return the container of 300 chunks, which the JSON describes by its hash."""
    return _large()[1]


def rejections(cases):
    """Each input breaks one rule. The names with "complete" break no other rule."""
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

    def flip(name, offset):
        return replace(name, offset, bytes([blob(name)[offset] ^ 1]))

    def encrypt(name, core, parts, entries, record=b""):
        """Encrypt a body with the keys of a case, under a core and a context."""
        c = by_name[name]
        key, prefix = (
            bytes.fromhex(c[f]) for f in ("body_key_hex", "nonce_prefix_hex")
        )
        return core + record + encode_body(parts, key, prefix, core, entries)

    full_plain = bytes.fromhex(by_name[full]["plaintext_hex"])
    noncanonical = encrypt(
        full, blob(full)[:CORE], [full_plain, b""], by_name[full]["context"]
    )
    # Both bodies authenticate, so a reader that ignores the tag opens them.
    changed_tag = encrypt(small, flip(small, 71)[:CORE], [b"\0"], TYPED_CONTEXT)
    other_context = encrypt(small, blob(small)[:CORE], [b"\0"], OTHER_CONTEXT)
    short_tail = blob(multi)[: CORE + SEGMENT + 16 + 5]
    damaged = bytearray(short_tail)
    damaged[CORE + SEGMENT] ^= 1
    # Two files that open in a reader without the limits of custody_len.
    core = blob(local)[:103] + b"\0\x43"
    fields = ("kek_hex", "dek_hex", "salt_hex")
    record = local_record(*(bytes.fromhex(by_name[local][f]) for f in fields), core)
    padded = encrypt(local, core, [b"\0"], TYPED_CONTEXT, record + b"\0")
    _, too_long = build(
        "external", external, b"\0", TYPED_CONTEXT, capacity=4079, payload_len=4079
    )
    _, composed = build("caller-held", small, b"\0", COMPOSED_KEY)
    _, decomposed = build("caller-held", small, b"\0", DECOMPOSED_KEY)
    # Under the rules of an external record, this last byte would be padding.
    short_wrap = bytearray(replace(local, 121, b"\0\x2f"))
    short_wrap[170] = 0
    # Chunk 0 is short, and its flag says that another one follows.
    nonfinal = encrypt(small, blob(small)[:CORE], [b"\0", b""], TYPED_CONTEXT)
    malformed = "MalformedHeader"
    rows = [
        ("empty-file", small, b"", "NotAnAegisFile"),
        ("magic-prefix", small, b"AE", malformed),
        ("bad-magic", small, b"???\0", "NotAnAegisFile"),
        ("version-1", small, replace(small, 4, b"\x01"), "UnsupportedVersion"),
        ("unknown-version", small, b"AEG\0\x03", "UnsupportedVersion"),
        ("unknown-suite", small, b"AEG\0\x02\x02", "UnsupportedVersion"),
        ("unknown-custody", small, replace(small, 6, b"\x03"), malformed),
        ("caller-length", small, replace(small, 103, b"\0\x01"), malformed),
        ("local-length", local, replace(local, 103, b"\0\x41"), malformed),
        ("local-payload-length", local, replace(local, 121, b"\0\x2f"), malformed),
        ("external-too-short", external, replace(external, 103, b"\0\x12"), malformed),
        ("external-too-long", external, replace(external, 103, b"\x10\x01"), malformed),
        ("empty-payload", external, replace(external, 121, b"\0\0"), malformed),
        ("oversized-payload", external, replace(external, 121, b"\0\x29"), malformed),
        ("nonzero-padding", external, replace(external, 155, b"\x01"), malformed),
        ("zero-key-id", local, replace(local, CORE, bytes(16)), malformed),
        ("short-core", small, blob(small)[: CORE - 1], malformed),
        ("short-record", local, blob(local)[:170], malformed),
        ("bare-header", small, blob(small)[:CORE], "TruncatedFile"),
        ("short-body", small, blob(small)[: CORE + 15], "TruncatedFile"),
        ("boundary-cut", multi, blob(multi)[: CORE + SEGMENT + 16], "TruncatedFile"),
        ("nonfinal-short-tail", multi, short_tail, "TruncatedFile"),
        ("unknown-local-key", local, replace(local, CORE, b"?" * 16), "UnknownKek"),
        (
            "unknown-external-key",
            external,
            replace(external, CORE, b"?" * 16),
            "UnknownKek",
        ),
        ("damaged-local-wrap", local, flip(local, 170), "KeyMismatch"),
        ("damaged-external-payload", external, flip(external, 123), "KeyMismatch"),
        ("context-tag-local", local, flip(local, 71), "KeyMismatch"),
        ("context-tag-external", external, flip(external, 71), "KeyMismatch"),
        ("commitment", small, flip(small, 39), "KeyMismatch"),
        ("wrong-caller-key", small, blob(small), "KeyMismatch"),
        ("context-tag-caller", small, changed_tag, "ContextMismatch"),
        ("wrong-context", small, other_context, "ContextMismatch"),
        ("empty-trailing-chunk", full, noncanonical, "UnsealFailed"),
        ("final-short-tail", full, blob(full) + bytes(5), "UnsealFailed"),
        ("invalid-short-tail", multi, bytes(damaged), "UnsealFailed"),
        ("short-bad-magic", small, b"PK", "NotAnAegisFile"),
        ("bad-last-magic-byte", small, replace(small, 3, b"\x01"), "NotAnAegisFile"),
        ("missing-version", small, b"AEG\0", malformed),
        ("missing-suite", small, b"AEG\0\x02", malformed),
        ("local-padding", local, padded, malformed),
        ("local-payload-length-complete", local, bytes(short_wrap), malformed),
        (
            "external-without-payload-length",
            external,
            replace(external, 103, b"\0\x11"),
            malformed,
        ),
        ("external-too-long-complete", external, too_long, malformed),
        (
            "empty-payload-complete",
            external,
            replace(external, 121, bytes(34)),
            malformed,
        ),
        ("nonzero-last-padding", external, flip(external, 162), malformed),
        (
            "zero-external-key-id",
            external,
            replace(external, CORE, bytes(16)),
            malformed,
        ),
        ("local-file-in-caller-vault", small, blob(local), "UsageError"),
        ("external-file-in-caller-vault", small, blob(external), "UsageError"),
        ("caller-file-in-local-vault", local, blob(small), "UsageError"),
        ("caller-file-in-external-vault", external, blob(small), "UsageError"),
        ("external-file-in-local-vault", local, blob(external), "UnknownKek"),
        ("local-file-in-external-vault", external, blob(local), "UnknownKek"),
        ("decomposed-key", small, composed, "ContextMismatch"),
        ("composed-key", small, decomposed, "ContextMismatch"),
        ("damaged-first-chunk", multi, flip(multi, CORE), "UnsealFailed"),
        ("damaged-final-chunk", small, flip(small, CORE + 16), "UnsealFailed"),
        ("damaged-full-chunk", full, flip(full, CORE), "UnsealFailed"),
        ("cut-inside-chunk", multi, blob(multi)[: CORE + 1000], "UnsealFailed"),
        ("short-nonfinal-chunk", small, nonfinal[: CORE + 17], "UnsealFailed"),
        ("data-after-the-end", full, blob(full) + bytes(32), "UnsealFailed"),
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
        if name == "wrong-context":
            item["context"] = OTHER_CONTEXT
        if name == "decomposed-key":
            item["context"] = DECOMPOSED_KEY
        if name == "composed-key":
            item["context"] = COMPOSED_KEY
        out.append(item)
    return out


def corpus():
    cases = [reference(mode, size) for mode in MODES for size in SIZES]
    cases += limit_cases()
    fields, container = _large()
    return {
        "format_version": 2,
        "generated": "2026-12-30",
        "note": (
            "FROZEN. Regenerating this file is a format change. "
            "See docs/file-format.md §8."
        ),
        "external_fixture": (
            "Public test lookup. Token = SHA256(ASCII(aegis-kat-external) || 00 || "
            "DEK || custody_aad), repeated and cut at the payload_len of the record. "
            "An ID other than that of the case raises UnknownKek. Another token "
            "raises KeyMismatch. Otherwise the lookup returns the DEK of the case."
        ),
        "cases": cases,
        "large": fields
        | {
            "plaintext_rule": "The bytes 00 to ff, repeated and cut at size.",
            "size": LARGE_SIZE,
            "container_size": len(container),
            "container_sha256": digest(container).hex(),
        },
        "negative": rejections(cases),
    }


def main():
    target = Path(__file__).with_name("v2.json")
    if target.exists():
        raise SystemExit("v2.json already exists")
    # Publish complete bytes exclusively, even if two manual invocations race.
    with TemporaryDirectory(dir=target.parent) as tmp:
        candidate = Path(tmp, "candidate")
        candidate.write_bytes((json.dumps(corpus(), indent=2) + "\n").encode("utf-8"))
        os.link(candidate, target)


if __name__ == "__main__":
    main()
