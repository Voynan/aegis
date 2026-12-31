"""Compatibility checks shared by the source matrix and installed-wheel release job.

Both reference files are frozen. Version 1 is no longer readable. The container of the
long case of version 2 is not in its file, so the generator builds it here.
"""

import importlib.util
import json
from hashlib import sha256
from io import BytesIO
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import aegis
from aegis import context, envelope

TESTS = Path(__file__).resolve().parents[1]
GENERATOR = TESTS / "vectors" / "generate_v2.py"
REFERENCE_V2 = TESTS / "vectors" / "v2.json"
V2_SHA256 = "c0397ab778a2570efde6f76ba9c3557b56ff0f260e82a4d5ca1b42004646efc6"
REFERENCE_V1 = TESTS / "vectors" / "v1.json"
V1_SHA256 = "d3d0c116cdda7f3c6f65f73c517de42ed607285b7a1c6cabb09ac5c6608edde4"
MODES = ("caller-held", "local-kek", "external")
SIZES = (0, 1, 65535, 65536, 65537, 131072)
SIZED = tuple(f"{mode}/{size}" for mode in MODES for size in SIZES)
LIMITS = ("external/capacity-1", "external/capacity-4078", "caller-held/context-limits")
NAMES = SIZED + LIMITS
ERROR_GROUPS = {
    "UsageError": (
        "local-file-in-caller-vault",
        "external-file-in-caller-vault",
        "caller-file-in-local-vault",
        "caller-file-in-external-vault",
    ),
    "NotAnAegisFile": (
        "empty-file",
        "bad-magic",
        "bad-last-magic-byte",
        "short-bad-magic",
    ),
    "MalformedHeader": (
        "magic-prefix",
        "missing-version",
        "missing-suite",
        "unknown-custody",
        "caller-length",
        "local-length",
        "local-padding",
        "local-payload-length",
        "local-payload-length-complete",
        "external-too-short",
        "external-without-payload-length",
        "external-too-long",
        "external-too-long-complete",
        "empty-payload",
        "empty-payload-complete",
        "oversized-payload",
        "nonzero-padding",
        "nonzero-last-padding",
        "zero-key-id",
        "zero-external-key-id",
        "short-core",
        "short-record",
    ),
    "UnsupportedVersion": ("unknown-version", "unknown-suite", "version-1"),
    "TruncatedFile": (
        "bare-header",
        "short-body",
        "boundary-cut",
        "nonfinal-short-tail",
    ),
    "UnknownKek": (
        "unknown-local-key",
        "unknown-external-key",
        "external-file-in-local-vault",
        "local-file-in-external-vault",
    ),
    "KeyMismatch": (
        "commitment",
        "wrong-caller-key",
        "damaged-local-wrap",
        "damaged-external-payload",
        "context-tag-local",
        "context-tag-external",
    ),
    "ContextMismatch": (
        "context-tag-caller",
        "wrong-context",
        "decomposed-key",
        "composed-key",
    ),
    "UnsealFailed": (
        "empty-trailing-chunk",
        "final-short-tail",
        "invalid-short-tail",
        "damaged-first-chunk",
        "damaged-final-chunk",
        "damaged-full-chunk",
        "cut-inside-chunk",
        "short-nonfinal-chunk",
        "data-after-the-end",
    ),
}
ERRORS = {name: kind for kind, names in ERROR_GROUPS.items() for name in names}


class Pipe(BytesIO):
    def seekable(self):
        return False

    def seek(self, *args):
        raise AssertionError("sequential input must not seek")


class ReferenceSource:
    """A public lookup fixture for synthetic DEKs in the external vectors."""

    def __init__(self, case):
        self.key_id = bytes.fromhex(case["key_id_hex"])
        self.capacity = case["capacity"]
        self.dek = bytes.fromhex(case["dek_hex"])
        container = bytes.fromhex(case["expected_container_hex"])
        self.payload_len = int.from_bytes(container[121:123], "big")

    def token(self, dek, aad):
        token = sha256(b"aegis-kat-external\x00" + dek + aad).digest()
        return (token * (self.payload_len // 32 + 1))[: self.payload_len]

    def wrap(self, dek, aad):
        return self.key_id, self.token(dek, aad)

    def unwrap(self, key_id, payload, aad):
        if key_id != self.key_id:
            raise aegis.UnknownKek(
                file_key_id=key_id, available_key_ids=(self.key_id,), file_custody=2
            )
        if payload != self.token(self.dek, aad):
            raise aegis.KeyMismatch(reason="unwrap")
        return self.dek


def binding_of(entries):
    # The limits of an int are strings in the JSON, because a number could lose digits.
    read = {"bytes": bytes.fromhex, "int": int}
    return {
        key: read.get(kind, lambda same: same)(value) for key, kind, value in entries
    }


def inputs(case):
    mode = case["mode"]
    if mode == "caller-held":
        vault = aegis.Vault(key=aegis.CallerHeld())
        options = {"key": bytes.fromhex(case["dek_hex"])}
    elif mode == "external":
        vault = aegis.Vault(key=ReferenceSource(case))
        options = {}
    else:
        vault = aegis.Vault(key=aegis.BytesKey(bytes.fromhex(case["kek_hex"])))
        options = {}
    return vault, binding_of(case["context"]), options


@pytest.fixture(scope="module")
def generator():
    assert GENERATOR.is_file(), "missing v2 generator"
    spec = importlib.util.spec_from_file_location("generate_v2", GENERATOR)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def corpus():
    return json.loads(REFERENCE_V2.read_bytes())


@pytest.fixture(scope="module")
def cases(corpus):
    return {c["name"]: c for c in corpus["cases"]}


@pytest.fixture(scope="module")
def long_container(generator):
    return generator.large()


@pytest.mark.req("US-014.AC1")
@pytest.mark.parametrize("source", [Pipe, BytesIO])
def test_version_1_is_refused(source):
    assert REFERENCE_V1.is_file(), "missing v1 reference corpus"
    raw = REFERENCE_V1.read_bytes()
    assert sha256(raw).hexdigest() == V1_SHA256
    corpus = json.loads(raw)
    containers = [bytes.fromhex(c["expected_container_hex"]) for c in corpus["cases"]]
    containers += [bytes.fromhex(c["container_hex"]) for c in corpus["negative"]]
    refused = [c for c in containers if c[:5] == b"AEG\x00\x01"]
    assert len(refused) == 40
    vault = aegis.Vault(key=aegis.BytesKey(bytes(range(32))))
    for container in refused:
        src = source(container)
        with pytest.raises(aegis.UnsupportedVersion) as caught:
            vault.unsealed(src, context={})
        assert (caught.value.version, caught.value.suite) == (1, None)
        assert src.tell() == 5


@pytest.mark.req("US-014.AC2")
def test_reference_inventory():
    assert REFERENCE_V2.is_file(), "missing v2 reference corpus"
    raw = REFERENCE_V2.read_bytes()
    assert sha256(raw).hexdigest() == V2_SHA256
    corpus = json.loads(raw)
    assert corpus["format_version"] == 2
    assert corpus["note"].startswith("FROZEN.")
    assert sorted(case["name"] for case in corpus["cases"]) == sorted(NAMES)
    assert sorted((c["name"], c["error"]) for c in corpus["negative"]) == sorted(
        ERRORS.items()
    )
    frozen = json.loads(REFERENCE_V1.read_bytes())
    fields = ("dek_hex", "salt_hex")
    keys = [{c[f] for c in part["cases"] for f in fields} for part in (corpus, frozen)]
    assert keys[0].isdisjoint(keys[1])
    for mode in MODES:
        group = [c for c in corpus["cases"] if c["mode"] == mode and c["name"] in SIZED]
        assert sorted(len(bytes.fromhex(c["plaintext_hex"])) for c in group) == list(
            SIZES
        )
        assert any(not c["context"] for c in group)
        assert any(
            {kind for _, kind, _ in c["context"]}
            == {"str", "bytes", "int", "bool", "null"}
            and {"\uff5e", "\U0001f600"} <= {key for key, _, _ in c["context"]}
            for c in group
        )


@pytest.mark.req("US-014.AC2")
def test_reference_provenance(corpus, generator):
    """The generator, which never imports Aegis, still gives every value of the file."""
    assert generator.corpus() == corpus


@pytest.mark.req("US-014.AC2")
@pytest.mark.parametrize("capacity", [1, 4078])
def test_reference_record_limits(cases, capacity):
    """The smallest and the largest record that the format allows, without padding."""
    case = cases[f"external/capacity-{capacity}"]
    assert case["capacity"] == capacity
    container = bytes.fromhex(case["expected_container_hex"])
    assert int.from_bytes(container[103:105], "big") == 18 + capacity
    assert int.from_bytes(container[121:123], "big") == capacity


@pytest.mark.req("US-014.AC2")
def test_reference_context_limits(cases):
    binding = binding_of(cases["caller-held/context-limits"]["context"])
    values = [(type(value), value) for value in binding.values()]
    assert "" in binding
    for limit in (False, "", b"", -(2**63), 2**63 - 1):
        assert (type(limit), limit) in values


@pytest.mark.req("US-014.AC2")
@pytest.mark.parametrize("name", NAMES)
def test_reference_writer(cases, name):
    case = cases[name]
    dek, salt = (bytes.fromhex(case[field]) for field in ("dek_hex", "salt_hex"))
    vault, binding, _ = inputs(case)
    digest = context.context_hash(context.canonicalize(binding))
    derived = envelope.schedule(dek, salt, digest)
    assert bytes(derived.body_key).hex() == case["body_key_hex"]
    assert bytes(derived.nonce_prefix).hex() == case["nonce_prefix_hex"]
    assert derived.commitment.hex() == case["commitment_hex"]
    assert derived.context_tag.hex() == case["context_tag_hex"]
    assert envelope.commitment(dek, salt).hex() == case["commitment_hex"]
    parts = vault._seal_parts(
        BytesIO(bytes.fromhex(case["plaintext_hex"])),
        context.canonicalize(binding),
        dek,
        salt,
    )
    assert b"".join(parts) == bytes.fromhex(case["expected_container_hex"])


@pytest.mark.req("US-014.AC3")
@pytest.mark.parametrize("name", NAMES)
@pytest.mark.parametrize("source", [Pipe, BytesIO])
def test_reference_reader(cases, name, source):
    case = cases[name]
    vault, binding, options = inputs(case)
    with vault.unsealed(
        source(bytes.fromhex(case["expected_container_hex"])),
        context=binding,
        **options,
    ) as reader:
        assert reader.read() == bytes.fromhex(case["plaintext_hex"])


@pytest.mark.req("US-014.AC4")
@pytest.mark.parametrize("name", ERRORS)
@pytest.mark.parametrize("source", [Pipe, BytesIO])
def test_reference_rejection(corpus, cases, name, source):
    item = next(c for c in corpus["negative"] if c["name"] == name)
    vault, binding, options = inputs(cases[item["inputs"]])
    if "caller_key_hex" in item:
        options["key"] = bytes.fromhex(item["caller_key_hex"])
    if "context" in item:
        binding = binding_of(item["context"])
    error = getattr(aegis, ERRORS[name])
    with (
        pytest.raises(error) as caught,
        vault.unsealed(
            source(bytes.fromhex(item["container_hex"])), context=binding, **options
        ) as reader,
    ):
        reader.read()
    assert type(caught.value) is error


@pytest.mark.req("US-014.AC5")
@pytest.mark.parametrize("source", [Pipe, BytesIO])
def test_long_case(corpus, long_container, source):
    case = corpus["large"]
    assert len(long_container) == case["container_size"]
    assert sha256(long_container).hexdigest() == case["container_sha256"]
    plain = (bytes(range(256)) * (case["size"] // 256 + 1))[: case["size"]]
    vault, binding, options = inputs(case)
    dek, salt = (bytes.fromhex(case[field]) for field in ("dek_hex", "salt_hex"))
    written = sha256()
    for part in vault._seal_parts(
        source(plain), context.canonicalize(binding), dek, salt
    ):
        written.update(part)
    assert written.hexdigest() == case["container_sha256"]
    with vault.unsealed(source(long_container), context=binding, **options) as reader:
        assert reader.read() == plain


@pytest.mark.req("US-014.AC5")
@pytest.mark.parametrize(
    ("counter", "first_failure"),
    [(lambda i: i, None), (lambda i: min(i, 1), 2), (lambda i: i % 256, 256)],
)
def test_long_case_counters(corpus, long_container, counter, first_failure):
    """A decoder whose counter stops at 1 or wraps at 256 must fail, without Aegis."""
    case = corpus["large"]
    cipher = AESGCM(bytes.fromhex(case["body_key_hex"]))
    prefix = bytes.fromhex(case["nonce_prefix_hex"])
    core, body = long_container[:105], long_container[105:]
    aad = sha256(b"aegis-hdr-v2\0" + core).digest() + sha256(b"aegis-ctx-v2\0").digest()
    failed = None
    for index in (0, 1, 2, 255, 256, 299):
        nonce = prefix + counter(index).to_bytes(4, "big") + bytes([index == 299])
        try:
            cipher.decrypt(nonce, body[index * 65552 : (index + 1) * 65552], aad)
        except InvalidTag:
            failed = index
            break
    assert failed == first_failure
