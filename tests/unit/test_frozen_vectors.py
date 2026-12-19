"""Compatibility checks shared by the source matrix and installed-wheel release job."""

import json
from hashlib import sha256
from io import BytesIO
from pathlib import Path

import pytest

import aegis
from aegis import context, envelope

REFERENCE = Path(__file__).resolve().parents[1] / "vectors" / "v1.json"
REFERENCE_SHA256 = "d3d0c116cdda7f3c6f65f73c517de42ed607285b7a1c6cabb09ac5c6608edde4"
MODES = ("caller-held", "local-kek", "external")
SIZES = (0, 1, 65535, 65536, 65537, 131072)
NAMES = tuple(f"{mode}/{size}" for mode in MODES for size in SIZES)
ERROR_GROUPS = {
    "NotAnAegisFile": ("empty-file", "bad-magic"),
    "MalformedHeader": (
        "magic-prefix",
        "unknown-custody",
        "caller-length",
        "local-length",
        "local-payload-length",
        "external-too-short",
        "external-too-long",
        "empty-payload",
        "oversized-payload",
        "nonzero-padding",
        "zero-key-id",
        "short-core",
        "short-record",
    ),
    "UnsupportedVersion": ("unknown-version", "unknown-suite"),
    "TruncatedFile": (
        "bare-header",
        "short-body",
        "boundary-cut",
        "nonfinal-short-tail",
    ),
    "KeyMismatch": ("commitment", "wrong-caller-key"),
    "UnsealFailed": ("empty-trailing-chunk", "final-short-tail", "invalid-short-tail"),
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

    def wrap(self, dek, aad):
        return sha256(b"aegis-kat-external\x00" + dek + aad).digest()

    def unwrap(self, key_id, payload, aad):
        assert key_id == self.key_id
        assert payload == self.wrap(self.dek, aad)
        return self.dek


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
    binding = {
        key: bytes.fromhex(value) if kind == "bytes" else value
        for key, kind, value in case["context"]
    }
    return vault, binding, options


@pytest.fixture(scope="module")
def corpus():
    assert REFERENCE.is_file(), "missing v1 reference corpus"
    return json.loads(REFERENCE.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def cases(corpus):
    return {c["name"]: c for c in corpus["cases"]}


@pytest.mark.req("US-014.AC1")
def test_reference_inventory():
    assert REFERENCE.is_file(), "missing v1 reference corpus"
    raw = REFERENCE.read_bytes()
    assert sha256(raw).hexdigest() == REFERENCE_SHA256
    corpus = json.loads(raw)
    assert corpus["format_version"] == 1
    assert corpus["note"].startswith("FROZEN.")
    assert sorted(case["name"] for case in corpus["cases"]) == sorted(NAMES)
    assert sorted((c["name"], c["error"]) for c in corpus["negative"]) == sorted(
        ERRORS.items()
    )
    for mode in MODES:
        group = [c for c in corpus["cases"] if c["mode"] == mode]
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
@pytest.mark.parametrize("name", NAMES)
def test_reference_writer(cases, name):
    case = cases[name]
    dek, salt = (bytes.fromhex(case[field]) for field in ("dek_hex", "salt_hex"))
    derived = envelope.schedule(dek, salt)
    assert derived.body_key.hex() == case["body_key_hex"]
    assert derived.nonce_prefix.hex() == case["nonce_prefix_hex"]
    assert derived.commitment.hex() == case["commitment_hex"]
    vault, binding, _ = inputs(case)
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
    error = getattr(aegis, ERRORS[name])
    with (
        pytest.raises(error) as caught,
        vault.unsealed(
            source(bytes.fromhex(item["container_hex"])), context=binding, **options
        ) as reader,
    ):
        reader.read()
    assert type(caught.value) is error
