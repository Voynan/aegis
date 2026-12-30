"""Literal v2 layouts and rejection order, independent of serializer output."""

from dataclasses import FrozenInstanceError, replace

import pytest

from aegis import format as fmt
from aegis.errors import MalformedHeader, NotAnAegisFile, UnsupportedVersion

LAYOUT = {
    "MAGIC": b"AEG\x00",
    "VERSION": 2,
    "SUITE": 1,
    "MAGIC_OFFSET": 0,
    "VERSION_OFFSET": 4,
    "SUITE_OFFSET": 5,
    "CUSTODY_OFFSET": 6,
    "SALT_OFFSET": 7,
    "COMMITMENT_OFFSET": 39,
    "CONTEXT_TAG_OFFSET": 71,
    "CUSTODY_LEN_OFFSET": 103,
    "RECORD_OFFSET": 105,
    "KEY_ID_OFFSET": 0,
    "PAYLOAD_LEN_OFFSET": 16,
    "PAYLOAD_OFFSET": 18,
    "CORE_LEN": 105,
    "LOCAL_CUSTODY_LEN": 66,
    "LOCAL_PAYLOAD_LEN": 48,
    "MAX_CUSTODY_LEN": 4096,
    "L_HDR": b"aegis-hdr-v2\x00",
    "L_CTX": b"aegis-ctx-v2\x00",
    "L_CUSTODY": b"aegis-custody-v2\x00",
    "L_KEK_ID": b"aegis-kek-id\x00",
    "INFO_BODY_KEY": b"aegis-body-key-v2",
    "INFO_NONCE_PREFIX": b"aegis-nonce-prefix-v2",
    "INFO_COMMITMENT": b"aegis-commitment-v2",
    "INFO_CONTEXT": b"aegis-context-v2",
    "INFO_DEK_WRAP": b"aegis-dek-wrap-v2",
}


@pytest.mark.req("US-005.AC1")
@pytest.mark.parametrize(("name", "literal"), LAYOUT.items())
def test_layout_constants(name, literal):
    actual = getattr(fmt, name, None)
    assert actual == literal
    if name.startswith(("L_", "INFO_")):
        assert actual not in (literal[:-1], literal + b"\x00")


M = b"AEG\x00"
PREFIX = M + b"\x02\x01"

PREFIX_ERRORS = [
    (b"", NotAnAegisFile, {"reason": "empty"}),
    *((data, NotAnAegisFile, {"reason": "magic"}) for data in (b"X", b"AZ", b"AEG!")),
    *(
        (M[:n], MalformedHeader, {"reason": "short", "field": "magic"})
        for n in (1, 2, 3)
    ),
    (M, MalformedHeader, {"reason": "short", "field": "version"}),
    (M + b"\x02", MalformedHeader, {"reason": "short", "field": "suite"}),
    *(
        (
            M + bytes([version]) + tail,
            UnsupportedVersion,
            {"version": version, "suite": None},
        )
        for version in (0, 1, 3)
        for tail in (b"", b"\xff" * 112)
    ),
    *(
        (
            M + b"\x02" + bytes([suite]),
            UnsupportedVersion,
            {"version": 2, "suite": suite},
        )
        for suite in (0, 2)
    ),
]


@pytest.mark.req("US-005.AC2")
def test_prefix_boundary():
    assert fmt.check_magic(M) is None
    assert fmt.check_version(M + b"\x02") is None
    assert fmt.check_suite(PREFIX) is None


@pytest.mark.req("US-005.AC2")
@pytest.mark.parametrize(("data", "expected", "attrs"), PREFIX_ERRORS)
def test_prefix_failure(data, expected, attrs):
    stage = {"magic": 0, "version": 1, "suite": 2}.get(attrs.get("field"), 0)
    if expected is UnsupportedVersion:
        stage = 1 if attrs["suite"] is None else 2
    for check in (fmt.check_magic, fmt.check_version, fmt.check_suite)[stage:]:
        with pytest.raises(expected) as caught:
            check(data)
        assert type(caught.value) is expected
        assert {k: getattr(caught.value, k) for k in attrs} == attrs


S = bytes(range(32))
C = bytes(range(32, 64))
T = bytes(range(64, 96))
K = b"k" * 16


def core_bytes(mode, size):
    return PREFIX + bytes([mode]) + S + C + T + size.to_bytes(2, "big")


BAD_PAIRS = [
    (3, 0),
    (3, 65535),
    (0, 1),
    (1, 65),
    (1, 67),
    (2, 18),
    (2, 4097),
    (2, 65535),
]


@pytest.mark.req("US-005.AC3")
@pytest.mark.parametrize(
    ("mode", "size"), [(0, 0), (1, 66), (2, 19), (2, 258), (2, 4096)]
)
def test_core_bytes(mode, size):
    raw = core_bytes(mode, size)
    core = fmt.Core(mode, S, C, T, size)
    assert core.to_bytes() == raw
    assert fmt.Core.from_bytes(raw) == core
    with pytest.raises(FrozenInstanceError):
        core.custody_len = 19


def check_malformed(operation, field, reason="invalid"):
    with pytest.raises(MalformedHeader) as caught:
        operation()
    assert (caught.value.field, caught.value.reason) == (field, reason)


@pytest.mark.req("US-005.AC3")
@pytest.mark.parametrize(("data", "expected", "attrs"), PREFIX_ERRORS)
def test_core_prefix(data, expected, attrs):
    with pytest.raises(expected) as caught:
        fmt.Core.from_bytes(data)
    assert {k: getattr(caught.value, k) for k in attrs} == attrs


@pytest.mark.req("US-005.AC3")
@pytest.mark.parametrize("length", [*range(6, 105), 106])
def test_core_length(length):
    raw = (core_bytes(0, 0) + b"x")[:length]
    check_malformed(
        lambda: fmt.Core.from_bytes(raw), "core", "short" if length < 105 else "excess"
    )


@pytest.mark.req("US-005.AC3")
@pytest.mark.parametrize(("mode", "size"), BAD_PAIRS)
def test_invalid_core(mode, size):
    field = "custody" if mode == 3 else "custody_len"
    check_malformed(lambda: fmt.Core.from_bytes(core_bytes(mode, size)), field)
    check_malformed(fmt.Core(mode, S, C, T, size).to_bytes, field)


@pytest.mark.req("US-005.AC3")
@pytest.mark.parametrize(
    ("field", "value"),
    [
        *(
            (key, bytes(length))
            for key in ("salt", "commitment", "context_tag")
            for length in (31, 33)
        ),
        ("custody_len", -1),
        ("custody_len", 65536),
    ],
)
def test_invalid_core_write(field, value):
    bad = replace(fmt.Core(2, S, C, T, 19), **{field: value})
    check_malformed(bad.to_bytes, field)


def valid_headers():
    return [
        (fmt.Header(fmt.Core(0, S, C, T, 0), None), core_bytes(0, 0)),
        (
            fmt.Header(fmt.Core(1, S, C, T, 66), fmt.CustodyRecord(K, b"w" * 48)),
            core_bytes(1, 66) + K + b"\x00\x30" + b"w" * 48,
        ),
        (
            fmt.Header(fmt.Core(2, S, C, T, 19), fmt.CustodyRecord(K, b"\x00")),
            core_bytes(2, 19) + K + b"\x00\x01\x00",
        ),
        (
            fmt.Header(fmt.Core(2, S, C, T, 22), fmt.CustodyRecord(K, b"x\x00")),
            core_bytes(2, 22) + K + b"\x00\x02x\x00\x00\x00",
        ),
        (
            fmt.Header(fmt.Core(2, S, C, T, 4096), fmt.CustodyRecord(K, b"w" * 4078)),
            core_bytes(2, 4096) + K + b"\x0f\xee" + b"w" * 4078,
        ),
    ]


@pytest.mark.req("US-005.AC4")
@pytest.mark.parametrize(
    ("header", "raw"), valid_headers(), ids=["caller", "local", "min", "padded", "max"]
)
def test_exact_header(header, raw):
    assert header.to_bytes() == raw
    assert fmt.Header.from_bytes(raw) == header
    assert len(raw) == 105 + header.core.custody_len
    with pytest.raises(FrozenInstanceError):
        header.record = None
    if header.record is not None:
        with pytest.raises(FrozenInstanceError):
            header.record.payload = b""


@pytest.mark.req("US-005.AC4")
def test_header_boundary():
    for _, raw in valid_headers():
        for cut in range(1, len(raw)):
            with pytest.raises(MalformedHeader):
                fmt.Header.from_bytes(raw[:cut])
        for extra in (b"\x00", b"body"):
            with pytest.raises(MalformedHeader) as caught:
                fmt.Header.from_bytes(raw + extra)
            assert (caught.value.field, caught.value.reason) == ("header", "excess")


@pytest.mark.req("US-005.AC4")
@pytest.mark.parametrize(("data", "expected", "attrs"), PREFIX_ERRORS)
def test_header_prefix(data, expected, attrs):
    with pytest.raises(expected) as caught:
        fmt.Header.from_bytes(data)
    assert {k: getattr(caught.value, k) for k in attrs} == attrs


@pytest.mark.req("US-005.AC4")
@pytest.mark.parametrize(("mode", "size"), BAD_PAIRS)
def test_header_bad_declaration(mode, size):
    field = "custody" if mode == 3 else "custody_len"
    check_malformed(lambda: fmt.Header.from_bytes(core_bytes(mode, size)), field)


LOCAL = fmt.Core(1, S, C, T, 66)
EXTERNAL = fmt.Core(2, S, C, T, 22)
RECORD = fmt.CustodyRecord(K, b"w" * 48)


@pytest.mark.req("US-005.AC5")
@pytest.mark.parametrize(
    ("core", "record", "field"),
    [
        (fmt.Core(0, S, C, T, 0), RECORD, "record"),
        (LOCAL, None, "record"),
        (EXTERNAL, None, "record"),
        (LOCAL, fmt.CustodyRecord(K, bytes(47)), "payload_len"),
        (LOCAL, fmt.CustodyRecord(K, bytes(49)), "payload_len"),
        (EXTERNAL, fmt.CustodyRecord(K, b""), "payload_len"),
        (EXTERNAL, fmt.CustodyRecord(K, bytes(5)), "payload_len"),
        *(
            (core, fmt.CustodyRecord(key, payload), "key_id")
            for key in (bytes(16), b"a" * 15, b"a" * 17)
            for core, payload in ((LOCAL, bytes(48)), (EXTERNAL, b"x"))
        ),
    ],
)
def test_bad_record_write(core, record, field):
    check_malformed(fmt.Header(core, record).to_bytes, field)


@pytest.mark.req("US-005.AC5")
@pytest.mark.parametrize(
    ("raw", "field"),
    [
        *(
            (core_bytes(1, 66) + K + n.to_bytes(2, "big") + bytes(48), "payload_len")
            for n in (47, 49)
        ),
        (core_bytes(1, 66) + bytes(16) + b"\x00\x30" + bytes(48), "key_id"),
        (core_bytes(2, 22) + K + b"\x00\x05abcd", "payload_len"),
        (core_bytes(2, 22) + bytes(16) + b"\x00\x00abcd", "payload_len"),
        (core_bytes(2, 22) + bytes(16) + b"\x00\x01ab\x00\x00", "padding"),
        (core_bytes(2, 22) + bytes(16) + b"\x00\x01a\x00\x00b", "padding"),
        (core_bytes(2, 22) + bytes(16) + b"\x00\x01a\x00\x00\x00", "key_id"),
    ],
)
def test_bad_record_read(raw, field):
    check_malformed(lambda: fmt.Header.from_bytes(raw), field)
