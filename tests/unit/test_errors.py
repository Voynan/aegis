"""Caller-visible exception families and diagnostics."""

import pickle

import pytest

from aegis import errors


@pytest.mark.req("US-004.AC1")
@pytest.mark.parametrize(
    ("child", "parent"),
    [
        (errors.AegisError, Exception),
        (errors.ConfigurationError, errors.AegisError),
        (errors.FormatError, errors.AegisError),
        (errors.NotAnAegisFile, errors.FormatError),
        (errors.UnsupportedVersion, errors.FormatError),
        (errors.MalformedHeader, errors.FormatError),
        (errors.UnknownKek, errors.AegisError),
        (errors.UnsealFailed, errors.AegisError),
        (errors.KeyMismatch, errors.UnsealFailed),
        (errors.ContextMismatch, errors.UnsealFailed),
        (errors.TruncatedFile, errors.UnsealFailed),
        (errors.UsageError, errors.AegisError),
    ],
)
def test_direct_parent(child, parent):
    assert child.__bases__ == (parent,)


@pytest.mark.req("US-004.AC2")
@pytest.mark.parametrize(
    ("cls", "kwargs", "reason"),
    [
        (errors.AegisError, {}, "sample"),
        (errors.FormatError, {}, "sample"),
        (errors.NotAnAegisFile, {}, "empty"),
        (errors.NotAnAegisFile, {}, "magic"),
        (errors.MalformedHeader, {"field": "core"}, "short"),
        (errors.MalformedHeader, {"field": "core"}, "excess"),
        (errors.MalformedHeader, {"field": "core"}, "invalid"),
    ],
)
def test_format_metadata(cls, kwargs, reason):
    error = cls(reason=reason, **kwargs)
    assert getattr(error, "reason", None) == reason
    for name, value in kwargs.items():
        assert getattr(error, name, None) == value


@pytest.mark.req("US-004.AC2")
@pytest.mark.parametrize(
    ("args", "expected"),
    [
        ({"version": 2}, (2, None, "version")),
        ({"version": 1, "suite": 0}, (1, 0, "suite")),
        ({"version": 1, "suite": 2}, (1, 2, "suite")),
    ],
)
def test_unsupported_format_metadata(args, expected):
    error = errors.UnsupportedVersion(**args)
    assert (error.version, error.suite, error.reason) == expected


@pytest.mark.req("US-004.AC2")
@pytest.mark.parametrize(
    ("version", "suite", "advised"),
    [(0, None, False), (1, None, False), (3, None, True), (2, 9, True)],
)
def test_upgrade_advice(version, suite, advised):
    error = errors.UnsupportedVersion(version=version, suite=suite)
    assert ("upgrade" in str(error)) is advised


@pytest.mark.req("US-011.AC9")
def test_wrap_advice():
    # The author of a key source meets this error in the first seal.
    error = errors.UsageError(field="payload", reason="invalid_wrap")
    assert "key source" in str(error)


@pytest.mark.req("US-004.AC3")
@pytest.mark.parametrize(
    ("ids", "mode"), [((b"a" * 16,), None), ((), 1), ((b"a" * 16, b"b" * 16), 2)]
)
def test_unknown_kek(ids, mode):
    args = {} if mode is None else {"file_custody": mode}
    error = errors.UnknownKek(file_key_id=b"x" * 16, available_key_ids=ids, **args)
    assert (error.file_key_id, error.available_key_ids, error.file_custody) == (
        b"x" * 16,
        ids,
        mode,
    )
    assert error.reason == "unknown_kek"


@pytest.mark.req("US-004.AC3")
@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (errors.UnsealFailed(), "authentication"),
        (errors.ContextMismatch(), "context"),
        (errors.TruncatedFile(), "truncated"),
        (errors.KeyMismatch(reason="unwrap"), "unwrap"),
        (errors.KeyMismatch(reason="commitment"), "commitment"),
    ],
)
def test_body_reason(error, expected):
    assert isinstance(error, errors.UnsealFailed)
    assert error.reason == expected


@pytest.mark.req("US-004.AC3")
def test_unknown_mismatch_reason():
    with pytest.raises(ValueError):  # noqa: PT011 - no message matching
        errors.KeyMismatch(reason="context")


@pytest.mark.req("US-004.AC4")
@pytest.mark.parametrize(
    ("cls", "field", "reason"),
    [
        (errors.ConfigurationError, "key", "missing"),
        (errors.UsageError, "value", "range"),
    ],
)
def test_call_metadata(cls, field, reason):
    error = cls(field=field, reason=reason)
    assert (error.field, error.reason) == (field, reason)


@pytest.mark.req("US-004.AC4")
def test_type_advice():
    error = errors.UsageError(
        field="value", reason="type", type_name="IntEnum", hint="int(v)"
    )
    assert (error.type_name, error.hint) == ("IntEnum", "int(v)")


@pytest.mark.req("US-004.AC4")
def test_safe_rendering():
    marker = b"synthetic-rejected-value"
    for error in (
        errors.AegisError(reason=marker.decode()),
        errors.FormatError(reason=marker.decode()),
        errors.MalformedHeader(field="core", reason=marker.decode()),
        errors.ConfigurationError(field="key", reason=marker.decode()),
        errors.UsageError(field="key", reason=marker.decode()),
        errors.UnknownKek(file_key_id=b"id" * 8, available_key_ids=()),
        errors.UnsupportedVersion(version=2),
        errors.NotAnAegisFile(reason="magic"),
        errors.UnsealFailed(),
        errors.KeyMismatch(reason="unwrap"),
        errors.ContextMismatch(),
        errors.TruncatedFile(),
    ):
        for text in (str(error), repr(error)):
            assert marker not in text.encode()
            assert marker.hex() not in text


@pytest.mark.req("US-004.AC6")
@pytest.mark.parametrize(
    "error",
    [
        errors.AegisError(reason="sample"),
        errors.ConfigurationError(field="key", reason="missing"),
        errors.FormatError(reason="sample"),
        errors.NotAnAegisFile(reason="empty"),
        errors.UnsupportedVersion(version=1, suite=0),
        errors.MalformedHeader(field="core", reason="short"),
        errors.UnknownKek(
            file_key_id=b"x" * 16, available_key_ids=(b"y" * 16,), file_custody=1
        ),
        errors.UnsealFailed(),
        errors.KeyMismatch(reason="unwrap"),
        errors.ContextMismatch(),
        errors.TruncatedFile(),
        errors.UsageError(
            field="value", reason="type", type_name="IntEnum", hint="int(v)"
        ),
    ],
)
def test_worker_error_round_trip(error):
    # The process pool uses this protocol to return failures to the caller.
    payload = pickle.dumps(error)
    try:
        restored = pickle.loads(payload)  # noqa: S301 - bytes produced by this test
    except TypeError as exc:
        pytest.fail(f"Worker error could not be reconstructed: {exc}")
    assert type(restored) is type(error)
    assert vars(restored) == vars(error)
    assert restored.args == error.args
