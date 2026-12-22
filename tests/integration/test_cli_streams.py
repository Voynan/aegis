"""Interoperate with the Python API over binary pipes."""

import base64
import os
import subprocess
import sys
from io import BytesIO, TextIOWrapper

import pytest

from aegis import BytesKey, Vault
from aegis.cli.__main__ import main

KEY = bytes(range(32))
ENV = {"AEGIS_MASTER_KEY": base64.b64encode(KEY).decode("ascii")}


@pytest.mark.req("US-019.AC1")
@pytest.mark.parametrize("paths", [[], ["-", "-"]])
@pytest.mark.parametrize("size", [0, 65536, 65537])
def test_binary_pipe(run_cli, paths, size):
    payload = (b"\r\n\x00\xff" + bytes(range(256)) * 256)[:size]
    vault = Vault(key=BytesKey(KEY))
    sealed = run_cli("seal", *paths, data=payload, env=ENV, installed=bool(paths))
    assert sealed.returncode == 0
    assert not sealed.stderr
    assert vault.unseal_bytes(sealed.stdout, context={}) == payload
    opened = run_cli(
        "unseal",
        *paths,
        data=vault.seal_bytes(payload, context={}),
        env=ENV,
        installed=not paths,
    )
    assert (opened.returncode, opened.stdout, opened.stderr) == (0, payload, b"")


@pytest.mark.req("US-019.AC1")
def test_binary_pipe_lifetime(monkeypatch):
    monkeypatch.setenv("AEGIS_MASTER_KEY", ENV["AEGIS_MASTER_KEY"])
    payload = bytes(range(256))
    data = payload
    for command in ("seal", "unseal"):
        source, target = BytesIO(data), BytesIO()
        monkeypatch.setattr(sys, "stdin", TextIOWrapper(source))
        monkeypatch.setattr(sys, "stdout", TextIOWrapper(target))
        assert main([command, "-", "-"]) == 0
        assert not source.closed
        assert not target.closed
        data = target.getvalue()
    assert data == payload


@pytest.mark.req("US-019.AC2")
@pytest.mark.parametrize("primary_kind", ["env", "file"])
def test_mixed_previous_keys(run_cli, tmp_path, primary_kind):
    keys = [bytes(range(i, i + 32)) for i in (0, 16, 100, 128, 160)]
    env = {"AEGIS_MASTER_KEY": "invalid"}
    options = []
    for i, kind in enumerate([primary_kind, "file", "env", "file", "env"]):
        name = f"KEK_{i}"
        encoded = base64.b64encode(keys[i])
        if kind == "file":
            (tmp_path / name).write_bytes(encoded)
        else:
            env[name] = encoded.decode()
        role = "previous" if i else "key"
        options.extend([f"--{role}-{kind}", name])

    payload = b"previously sealed"
    sealed = run_cli("seal", *options[:2], data=payload, env=env)
    assert sealed.returncode == 0
    assert (
        Vault(key=BytesKey(keys[0])).unseal_bytes(sealed.stdout, context={}) == payload
    )
    for key in keys:
        raw = Vault(key=BytesKey(key)).seal_bytes(payload, context={})
        opened = run_cli("unseal", *options, data=raw, env=env)
        assert (opened.returncode, opened.stdout) == (0, payload)
        assert not opened.stderr


@pytest.mark.req("US-019.AC2", "US-018.AC5")
@pytest.mark.parametrize(
    ("args", "code"),
    [
        (["seal", "--key-env", "A", "--key-file", "local"], 2),
        (["seal", "--previous-env", "A"], 2),
        (["seal", "--previous-file", "local"], 2),
        (["seal", "--key-file", "-"], 2),
        (["unseal", "--key-env", "A", "--previous-file", "-"], 2),
        (["seal"], 5),
        (["seal", "--key-file", "missing"], 5),
        (["seal", "--key-env", "INVALID"], 5),
        (["seal", "--key-env", "WEAK"], 5),
        (["unseal", "--key-env", "A", "--previous-file", "local"], 5),
        (["unseal", "--key-file", "local", "--previous-env", "A"], 5),
        (["unseal", "--key-env", "A"], 4),
    ],
)
def test_local_key_errors(run_cli, tmp_path, args, code):
    env = {
        "A": ENV["AEGIS_MASTER_KEY"],
        "WEAK": base64.b64encode(b"a" * 32).decode(),
        "INVALID": "test-secret-invalid-base64",
    }
    (tmp_path / "local").write_text(env["A"])
    payload = b"private payload"
    raw = Vault(key=BytesKey(bytes(range(100, 132)))).seal_bytes(payload, context={})
    error = run_cli(*args, data=raw, env=env)
    assert error.returncode == code
    assert error.stderr
    assert not error.stdout
    secrets = [value.encode() for value in env.values()] + [KEY, payload]
    assert all(value not in error.stderr for value in secrets)


@pytest.mark.req("US-019.AC2")
def test_local_key_errors_before_input(monkeypatch, tmp_path):
    monkeypatch.delenv("AEGIS_MASTER_KEY", raising=False)
    assert main(["seal", "--key-file", str(tmp_path / "missing")]) == 5
    assert main(["seal", "--key-env", "ABSENT", "--key-file", "-"]) == 2
    assert main(["unseal", "--previous-file", "-"]) == 2


@pytest.mark.req("US-019.AC2")
def test_mixed_previous_snapshots(tmp_path, monkeypatch):
    from aegis.cli import _options

    previous = bytes(range(100, 132))
    older = bytes(range(128, 160))
    monkeypatch.setenv("CURRENT", ENV["AEGIS_MASTER_KEY"])
    monkeypatch.setenv("PREVIOUS", base64.b64encode(previous).decode())
    key = tmp_path / "older"
    key.write_bytes(base64.b64encode(older))
    vault = _options.local_vault("CURRENT", None, ("PREVIOUS",), (str(key),))
    monkeypatch.delenv("PREVIOUS")
    key.unlink()
    for material in [KEY, previous, older]:
        blob = Vault(key=BytesKey(material)).seal_bytes(b"old", context={})
        assert vault.unseal_bytes(blob, context={}) == b"old"


@pytest.mark.req("US-019.AC3")
def test_typed_context(run_cli):
    ctx = {
        "name": "a=b",
        "n": -42,
        "tenant": b"\x0a\x1b",
        "archived": False,
        "parent": None,
        "live": True,
        "low": -(2**63),
        "high": 2**63 - 1,
        "empty": "",
        "zero": b"",
    }
    args = [
        "--context",
        "name=a=b",
        "--context-int",
        "n=-42",
        "--context-hex",
        "tenant=0a1b",
        "--context-bool",
        "archived=false",
        "--context-null",
        "parent",
        "--context-bool",
        "live=true",
        "--context-int",
        f"low={ctx['low']}",
        "--context-int",
        f"high={ctx['high']}",
        "--context",
        "empty=",
        "--context-hex",
        "zero=",
    ]
    vault = Vault(key=BytesKey(KEY))
    payload = b"typed"
    sealed = run_cli("seal", *args, data=payload, env=ENV)
    assert sealed.returncode == 0
    assert vault.unseal_bytes(sealed.stdout, context=ctx) == payload
    other = vault.seal_bytes(payload, context=ctx)
    opened = run_cli("unseal", *args, data=other, env=ENV)
    assert (opened.returncode, opened.stdout) == (0, payload)
    args[2] = "--context"
    wrong_type = run_cli("unseal", *args, data=other, env=ENV)
    assert wrong_type.returncode == 1
    assert not wrong_type.stdout


@pytest.mark.req("US-019.AC3")
def test_context_types():
    from aegis.cli._options import parse_context

    ctx = parse_context(("name=a=b",), ("n=1",), ("b=AB",), ("t=true",), ("u",))
    assert ctx == {"name": "a=b", "n": 1, "b": b"\xab", "t": True, "u": None}
    assert type(ctx["n"]) is int
    assert type(ctx["t"]) is bool


@pytest.mark.req("US-019.AC3")
@pytest.mark.parametrize(
    ("option", "value", "extra"),
    [
        ("--context", "x=1", ("--context", "x=2")),
        ("--context", "x=1", ("--context-int", "x=2")),
        ("--context-null", "x", ("--context-null", "x")),
        ("--context-bool", "x=false", ("--context-null", "x")),
        ("--context-int", "x=1_0", ()),
        ("--context-int", "x=0xf", ()),
        ("--context-int", f"x={2**63}", ()),
        ("--context-int", f"x={-(2**63) - 1}", ()),
        ("--context-hex", "x=abc", ()),
        ("--context-hex", "x=0z", ()),
        ("--context-bool", "x=TRUE", ()),
        ("--context-bool", "x=1", ()),
        ("--context", "missing-separator", ()),
        ("--context", "=no-name", ()),
        ("--context-null", "", ()),
        ("--context-null", "name=value", ()),
    ],
)
def test_bad_context(monkeypatch, option, value, extra):
    class Unread(BytesIO):
        def read(self, size=-1):
            if size:
                pytest.fail("input read before validation")
            return b""

    monkeypatch.setattr(sys, "stdin", TextIOWrapper(Unread()))
    monkeypatch.setenv("AEGIS_MASTER_KEY", ENV["AEGIS_MASTER_KEY"])
    for command in ("seal", "unseal"):
        assert main([command, option, value, *extra]) == 2


@pytest.mark.req("US-019.AC3", "US-018.AC5")
def test_bad_context_diagnostic(run_cli):
    malformed = run_cli("seal", "--context-int", "id=private-input", env=ENV)
    assert malformed.returncode == 2
    assert not malformed.stdout
    assert malformed.stderr
    assert b"private-input" not in malformed.stderr


@pytest.mark.req("US-019.AC4", "US-011.AC5")
def test_pipe_failure(run_cli):
    payload = (b"private plaintext" * 4096)[:65537]
    blob = Vault(key=BytesKey(KEY)).seal_bytes(payload, context={})
    tampered = blob[:-1] + bytes([blob[-1] ^ 1])
    damaged = run_cli("unseal", data=tampered, env=ENV)
    assert damaged.returncode == 1
    assert damaged.stdout == payload[:65536]
    assert payload[:64] not in damaged.stderr


@pytest.mark.req("US-019.AC4", "US-018.AC5")
@pytest.mark.parametrize("failure", ["write", "flush"])
def test_pipe_write_failure(monkeypatch, failure):
    import click

    class Broken(BytesIO):
        def write(self, data):
            if failure == "write":
                raise BrokenPipeError
            return super().write(data)

        def flush(self):
            if failure == "flush":
                raise BrokenPipeError

    sink = Broken()
    source = BytesIO(b"input")
    monkeypatch.setenv("AEGIS_MASTER_KEY", ENV["AEGIS_MASTER_KEY"])
    monkeypatch.setattr(
        click, "open_file", lambda path, mode: source if mode == "rb" else sink
    )
    assert main(["seal"]) == 6
    assert not sink.closed


@pytest.mark.req("US-019.AC4", "US-018.AC5")
@pytest.mark.skipif(os.name != "posix", reason="POSIX pipe descriptors")
@pytest.mark.parametrize("args", [["seal"], ["keygen", "--force"], ["--help"]])
@pytest.mark.parametrize("writable", [True, False])
def test_pipe_closed_reader(args, writable):
    read, write = os.pipe()
    os.close(read if writable else write)
    with os.fdopen(write if writable else read, "wb" if writable else "rb") as target:
        result = subprocess.run(  # noqa: S603 - test interpreter and literal commands
            [sys.executable, "-m", "aegis.cli", *args],
            input=b"input",
            env=ENV,
            stdout=target,
            stderr=subprocess.PIPE,
            check=False,
            timeout=20,
        )
    assert result.returncode == 6
    assert result.stderr
    assert b"Traceback" not in result.stderr
    assert b"BrokenPipeError" not in result.stderr


@pytest.mark.req("US-018.AC5")
@pytest.mark.skipif(os.name != "posix", reason="POSIX pipe descriptors")
@pytest.mark.parametrize(
    ("args", "code"),
    [
        (["--invalid"], 2),
        (["keygen"], 2),
        (["inspect"], 3),
        (["seal", "--key-file", "missing"], 5),
        (["inspect", "missing"], 6),
    ],
)
def test_closed_diagnostic_pipe(tmp_path, args, code):
    read, write = os.pipe()
    os.close(read)
    with os.fdopen(write, "wb") as diagnostics:
        result = subprocess.run(  # noqa: S603 - current interpreter and literal commands
            [sys.executable, "-m", "aegis.cli", *args],
            input=b"",
            cwd=tmp_path,
            env={},
            stdout=subprocess.PIPE,
            stderr=diagnostics,
            check=False,
            timeout=20,
        )
    assert result.returncode == code
    assert not result.stdout


@pytest.mark.req("US-019.AC4", "US-018.AC5")
@pytest.mark.parametrize("command", ["seal", "unseal"])
@pytest.mark.parametrize("reported", [0, None, True, -1, 1.5, 100000])
def test_invalid_stream_write_count_is_io(monkeypatch, command, reported):
    import click

    class Sink(BytesIO):
        calls = 0

        def write(self, data):
            self.calls += 1
            return reported

    data = b"content"
    if command == "unseal":
        data = Vault(key=BytesKey(KEY)).seal_bytes(data, context={})
    source, sink = BytesIO(data), Sink()
    monkeypatch.setenv("AEGIS_MASTER_KEY", ENV["AEGIS_MASTER_KEY"])
    monkeypatch.setattr(
        click, "open_file", lambda path, mode: source if mode == "rb" else sink
    )
    assert main([command]) == 6
    assert sink.calls == 1
    assert not sink.closed
