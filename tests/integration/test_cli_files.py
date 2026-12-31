"""Exclusive seal publication and authenticated replacement through the CLI."""

import base64
import os
import stat
import sys
from io import BytesIO, TextIOWrapper
from pathlib import Path

import pytest

from aegis import BytesKey, CallerHeld, Vault, disk
from aegis.cli.__main__ import main

KEY = bytes(range(32))
ENV = {"AEGIS_MASTER_KEY": base64.b64encode(KEY).decode("ascii")}
PAYLOAD = b"\x00\xff\n" * 21846
ORIGINAL = b"existing"


@pytest.mark.req("US-020.AC1")
@pytest.mark.parametrize("stdin", [True, False])
@pytest.mark.parametrize("stdout", [True, False])
def test_named_outputs(run_cli, tmp_path, stdin, stdout):
    src, sealed, plain = (tmp_path / name for name in ("input", "sealed", "output"))
    src.write_bytes(PAYLOAD)
    result = run_cli(
        "seal",
        "-" if stdin else src.name,
        "-" if stdout else sealed.name,
        data=PAYLOAD if stdin else b"",
        env=ENV,
    )
    assert result.returncode == 0
    assert not result.stderr
    assert bool(result.stdout) is stdout
    if stdout:
        sealed.write_bytes(result.stdout)
    blob = sealed.read_bytes()
    assert Vault(key=BytesKey(KEY)).unseal_bytes(blob, context={}) == PAYLOAD

    plain.write_bytes(ORIGINAL)
    opened = run_cli(
        "unseal",
        "-" if stdin else sealed.name,
        "-" if stdout else plain.name,
        data=blob if stdin else b"",
        env=ENV,
    )
    assert opened.returncode == 0
    assert not opened.stderr
    assert opened.stdout == (PAYLOAD if stdout else b"")
    assert plain.read_bytes() == (ORIGINAL if stdout else PAYLOAD)


@pytest.mark.req("US-020.AC1")
@pytest.mark.parametrize("late", [False, True])
def test_exclusive_seal(tmp_path, monkeypatch, late):
    class Counted(BytesIO):
        consumed = 0

        def read(self, size=-1):
            part = super().read(size)
            self.consumed += len(part)
            return part

    occupied = tmp_path / "target"
    create = os.open

    def competing_writer(path, flags, *args, **kwargs):
        if Path(path) == occupied:
            assert flags & os.O_EXCL
            occupied.write_bytes(ORIGINAL)
        return create(path, flags, *args, **kwargs)

    if late:
        monkeypatch.setattr(os, "open", competing_writer)
    else:
        occupied.write_bytes(ORIGINAL)
    src = Counted(PAYLOAD)
    monkeypatch.setenv("AEGIS_MASTER_KEY", ENV["AEGIS_MASTER_KEY"])
    monkeypatch.setattr(sys, "stdin", TextIOWrapper(src))
    assert main(["seal", "-", str(occupied)]) == 2
    assert src.consumed == 0
    assert occupied.is_file()
    assert occupied.read_bytes() == ORIGINAL


@pytest.mark.req("US-020.AC1", "US-011.AC6")
@pytest.mark.parametrize("failure", [None, "auth", "directory"])
def test_named_outputs_unseal(tmp_path, monkeypatch, failure):
    if failure == "directory" and os.name != "posix":
        pytest.skip("POSIX directory sync")
    monkeypatch.setenv("AEGIS_MASTER_KEY", ENV["AEGIS_MASTER_KEY"])
    src, dest = tmp_path / "sealed", tmp_path / "plain"
    blob = Vault(key=BytesKey(KEY)).seal_bytes(PAYLOAD, context={})
    if failure == "auth":
        blob = blob[:-1] + bytes([blob[-1] ^ 1])
    if failure == "directory":
        sync = disk.sync

        def fail_directory(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError
            sync(fd)

        monkeypatch.setattr(disk, "sync", fail_directory)
    src.write_bytes(blob)
    dest.write_bytes(ORIGINAL)
    assert (
        main(["unseal", str(src), str(dest)])
        == {None: 0, "auth": 7, "directory": 6}[failure]
    )
    assert dest.read_bytes() == (ORIGINAL if failure == "auth" else PAYLOAD)
    assert set(tmp_path.iterdir()) == {src, dest}


@pytest.mark.req("US-020.AC2")
@pytest.mark.parametrize(
    "args",
    [
        ["unseal", "sealed", "sealed"],
        ["unseal", "sealed", "child/../sealed"],
        ["unseal", "sealed", "hard"],
        ["unseal", "sealed", "symlink"],
        ["seal", "--key-file", "sealed", "sealed", "other"],
        ["unseal", "--key-file", "key", "sealed", "key"],
        ["unseal", "--previous-file", "old", "sealed", "old"],
        ["unseal", "--previous-file", "missing", "sealed", "child/../missing"],
        ["seal", "sealed", "hard"],
        ["seal", "--caller-held", "--key-out", "hard", "sealed", "other"],
        ["seal", "--caller-held", "--key-out", "new", "sealed", "child/../new"],
        ["unseal", "--key-in", "sealed", "sealed", "other"],
        ["unseal", "--key-in", "key", "sealed", "key"],
    ],
)
def test_data_aliases(tmp_path, monkeypatch, args):
    import builtins

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("AEGIS_MASTER_KEY", ENV["AEGIS_MASTER_KEY"])
    (tmp_path / "child").mkdir()
    (tmp_path / "key").write_bytes(base64.b64encode(KEY))
    (tmp_path / "old").write_bytes(base64.b64encode(bytes(range(100, 132))))
    src = tmp_path / "sealed"
    src.write_bytes(Vault(key=BytesKey(KEY)).seal_bytes(PAYLOAD, context={}))
    (tmp_path / "hard").hardlink_to(src)
    if "symlink" in args:
        try:
            (tmp_path / "symlink").symlink_to(src)
        except OSError:
            pytest.skip("symbolic links unavailable")
    before = {p: p.read_bytes() for p in tmp_path.iterdir() if p.is_file()}
    opens = []
    original = builtins.open

    def tracked(path, *args, **kwargs):
        opens.append(path)
        return original(path, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", tracked)
    assert main(args) == 2
    assert not opens
    assert before == {p: p.read_bytes() for p in tmp_path.iterdir() if p.is_file()}


@pytest.mark.req("US-020.AC2")
@pytest.mark.parametrize("direction", ["stdin", "stdout", "key"])
def test_data_aliases_redirected(tmp_path, monkeypatch, direction):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("AEGIS_MASTER_KEY", ENV["AEGIS_MASTER_KEY"])
    src = tmp_path / "sealed"
    original = Vault(key=BytesKey(KEY)).seal_bytes(PAYLOAD, context={})
    src.write_bytes(original)
    with src.open("r+") as redirected:
        if direction == "stdout":
            monkeypatch.setattr(sys, "stdout", redirected)
            args = ["unseal", "sealed", "-"]
        else:
            monkeypatch.setattr(sys, "stdin", redirected)
            args = (
                ["unseal", "-", "sealed"]
                if direction == "stdin"
                else ["seal", "--key-file", "sealed", "-", "other"]
            )
        assert main(args) == 2
        assert redirected.buffer.tell() == 0
    assert src.read_bytes() == original


@pytest.mark.req("US-020.AC3")
@pytest.mark.parametrize("pipes", [False, True])
def test_caller_output(tmp_path, run_cli, pipes):
    env = {"AEGIS_MASTER_KEY": "invalid"}
    (tmp_path / "plain").write_bytes(PAYLOAD)
    args = ["--context-int", "record=3"]
    result = run_cli(
        "seal",
        "--caller-held",
        "--key-out",
        "data.key",
        *args,
        *([] if pipes else ["plain", "sealed"]),
        data=PAYLOAD if pipes else b"",
        env=env,
    )
    assert result.returncode == 0
    assert not result.stderr
    assert bool(result.stdout) is pipes
    key_path = tmp_path / "data.key"
    if os.name == "posix":
        assert stat.S_IMODE(key_path.stat().st_mode) == 0o600
    key = key_path.read_bytes()
    assert len(key) == 32
    blob = result.stdout if pipes else (tmp_path / "sealed").read_bytes()
    vault = Vault(key=CallerHeld())
    assert vault.unseal_bytes(blob, context={"record": 3}, key=key) == PAYLOAD
    opened = run_cli(
        "unseal",
        "--key-in",
        "data.key",
        *args,
        *([] if pipes else ["sealed", "output"]),
        data=blob if pipes else b"",
        env=env,
    )
    assert opened.returncode == 0
    assert not opened.stderr
    assert opened.stdout == (PAYLOAD if pipes else b"")
    if not pipes:
        assert (tmp_path / "output").read_bytes() == PAYLOAD


@pytest.mark.req("US-020.AC3")
def test_caller_output_raw(tmp_path, monkeypatch, capsysbinary):
    key = bytes(range(31)) + b"\n"
    draws = iter([key, bytes(range(32))])
    monkeypatch.setattr("aegis.vault.urandom", lambda length: next(draws))
    monkeypatch.setenv("AEGIS_MASTER_KEY", "invalid")
    monkeypatch.chdir(tmp_path)
    (tmp_path / "plain").write_bytes(PAYLOAD)
    assert main(["seal", "--caller-held", "--key-out", "key", "plain", "sealed"]) == 0
    assert capsysbinary.readouterr() == (b"", b"")
    assert (tmp_path / "key").read_bytes() == key
    assert main(["unseal", "--key-in", "key", "sealed", "out"]) == 0
    assert (tmp_path / "out").read_bytes() == PAYLOAD
    assert main(["unseal", "--key-in", "key", "sealed"]) == 0
    assert capsysbinary.readouterr() == (PAYLOAD, b"")


@pytest.mark.req("US-020.AC3", "US-018.AC5")
@pytest.mark.parametrize(
    ("change", "expected"),
    [("short", 2), ("long", 2), ("wrong", 7), ("missing", 6), ("correct", 0)],
)
def test_caller_input(run_cli, tmp_path, change, expected):
    dst = BytesIO()
    receipt = Vault(key=CallerHeld()).seal(BytesIO(PAYLOAD), dst, context={})
    key = receipt.key
    material = {
        "short": key[:-1],
        "long": key + b"\n",
        "wrong": key[:-1] + bytes([key[-1] ^ 1]),
        "correct": key,
    }.get(change)
    if material is not None:
        (tmp_path / "data.key").write_bytes(material)
    result = run_cli("unseal", "--key-in", "data.key", data=dst.getvalue())
    assert result.returncode == expected
    assert bool(result.stderr) == bool(expected)
    assert result.stdout == (b"" if expected else PAYLOAD)
    assert key not in result.stderr
    assert base64.b64encode(key) not in result.stderr
    assert PAYLOAD not in result.stderr


@pytest.mark.req("US-020.AC3")
@pytest.mark.parametrize(
    "args",
    [
        ["seal", "--caller-held"],
        ["seal", "--key-out", "data.key"],
        ["seal", "--caller-held", "--key-out", "-"],
        ["seal", "--caller-held", "--key-out", "taken"],
        ["seal", "--caller-held", "--key-out", "new", "--key-env", "MISSING"],
        ["seal", "--caller-held", "--key-out", "new", "--key-file", "missing"],
        ["unseal", "--key-in", "-"],
        ["unseal", "--key-in", "missing", "--key-env", "MISSING"],
        ["unseal", "--key-in", "missing", "--key-file", "missing"],
        ["unseal", "--key-in", "missing", "--previous-env", "MISSING"],
        ["unseal", "--key-in", "missing", "--previous-file", "missing"],
    ],
)
def test_caller_options_before_read(tmp_path, monkeypatch, args):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("AEGIS_MASTER_KEY", "invalid")
    source = BytesIO(PAYLOAD)
    monkeypatch.setattr(sys, "stdin", TextIOWrapper(source))
    taken = tmp_path / "taken"
    taken.write_bytes(ORIGINAL)
    assert main(args) == 2
    assert source.tell() == 0
    assert taken.read_bytes() == ORIGINAL
    assert list(tmp_path.iterdir()) == [taken]


@pytest.mark.req("US-020.AC1", "US-020.AC2")
@pytest.mark.parametrize("suffix", ["/", "/."])
@pytest.mark.parametrize("target", ["alias", "key-link", "existing", "missing"])
def test_directory_spelling_never_replaces_a_file(tmp_path, run_cli, suffix, target):
    sealed = tmp_path / "sealed"
    sealed.write_bytes(Vault(key=BytesKey(KEY)).seal_bytes(PAYLOAD, context={}))
    key = tmp_path / "master"
    key.write_bytes(base64.b64encode(KEY))
    (tmp_path / "alias").hardlink_to(sealed)
    (tmp_path / "key-link").hardlink_to(key)
    (tmp_path / "existing").write_bytes(ORIGINAL)
    before = {p: p.read_bytes() for p in tmp_path.iterdir()}
    result = run_cli("unseal", "sealed", target + suffix, "--key-file", "master")
    assert result.returncode == 2
    assert not result.stdout
    assert before == {p: p.read_bytes() for p in tmp_path.iterdir()}


@pytest.mark.req("US-020.AC1", "US-020.AC3")
@pytest.mark.parametrize(
    "args",
    [
        ["-", "output/"],
        ["-", "output/."],
        ["--caller-held", "--key-out", "new-key/"],
    ],
)
def test_seal_rejects_directory_spelling(tmp_path, run_cli, args):
    result = run_cli("seal", *args, data=PAYLOAD, env=ENV)
    assert result.returncode == 2
    assert not result.stdout
    assert not list(tmp_path.iterdir())


@pytest.mark.req("US-020.AC5")
@pytest.mark.parametrize(
    "args",
    [
        ["plain", "report.aegis-rotate"],
        ["plain", "report.AEGIS-ROTATE"],
        ["plain", "out", "--caller-held", "--key-out", "user.aegis-rotate"],
    ],
)
def test_seal_refuses_a_journal_name(tmp_path, run_cli, args):
    # Rotation would skip such a container and could take a small file for a journal.
    (tmp_path / "plain").write_bytes(PAYLOAD)
    result = run_cli("seal", *args, env=ENV if len(args) == 2 else {})
    assert result.returncode == 2
    assert b".aegis-rotate" in result.stderr
    assert [path.name for path in tmp_path.iterdir()] == ["plain"]


@pytest.mark.req("US-020.AC3", "US-019.AC2")
@pytest.mark.parametrize("option", ["--key-in", "--key-file", "--previous-file"])
def test_directory_spelling_is_not_a_key(tmp_path, run_cli, option):
    (tmp_path / "input-key").write_bytes(
        KEY if option == "--key-in" else base64.b64encode(KEY)
    )
    result = run_cli("unseal", option, "input-key/.", env=ENV)
    assert result.returncode == 2
    assert not result.stdout


@pytest.mark.req("US-020.AC2", "US-018.AC5")
@pytest.mark.parametrize(
    ("args", "destination"),
    [
        (["seal", "master", "new", "--key-file", "master"], "master"),
        (["unseal", "sealed", "--context", "a=1", "--key-file", "master"], "master"),
        (["unseal", "sealed", "--context-int", "bad"], "sealed"),
        (["unseal", "sealed", "--key-in", "data-key"], "data-key"),
        (["unseal", "sealed", "destination", "--key-file", "master"], "destination"),
        (["inspect", "sealed"], "sealed"),
    ],
)
def test_diagnostics_do_not_share_data_or_key_files(
    tmp_path, monkeypatch, args, destination
):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "master").write_bytes(base64.b64encode(KEY))
    (tmp_path / "data-key").write_bytes(KEY)
    (tmp_path / "destination").write_bytes(ORIGINAL)
    (tmp_path / "sealed").write_bytes(
        Vault(key=BytesKey(KEY)).seal_bytes(PAYLOAD, context={})
    )
    target = tmp_path / destination
    link = tmp_path / "redirect"
    link.hardlink_to(target)
    before = {p: p.read_bytes() for p in tmp_path.iterdir()}
    with link.open("a") as redirected:
        monkeypatch.setattr(sys, "stderr", redirected)
        status = main(args)
    unchanged = before == {p: p.read_bytes() for p in tmp_path.iterdir()}
    assert unchanged
    assert status == 2


@pytest.mark.req("US-018.AC4", "US-020.AC2")
@pytest.mark.parametrize("redirect_input", [False, True])
def test_inspect_cannot_append_to_its_input(tmp_path, monkeypatch, redirect_input):
    src = tmp_path / "sealed"
    original = Vault(key=BytesKey(KEY)).seal_bytes(PAYLOAD, context={})
    src.write_bytes(original)
    with src.open("a") as report, src.open("r") as source:
        monkeypatch.setattr(sys, "stdout", report)
        if redirect_input:
            monkeypatch.setattr(sys, "stdin", source)
        assert main(["inspect", "-" if redirect_input else str(src)]) == 2
        assert source.buffer.tell() == 0
    assert src.read_bytes() == original


@pytest.mark.req("US-019.AC2", "US-020.AC3")
@pytest.mark.parametrize(
    "args",
    [
        ["seal", "--key-env", "MISSING", "--key-env", "AEGIS_MASTER_KEY"],
        ["seal", "--key-file", "-", "--key-file", "master"],
        ["seal", "--caller-held", "--key-out", "-", "--key-out", "new"],
        ["unseal", "--key-in", "ignored", "--key-in", "secret"],
        ["rotate", "missing", "--key-file", "ignored", "--key-file", "master"],
    ],
)
def test_one_source_or_destination_per_key_role(tmp_path, run_cli, args):
    (tmp_path / "master").write_bytes(base64.b64encode(KEY))
    (tmp_path / "secret").write_bytes(KEY)
    result = run_cli(*args, env=ENV)
    assert result.returncode == 2
    assert not result.stdout
    assert not (tmp_path / "new").exists()
