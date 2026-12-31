"""Contract for both installed ways of invoking the adapter."""

import base64
import importlib
import subprocess
import sys
from importlib import metadata
from io import BytesIO, TextIOWrapper

import pytest

from aegis import BytesKey, FileKey, UnsealFailed, Vault
from aegis.cli import _exit_code
from aegis.cli.__main__ import main


@pytest.mark.req("US-018.AC1")
def test_cli_entry_points(run_cli):
    scripts = {
        ep.name: ep.value
        for ep in metadata.distribution("aegis-voynan").entry_points
        if ep.group == "console_scripts"
    }
    assert scripts.get("aegis") == "aegis.cli.__main__:main"
    for installed in (False, True):
        help_run = run_cli("--help", installed=installed)
        assert help_run.returncode == 0
        assert help_run.stdout
        assert not help_run.stderr
        bad = run_cli("--bogus-private-value", installed=installed)
        assert bad.returncode == 2
        assert bad.stderr
        assert not bad.stdout
        assert b"private-value" not in bad.stderr

    assert main(["--help"]) == 0
    assert main(["--bogus"]) == 2


@pytest.mark.req("US-018.AC3")
def test_keygen_output(run_cli, tmp_path):
    refused = run_cli("keygen")
    assert refused.returncode == 2
    assert not refused.stdout
    assert refused.stderr
    forced = run_cli("keygen", "--force", installed=True)
    status, diagnostic = forced.returncode, forced.stderr
    assert status == 0
    assert not diagnostic
    line_count = len(forced.stdout.splitlines())
    assert line_count == 1
    size = len(base64.b64decode(forced.stdout.splitlines()[0], validate=True))
    assert size == 32
    key = tmp_path / "generated"
    key.write_bytes(forced.stdout)
    FileKey(key)


@pytest.mark.req("US-018.AC3")
def test_keygen_tty(monkeypatch, tmp_path):
    class Output(BytesIO):
        terminal = False

        def isatty(self):
            return self.terminal

    sink = Output()
    draws = []

    def generate():
        draws.append(True)
        return bytes(range(32))

    monkeypatch.setattr(sys, "stdout", TextIOWrapper(sink))
    monkeypatch.setattr(Vault, "generate_kek", staticmethod(generate))
    assert main(["keygen"]) == 2
    assert not draws
    assert not sink.getvalue()
    sink.terminal = True
    assert main(["keygen"]) == 0
    assert len(draws) == 1
    assert sink.getvalue() == base64.b64encode(bytes(range(32))) + b"\n"
    key = tmp_path / "generated"
    key.write_bytes(sink.getvalue())
    FileKey(key)


@pytest.mark.req("US-018.AC3", "US-018.AC5")
@pytest.mark.parametrize("limit", [0, 5])
def test_keygen_short_write(monkeypatch, limit):
    class ShortOutput(BytesIO):
        def write(self, data):
            return super().write(data[:limit])

    sink = ShortOutput()
    monkeypatch.setattr(sys, "stdout", TextIOWrapper(sink))
    monkeypatch.setattr(Vault, "generate_kek", staticmethod(lambda: bytes(range(32))))
    result = main(["keygen", "--force"])
    if limit:
        assert result == 0
        assert sink.getvalue() == base64.b64encode(bytes(range(32))) + b"\n"
    else:
        assert result == 6


@pytest.mark.req("US-018.AC3", "US-018.AC5")
@pytest.mark.parametrize("reported", [True, 1.5, None, -1, 46])
def test_keygen_rejects_invalid_write_counts(monkeypatch, reported):
    import click

    class InvalidCount(BytesIO):
        calls = 0

        def write(self, data):
            self.calls += 1
            return reported

    output = InvalidCount()
    monkeypatch.setattr(click, "open_file", lambda *args: output)
    monkeypatch.setattr(Vault, "generate_kek", staticmethod(lambda: bytes(range(32))))
    assert main(["keygen", "--force"]) == 6
    assert output.calls == 1
    assert not output.closed


@pytest.mark.req("US-018.AC1")
@pytest.mark.parametrize(
    ("args", "terms"),
    [
        (
            [],
            [
                "keygen",
                "seal",
                "unseal",
                "inspect",
                "rotate",
                "0",
                "1",
                "2",
                "3",
                "4",
                "5",
                "6",
            ],
        ),
        (["keygen"], ["32", "base64", "--force", "terminal"]),
        (["seal"], ["stdin", "stdout", "--caller-held", "--key-out", "32", "0600"]),
        (["unseal"], ["stdin", "stdout", "--key-in", "prefix", "replace"]),
        (["inspect"], ["stdin", "unauthenticated", "EOF"]),
        (["rotate"], ["--recursive", "--fail-fast", "links", "journal", "summary"]),
    ],
)
def test_help_contract(run_cli, args, terms):
    module = run_cli(*args, "--help")
    installed = run_cli(*args, "--help", installed=True)
    assert module.returncode == installed.returncode == 0
    assert module.stderr == installed.stderr == b""
    assert module.stdout == installed.stdout
    help_text = module.stdout.decode("ascii")
    for term in terms:
        assert term in help_text


@pytest.mark.req("US-018.AC5")
@pytest.mark.parametrize(
    ("missing", "args"),
    [
        ("stdin", ["inspect"]),
        ("stdin", ["seal", "-", "new"]),
        ("stdout", ["--help"]),
        ("stdout", ["seal", "--help"]),
        ("stdout", ["keygen", "--force"]),
        ("stdout", ["seal", "input"]),
        ("stdout", ["unseal", "sealed", "--previous-env", "OLD"]),
        ("stdout", ["inspect", "sealed"]),
        ("stdout", ["rotate", "sealed", "--previous-env", "OLD"]),
        ("stdout", ["rotate", ".", "--recursive", "--previous-env", "OLD"]),
    ],
)
def test_missing_standard_stream(tmp_path, monkeypatch, missing, args):
    monkeypatch.chdir(tmp_path)
    old = bytes(range(32))
    monkeypatch.setenv("OLD", base64.b64encode(old).decode())
    monkeypatch.setenv(
        "AEGIS_MASTER_KEY", base64.b64encode(bytes(range(128, 160))).decode()
    )
    (tmp_path / "input").write_bytes(b"sample")
    sealed = tmp_path / "sealed"
    original = Vault(key=BytesKey(old)).seal_bytes(b"sample", context={})
    sealed.write_bytes(original)
    monkeypatch.setattr(sys, missing, None)
    assert main(args) == 6
    assert not (tmp_path / "new").exists()
    assert sealed.read_bytes() == original


@pytest.mark.req("US-018.AC5")
def test_missing_stderr_preserves_original_status(monkeypatch, tmp_path):
    monkeypatch.setattr(sys, "stderr", None)
    assert main(["--invalid"]) == 2
    assert main(["inspect", str(tmp_path / "missing")]) == 6


@pytest.mark.req("US-018.AC6")
@pytest.mark.parametrize(
    "start",
    [
        "import runpy; runpy.run_module('aegis.cli', run_name='__main__')",
        "from aegis.cli.__main__ import main; sys.exit(main())",
    ],
    ids=["module", "installed"],
)
@pytest.mark.parametrize(
    ("setup", "code", "expected", "absent"),
    [
        ("sys.modules['click'] = None", 2, "aegis-voynan[cli]", "Traceback"),
        ("sys.modules['click'] = None; sys.stderr = None", 2, "", "Traceback"),
        # A click that is installed but broken is another problem.
        ("sys.path.insert(0, 'broken')", 1, "No module named 'its_part'", "[cli]"),
    ],
    ids=["missing", "no stderr", "broken"],
)
def test_without_click(tmp_path, start, setup, code, expected, absent):
    (tmp_path / "broken").mkdir()
    (tmp_path / "broken" / "click.py").write_text("import its_part\n")
    result = subprocess.run(  # noqa: S603 - this interpreter and literal programs
        [sys.executable, "-c", f"import sys; {setup}; {start}", "--help"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )
    assert result.returncode == code
    assert result.stdout == ""
    assert expected in result.stderr
    assert absent not in result.stderr
    assert bool(result.stderr) == bool(expected)


@pytest.mark.req("US-018.AC5")
def test_a_broken_installation_is_not_a_damaged_file(tmp_path):
    start = "from aegis.cli.__main__ import main; sys.exit(main())"
    result = subprocess.run(  # noqa: S603 - this interpreter and a literal program
        [
            sys.executable,
            "-c",
            f"import sys; sys.modules['cryptography'] = None; {start}",
            "unseal",
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )
    assert "Traceback" in result.stderr
    assert result.returncode == 1
    assert result.returncode != _exit_code(UnsealFailed())


@pytest.mark.req("US-018.AC6")
@pytest.mark.parametrize("stderr", [True, False])
def test_missing_extra_in_this_process(monkeypatch, capsys, stderr):
    monkeypatch.delitem(sys.modules, "aegis.cli.__main__")
    monkeypatch.setitem(sys.modules, "click", None)
    if not stderr:
        monkeypatch.setattr(sys, "stderr", None)
    with pytest.raises(SystemExit) as stopped:
        importlib.import_module("aegis.cli.__main__")
    assert stopped.value.code == 2
    out, err = capsys.readouterr()
    assert out == ""
    assert ("aegis-voynan[cli]" in err) is stderr
