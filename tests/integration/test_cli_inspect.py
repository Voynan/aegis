"""Keyless metadata, including unavailable sizes and process diagnostics."""

import re
import subprocess
import sys
from io import BytesIO

import pytest

import aegis
from aegis.cli import _exit_code
from aegis.cli.__main__ import main


def fields(output):
    return dict(re.split(r" {2,}", line, maxsplit=1) for line in output.splitlines())


@pytest.mark.req("US-018.AC4")
@pytest.mark.parametrize(
    ("mode", "label", "header"),
    [
        ("caller", "caller-held", 105),
        ("local", "local KEK", 171),
        ("external", "external", 187),
    ],
)
def test_inspect_without_key(run_cli, tmp_path, custody_source, mode, label, header):
    out = BytesIO()
    receipt = aegis.Vault(key=custody_source[mode]).seal(
        BytesIO(bytes(65537)), out, context={"id": 7}
    )
    path = tmp_path / "sealed"
    path.write_bytes(out.getvalue())
    for args in ([path.name], [], ["-"]):
        result = run_cli(
            "inspect",
            *args,
            data=out.getvalue() if args != [path.name] else b"",
            env={"AEGIS_MASTER_KEY": "bad"} if args else {},
        )
        assert result.returncode == 0
        assert not result.stderr
        info = fields(result.stdout.decode())
        assert info["version"] == "2"
        assert info["suite"].startswith("1 ")
        assert "AES-256-GCM" in info["suite"]
        assert info["custody"] == label
        assert info.get("key_id") == (receipt.key_id.hex() if receipt.key_id else None)
        assert info["header"] == f"{header} bytes"
        assert info["size consistent"] == "yes"
        for field, size in (("chunks", "2"), ("plaintext", "65537")):
            assert info[field].split()[0] == size
            assert "not authenticated" in info[field]


@pytest.mark.req("US-018.AC4", "US-010.AC2")
@pytest.mark.parametrize(
    ("body", "consistent", "chunks", "plaintext"),
    [(15, "no", "unavailable", "unavailable"), (16, "yes", "1", "0")],
)
def test_inspect_sizes(tmp_path, capsys, body, consistent, chunks, plaintext):
    path = tmp_path / "empty"
    path.write_bytes(b"AEG\x00\x02\x01" + bytes(99 + body))
    assert main(["inspect", str(path)]) == 0
    info = fields(capsys.readouterr().out)
    assert info["size consistent"] == consistent
    assert info["chunks"].split()[0] == chunks
    assert info["plaintext"].split()[0] == plaintext


@pytest.mark.req("US-018.AC5")
@pytest.mark.parametrize(
    ("args", "payload", "code"),
    [([], b"", 3), ([], b"AEG\x00\x03", 3), ([], b"AE", 3), (["missing"], b"", 6)],
)
def test_cli_status(run_cli, args, payload, code):
    result = run_cli("inspect", *args, data=payload)
    assert result.returncode == code
    assert result.stderr
    assert not result.stdout
    assert b"Traceback" not in result.stderr


@pytest.mark.req("US-018.AC5")
@pytest.mark.parametrize(
    ("error", "code"),
    [
        (aegis.UnsealFailed(), 7),
        (aegis.KeyMismatch(reason="unwrap"), 7),
        (aegis.ContextMismatch(), 7),
        (aegis.TruncatedFile(), 7),
        (aegis.UsageError(field="key", reason="custody"), 2),
        (aegis.MalformedHeader(field="core", reason="short"), 3),
        (aegis.NotAnAegisFile(reason="empty"), 3),
        (aegis.UnsupportedVersion(version=3), 3),
        (aegis.UnknownKek(file_key_id=bytes(16), available_key_ids=()), 4),
        (aegis.ConfigurationError(field="key", reason="missing"), 5),
        (OSError(), 6),
    ],
)
def test_cli_status_mapping(error, code):
    assert _exit_code(error) == code


@pytest.mark.req("US-018.AC4")
@pytest.mark.parametrize("name", ["sealed", "plain"])
def test_inspect_into_one_log(tmp_path, name):
    # The shell writes this as: aegis inspect FILE > log 2>&1
    vault = aegis.Vault(key=aegis.CallerHeld())
    vault.seal(BytesIO(b"data"), sealed := BytesIO(), context={})
    (tmp_path / "sealed").write_bytes(sealed.getvalue())
    (tmp_path / "plain").write_bytes(b"data")
    log = tmp_path / "log"
    with log.open("wb") as output:
        result = subprocess.run(  # noqa: S603 - current installation
            [sys.executable, "-m", "aegis.cli", "inspect", name],
            cwd=tmp_path,
            stdout=output,
            stderr=subprocess.STDOUT,
            check=False,
            timeout=20,
        )
    text = log.read_text()
    if name == "sealed":
        assert result.returncode == 0
        assert fields(text)["plaintext"].startswith("4 bytes")
    else:
        assert result.returncode == 3
        assert "signature" in text


@pytest.mark.req("US-018.AC4")
def test_inspect_ascii_pipe(run_cli):
    result = run_cli(
        "inspect",
        data=b"AEG\x00\x02\x01" + bytes(99 + 16),
        env={"PYTHONIOENCODING": "ascii"},
    )
    assert result.returncode == 0
    assert not result.stderr
    assert result.stdout.isascii()
    assert b"not authenticated" in result.stdout
