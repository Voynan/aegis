"""Diagnostics of the command line: the cause, the option, never its value."""

import ast
import base64
import sys
from io import BytesIO, TextIOWrapper
from pathlib import Path

import pytest

import aegis
from aegis import BytesKey, UsageError, Vault, stream
from aegis.cli import _files, _messages
from aegis.cli.__main__ import main

KEY, OTHER = bytes(range(32)), bytes(range(128, 160))
TEXT = base64.b64encode(KEY).decode()
# The command line cannot cause these, or the library's own text already says it.
OTHERS = {
    ("capacity", "invalid"),
    ("dst", "same_stream"),
    ("key", "capacity"),
    ("key", "protocol"),
    ("key", "receipt_required"),
    ("key", "unexpected_key"),
    ("key_id", "invalid"),
    ("payload", "invalid_wrap"),
    ("size", "chunk_limit"),
    ("value", "range"),
}


def literal_pairs():
    """Read each literal field and reason that the source raises."""
    for path in Path(aegis.__file__).parent.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call) and getattr(node.func, "id", "") in (
                "UsageError",
                "ConfigurationError",
            ):
                given = {item.arg: item.value for item in node.keywords}
                pair = given["field"], given["reason"]
                if all(isinstance(value, ast.Constant) for value in pair):
                    yield tuple(value.value for value in pair)


@pytest.mark.req("US-018.AC5")
def test_every_reason_has_a_text():
    pairs = set(literal_pairs())
    assert pairs > OTHERS
    generic = str(UsageError(field="key", reason="none"))
    texts = {}
    for field, reason in pairs - OTHERS:
        texts[field, reason] = _messages.describe(
            UsageError(field=field, reason=reason)
        )
    assert generic not in texts.values()
    # One text for two causes would hide which one it is.
    assert len(set(texts.values())) == len(texts)


@pytest.fixture
def folder(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("AEGIS_MASTER_KEY", raising=False)
    monkeypatch.setenv("GOOD", TEXT)
    monkeypatch.setenv("OTHER", base64.b64encode(OTHER).decode())
    monkeypatch.setenv("CUT", TEXT[:-2])
    monkeypatch.setenv("SHORT", base64.b64encode(KEY[:31]).decode())
    monkeypatch.setenv("WEAK", base64.b64encode(bytes(32)).decode())
    Path("key").write_text(TEXT)
    Path("raw").write_bytes(KEY + b"x")
    Path("plain").write_bytes(b"data")
    Path("sealed").write_bytes(Vault(key=BytesKey(KEY)).seal_bytes(b"data", context={}))
    Path("sealed.aegis-rotate").write_bytes(b"")
    return tmp_path


@pytest.fixture
def full(monkeypatch):
    """Fail each data write as a full disk does, without a path."""

    def write(*args):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(stream, "write_all", write)
    monkeypatch.setattr(_files, "_write", write)


@pytest.mark.req("US-018.AC5")
@pytest.mark.parametrize(
    ("command", "code", "text"),
    [
        ("unseal sealed out", 5, "AEGIS_MASTER_KEY: The variable is not set."),
        ("unseal sealed out --key-env NONE", 5, "--key-env: The variable is not set."),
        (
            "unseal sealed out --key-env GOOD --previous-env NONE",
            5,
            "--previous-env: The variable is not set.",
        ),
        (
            "unseal sealed out --key-file none",
            5,
            "--key-file: The key file cannot be read.",
        ),
        (
            "unseal sealed out --key-env GOOD --previous-file none",
            5,
            "--previous-file: The key file cannot be read.",
        ),
        (
            "seal plain out --key-env CUT",
            5,
            "--key-env: The key must be the base64 text of 32 bytes, "
            "with nothing else.",
        ),
        (
            "rotate sealed --key-env GOOD --previous-env GOOD",
            5,
            "The same key is given twice.",
        ),
        (
            "seal plain out --key-env GOOD --key-env OTHER",
            2,
            "--key-env: These key options cannot be repeated or combined.",
        ),
        (
            "seal plain out --key-env GOOD --key-file key",
            2,
            "These key options cannot be repeated or combined.",
        ),
        (
            "seal key out --key-file key",
            2,
            "The input or output is also a key file.",
        ),
        ("seal plain out --key-file .", 2, "--key-file: The path must name a file."),
        ("seal plain out --key-file -", 2, "--key-file: A key path cannot be a dash."),
        ("unseal sealed out --key-in -", 2, "--key-in: A key path cannot be a dash."),
        (
            "unseal sealed out --key-in raw",
            2,
            "--key-in: The key file must have exactly 32 bytes.",
        ),
        (
            "unseal sealed out --key-in none",
            6,
            "--key-in: I/O failure, No such file or directory",
        ),
        (
            "seal plain out --caller-held --key-out key",
            2,
            "--key-out: The file already exists.",
        ),
        (
            "seal plain out --caller-held --key-out none/key",
            6,
            "--key-out: I/O failure, No such file or directory",
        ),
        (
            "seal plain out --caller-held",
            2,
            "Use --caller-held and --key-out together.",
        ),
        ("seal plain sealed --key-env GOOD", 2, "The file already exists."),
        (
            "seal plain none/out --key-env GOOD",
            6,
            "'none/out': I/O failure, No such file or directory",
        ),
        (
            "unseal sealed none/out --key-env GOOD",
            6,
            "'none/out': I/O failure, No such file or directory",
        ),
        ("inspect none", 6, "'none': I/O failure, No such file or directory"),
        (
            "seal plain out --key-env SHORT",
            5,
            "--key-env: The key must have 32 bytes.",
        ),
        (
            "seal plain out --key-env WEAK",
            5,
            "--key-env: The key is not random enough.",
        ),
        ("seal plain out --key-env", 2, "--key-env: This option needs a value."),
        ("keygen --force=yes", 2, "--force: This option takes no value."),
        ("keygen --help=x", 2, "Invalid arguments. Run aegis --help for usage."),
        ("rotate", 2, "Give a path."),
        (
            "seal plain out --unknown",
            2,
            "There is no such option. Run aegis --help for usage.",
        ),
        (
            "seal plain out extra",
            2,
            "Invalid arguments. Run aegis --help for usage.",
        ),
        ("unknown", 2, "Invalid arguments. Run aegis --help for usage."),
        (
            "seal plain out --key-env GOOD --context a=\udcff",
            2,
            "--context: The text must be valid UTF-8.",
        ),
        (
            "seal plain out --key-env GOOD --context-null \udcff",
            2,
            "--context-null: The text must be valid UTF-8.",
        ),
        (
            "seal plain plain --key-env GOOD",
            2,
            "The input and the output are the same file.",
        ),
        (
            "seal none out --key-env GOOD",
            6,
            "'none': I/O failure, No such file or directory",
        ),
        (
            "seal plain out --key-env GOOD --context a=1 --context-int a=2",
            2,
            "--context-int: The same name is given twice.",
        ),
        (
            "seal plain out --key-env GOOD --context-bool a=yes",
            2,
            "--context-bool: The value does not fit the type of this option.",
        ),
        (
            "seal plain out --key-env GOOD --context a",
            2,
            "--context: Write NAME=VALUE, or only NAME for --context-null.",
        ),
        (
            "rotate sealed --key-env GOOD --fail-fast",
            2,
            "Use --fail-fast only with --recursive.",
        ),
    ],
)
def test_message_names_the_cause(folder, capsys, command, code, text):
    before = {path: path.read_bytes() for path in folder.iterdir()}
    assert main(command.split()) == code
    captured = capsys.readouterr()
    assert captured.err == text + "\n"
    assert captured.out == ""
    assert {path: path.read_bytes() for path in folder.iterdir()} == before


@pytest.mark.req("US-018.AC5")
@pytest.mark.parametrize(
    ("command", "place"),
    [
        ("seal plain out --key-env GOOD", "'out'"),
        ("seal plain --key-env GOOD", "standard output"),
        ("unseal sealed out --key-env GOOD", "'out'"),
        ("unseal sealed --key-env GOOD", "standard output"),
        ("seal plain out --caller-held --key-out new.key", "--key-out"),
    ],
)
def test_message_names_the_full_disk(folder, full, capsys, command, place):
    assert main(command.split()) == 6
    assert capsys.readouterr().err == (
        f"{place}: I/O failure, No space left on device\n"
    )


class BrokenPipe(BytesIO):
    def write(self, data):
        raise BrokenPipeError(32, "Broken pipe")


@pytest.mark.req("US-018.AC5")
@pytest.mark.parametrize(
    "command",
    [
        "inspect sealed",
        "keygen --force",
        "rotate sealed --key-env GOOD",
        "rotate sealed --recursive --key-env GOOD",
    ],
)
def test_message_names_the_failed_report(folder, monkeypatch, capsys, command):
    monkeypatch.setattr(sys, "stdout", TextIOWrapper(BrokenPipe(), write_through=True))
    assert main(command.split()) == 6
    assert capsys.readouterr().err == "standard output: I/O failure, Broken pipe\n"


@pytest.mark.req("US-018.AC5")
@pytest.mark.parametrize(
    "command",
    [
        "seal {} out --key-env GOOD",
        "seal {} out --caller-held --key-out new.key",
        "unseal {} out --key-env GOOD",
        "unseal {} --key-env GOOD",
        "inspect {}",
    ],
)
@pytest.mark.parametrize(("src", "place"), [("sealed", "'sealed'"), ("-", "standard")])
def test_message_names_the_failed_input(
    folder, monkeypatch, capsys, command, src, place
):
    class Broken(BytesIO):
        def read(self, size=-1):
            raise OSError(5, "Input/output error")

    monkeypatch.setattr(_files, "open", lambda *a, **k: Broken(), raising=False)
    monkeypatch.setattr(sys, "stdin", TextIOWrapper(Broken()))
    assert main(command.format(src).split()) == 6
    place = "standard input" if src == "-" else place
    assert capsys.readouterr().err == f"{place}: I/O failure, Input/output error\n"


@pytest.mark.req("US-018.AC5")
@pytest.mark.parametrize(
    ("error", "text"),
    [
        (UsageError(field="path", reason="missing"), "Give a path."),
        (
            UsageError(field="dst", reason="invalid_write"),
            "The output did not accept the data.",
        ),
        (
            UsageError(field="src", reason="invalid_read"),
            "The input must be a blocking stream of bytes.",
        ),
    ],
)
def test_text_of_a_rare_cause(error, text):
    assert _messages.describe(error) == text


@pytest.mark.req("US-018.AC5")
@pytest.mark.parametrize(
    "command",
    [
        "seal plain out {}",
        "seal plain out --key-env GOOD {}",
        "{}",
        "{} plain out",
        "seal plain out --{}",
        "seal plain out -{}",
        "seal plain out --{}=x",
        "seal plain out --caller-held={}",
        "rotate sealed {}",
        "keygen {}",
        "keygen --force={}",
        "--{}",
    ],
)
def test_key_in_the_wrong_place_is_never_printed(folder, capsys, command):
    # Click's own message repeats the unknown word.
    assert main(command.format(TEXT).split()) == 2
    captured = capsys.readouterr()
    assert captured.err
    assert TEXT[:8] not in captured.err + captured.out


@pytest.mark.req("US-018.AC5")
def test_message_for_an_unusable_journal(folder, capsys):
    journal = folder / "sealed.aegis-rotate"
    journal.unlink()
    journal.mkdir()
    assert main(["rotate", "sealed", "--key-env", "GOOD"]) == 2
    assert capsys.readouterr().err == (
        "The .aegis-rotate file beside this file is not a journal that rotation "
        "can use. Nothing was changed.\n"
    )


@pytest.mark.req("US-018.AC5")
@pytest.mark.parametrize(
    ("error", "text"),
    [
        (OSError(), "I/O failure."),
        (OSError("Standard output is unavailable"), "I/O failure, Standard output"),
        (OSError(5, "Input/output error"), "I/O failure, Input/output error"),
        (OSError(13, "No", "a\nb"), r"'a\nb': I/O failure, No"),
        (OSError(13, "No", b"a"), "I/O failure, No"),
        (OSError(13, "No", 3), "I/O failure, No"),
        # A failed rename also carries the temporary name, which tells nothing.
        (OSError(13, "No", ".aegis-x.tmp", None, "out"), "'out': I/O failure, No"),
    ],
)
def test_io_failure(error, text):
    assert _messages.describe(error).startswith(text)


@pytest.mark.req("US-018.AC5")
@pytest.mark.parametrize("command", ["seal", "unseal", "rotate"])
@pytest.mark.parametrize(
    "option",
    [
        "--key-env",
        "--key-file",
        "--key-in",
        "--key-out",
        "--previous-env",
        "--previous-file",
        "--context",
        "--context-int",
        "--context-hex",
        "--context-bool",
        "--context-null",
    ],
)
@pytest.mark.parametrize("place", ["{}", "none/{}", "{}/", "a={}"])
def test_option_value_is_never_printed(folder, capsys, command, option, place):
    paths = ["sealed"] if command == "rotate" else ["plain", "out"]
    extra = ["--caller-held"] if option == "--key-out" else []
    if option not in ("--key-in", "--key-out", "--key-env", "--key-file"):
        extra = ["--key-env", "GOOD"]
    status = main([command, *paths, *extra, option, place.format(TEXT)])
    captured = capsys.readouterr()
    assert bool(status) == bool(captured.err)
    assert TEXT[:8] not in captured.err + captured.out


@pytest.mark.req("US-018.AC5")
def test_text_for_a_local_key_warns_about_existing_files():
    with pytest.raises(aegis.ConfigurationError) as caught:
        BytesKey(b"")
    assert "A new key cannot open existing files." in str(caught.value)


@pytest.mark.req("US-018.AC5")
def test_message_for_a_file_of_another_custody(folder, capsys):
    held = BytesIO()
    receipt = Vault(key=aegis.CallerHeld()).seal(BytesIO(b"data"), held, context={})
    (folder / "held").write_bytes(held.getvalue())
    (folder / "held.key").write_bytes(receipt.key)
    for command in (
        "unseal held out --key-env GOOD",
        "unseal sealed out --key-in held.key",
    ):
        assert main(command.split()) == 2
        assert capsys.readouterr().err == (
            "This file needs another kind of key. Use --key-in for a caller-held "
            "file and a master key for the others.\n"
        )
