"""The package itself: its version and what `import aegis` costs."""

import dataclasses
import subprocess
import sys
from importlib import metadata, resources

import pytest

import aegis


@pytest.mark.req("US-001.AC1")
def test_version_matches_the_installed_distribution():
    assert getattr(aegis, "__version__", None) == metadata.version("aegis-voynan")


@pytest.mark.req("US-001.AC2")
def test_import_does_not_load_importlib_metadata():
    # A fresh interpreter, so the modules this test process already holds do not count.
    code = (
        "import sys; before = set(sys.modules); import aegis; "
        "print('importlib.metadata' in set(sys.modules) - before)"
    )
    out = subprocess.run(  # noqa: S603 — fixed argv: this interpreter and a literal
        [sys.executable, "-c", code], capture_output=True, text=True, check=True
    )
    assert out.stdout.strip() == "False"


@pytest.mark.req("US-001.AC3")
def test_unknown_attribute_raises_attribute_error():
    with pytest.raises(AttributeError):
        aegis.does_not_exist  # noqa: B018 — the access is the test


@pytest.mark.req("US-001.AC4")
def test_package_ships_py_typed():
    assert resources.files("aegis").joinpath("py.typed").is_file()


@pytest.mark.req("US-001.AC5")
def test_type_checkers_reject_unknown_attributes(tmp_path):
    # The lazy __getattr__ must not make every name type-check as `str` for users.
    probe = tmp_path / "probe.py"
    probe.write_text(
        "import aegis\nversion: str = aegis.__version__\naegis.does_not_exist\n"
    )
    cache = f"--cache-dir={tmp_path / 'cache'}"
    out = subprocess.run(  # noqa: S603 — fixed argv: this interpreter, mypy, a temp file
        [sys.executable, "-m", "mypy", "--strict", cache, str(probe)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert "probe.py:3: error" in out.stdout
    assert "[attr-defined]" in out.stdout
    assert "probe.py:2:" not in out.stdout


@pytest.mark.req("US-013.AC1")
def test_public_surface(tmp_path):
    from dataclasses import FrozenInstanceError

    names = {
        "Vault",
        "EnvKey",
        "FileKey",
        "BytesKey",
        "KeySource",
        "CallerHeld",
        "inspect",
        "Receipt",
        "FileInfo",
        "RotationResult",
        "SealedReader",
        "UnsealedReader",
        "AegisError",
        "ConfigurationError",
        "FormatError",
        "NotAnAegisFile",
        "UnsupportedVersion",
        "MalformedHeader",
        "UnknownKek",
        "UnsealFailed",
        "KeyMismatch",
        "ContextMismatch",
        "TruncatedFile",
        "UsageError",
    }
    assert set(aegis.__all__) == names
    for name in names:
        assert getattr(aegis, name) is not None
    result = aegis.RotationResult(outcome="already_current", recovered=True)
    assert result.outcome == "already_current"
    assert result.recovered
    with pytest.raises(FrozenInstanceError):
        result.recovered = False
    probe = tmp_path / "consumer.py"
    probe.write_text(
        "from aegis import " + ", ".join(sorted(names)) + "\n"
        'result = RotationResult(outcome="rotated", recovered=False)\n'
        "k: bytes = Vault.generate_kek()\n"
        'r: BytesKey = BytesKey.from_sources(EnvKey("A"), '
        '[FileKey("b"), BytesKey(k)])\n'
        'd: bytes = CallerHeld.read_key("d")\n'
        "vault = Vault(key=CallerHeld())\n"
        "from typing import BinaryIO\n"
        "def copy(src: BinaryIO, dst: BinaryIO) -> RotationResult:\n"
        "    return vault.rewrap(src, dst)\n"
        "def rotate(path: str) -> RotationResult:\n"
        "    return vault.rotate(path)\n"
        "def abandon(reader: SealedReader | UnsealedReader) -> None:\n"
        "    reader.chunks().close()\n"
        "from io import BytesIO\n"
        "from tempfile import SpooledTemporaryFile, TemporaryFile\n"
        "class Upload:\n"
        "    def read(self, size: int, /) -> bytes:\n"
        "        return b''\n"
        "class Socket(Upload):\n"
        "    def write(self, data: bytes | memoryview, /) -> int | None:\n"
        "        return len(data)\n"
        "def again(old: Vault, new: Vault, src: BinaryIO, dst: BinaryIO) -> None:\n"
        "    with old.unsealed(src, context={}) as plain:\n"
        "        new.seal(plain, dst, context={})\n"
        "    with new.sealed(old.unsealed(src, context={}), context={}) as sealed:\n"
        "        info: FileInfo = inspect(sealed)\n"
        "def every_stream(vault: Vault, src: Upload, dst: Socket) -> None:\n"
        "    vault.seal(src, dst, context={})\n"
        "    vault.unseal(src, dst, context={})\n"
        "    vault.unseal_to_path(src, 'out', context={})\n"
        "    vault.rewrap(vault.sealed(src, context={}), dst)\n"
        "    vault.rewrap(vault.unsealed(src, context={}), BytesIO())\n"
        "    inspect(src)\n"
        "    with TemporaryFile() as one, SpooledTemporaryFile() as two:\n"
        "        vault.seal(one, two, context={})\n"
        "        vault.unseal(two, one, context={})\n"
        "def text(vault: Vault) -> None:\n"
        "    with open('t') as src:\n"
        "        vault.seal(src, BytesIO(), context={})  # type: ignore[arg-type]\n"
    )
    out = subprocess.run(  # noqa: S603 — local type probe
        [sys.executable, "-m", "mypy", "--strict", str(probe)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert out.returncode == 0, out.stdout


@pytest.mark.req("US-013.AC1", "US-001.AC2")
def test_public_surface_imports():
    code = (
        "import sys; before = set(sys.modules); import aegis; "
        "print({'aegis.cli', 'click', 'importlib.metadata'}.isdisjoint("
        "set(sys.modules) - before))"
    )
    out = subprocess.run(  # noqa: S603 — fixed interpreter command
        [sys.executable, "-c", code], capture_output=True, text=True, check=True
    )
    assert out.stdout.strip() == "True"


@pytest.mark.req("US-013.AC1")
def test_reader_hints_are_resolvable():
    from typing import get_type_hints

    for reader in (aegis.SealedReader, aegis.UnsealedReader):
        hints = get_type_hints(reader.readinto)
        assert hints["return"] is int
        assert "buffer" in hints


@pytest.mark.req("US-013.AC1")
def test_key_method_hints_are_resolvable():
    from typing import get_type_hints

    assert get_type_hints(aegis.Vault.generate_kek)["return"] is bytes
    assert get_type_hints(aegis.BytesKey.from_sources)["return"] is aegis.BytesKey
    assert get_type_hints(aegis.CallerHeld.read_key)["return"] is bytes


@pytest.mark.req("US-013.AC1")
def test_stream_hints_are_resolvable():
    from typing import get_type_hints

    methods = [value for name, value in vars(aegis.Vault).items() if name[0] != "_"]
    for method in (*methods, aegis.inspect):
        hints = get_type_hints(getattr(method, "__func__", method))
        assert "return" in hints
        for name in {"src", "dst"} & hints.keys():
            assert hints[name] in (aegis.info.Readable, aegis.info.Writable)


@pytest.mark.req("US-013.AC1")
@pytest.mark.parametrize("name", ["Receipt", "FileInfo", "RotationResult"])
def test_results_are_keyword_only(name):
    result = getattr(aegis, name)
    values = {field.name: 1 for field in dataclasses.fields(result)}
    assert result(**values) == result(**values)
    with pytest.raises(TypeError):
        result(*values.values())
