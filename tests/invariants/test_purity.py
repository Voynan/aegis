"""Check the direction of dependencies without importing the modules under test."""

import ast
from importlib.resources import files

import pytest


def assert_pure(module: str, allowed: set[str], *, allow_crypto: bool = False) -> None:
    source = files("aegis").joinpath(f"{module}.py").read_text(encoding="utf-8")
    assert_pure_source(source, allowed, allow_crypto=allow_crypto)


def assert_pure_source(
    source: str, allowed: set[str], *, allow_crypto: bool = False
) -> None:
    roots = set()
    siblings = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            paths = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            assert all(alias.name != "*" for alias in node.names)
            base = "aegis." if node.level else ""
            if node.module:
                base += node.module + "."
            paths = [base + alias.name for alias in node.names]
        else:
            continue
        for path in paths:
            root, _, member = path.partition(".")
            roots.add(root)
            if root == "aegis":
                siblings.add(member.partition(".")[0])

    assert siblings <= allowed
    assert roots.isdisjoint({"os", "random", "secrets"})
    assert allow_crypto or "cryptography" not in roots


@pytest.mark.req("US-004.AC5")
def test_errors_is_leaf():
    assert_pure("errors", set())


@pytest.mark.req("US-005.AC7")
def test_format_is_pure():
    assert_pure("format", {"errors"})


@pytest.mark.req("US-006.AC7")
def test_context_is_pure():
    assert_pure("context", {"errors", "format"})


@pytest.mark.req("US-004.AC5")
@pytest.mark.parametrize(
    "source", ["from .errors import *", "from aegis.errors import *"]
)
def test_explicit_imports_required(source):
    with pytest.raises(AssertionError):
        assert_pure_source(source, {"errors"})


@pytest.mark.req("US-007.AC5")
def test_envelope_is_pure():
    assert_pure("envelope", {"format", "errors"}, allow_crypto=True)


@pytest.mark.req("US-007.AC5")
@pytest.mark.parametrize("module", ["os", "random", "secrets", "aegis.stream"])
def test_crypto_still_rejects_forbidden_imports(module):
    with pytest.raises(AssertionError):
        assert_pure_source(f"import {module}", {"format", "errors"}, allow_crypto=True)


@pytest.mark.req("US-007.AC5")
def test_crypto_permission_is_opt_in():
    with pytest.raises(AssertionError):
        assert_pure_source("import cryptography", set())


@pytest.mark.req("US-008.AC7")
def test_stream_is_pure():
    assert_pure("stream", {"errors"}, allow_crypto=True)


@pytest.mark.req("US-013.AC4")
@pytest.mark.parametrize(
    ("module", "source"),
    [
        ("readers", "from .vault import Vault"),
        ("rotate", "from .vault import Vault"),
        ("disk", "from .format import Core"),
        ("info", "import aegis.readers as hidden"),
        ("vault", "import os as system\nsystem.getenv('EXAMPLE')"),
        ("keys", "from os import urandom as draw\ndraw(32)"),
        ("keys", "import os\nos.urandom(32)"),
        ("vault", "from os import environ as hidden"),
        ("provider", "from aegis.envelope import schedule"),
    ],
)
def test_public_layers_reject_violations(module, source):
    with pytest.raises(AssertionError):
        check_imports(module, source)


@pytest.mark.req("US-013.AC4")
def test_public_layers():
    from pathlib import Path

    for name in ["disk", "keys", "readers", "info", "rotate", "vault"]:
        path = files("aegis").joinpath(f"{name}.py")
        check_imports(name, path.read_text(encoding="utf-8"))
    fixtures = (Path(__file__).parents[1] / "conftest.py").read_text(encoding="utf-8")
    provider = next(
        node
        for node in ast.walk(ast.parse(fixtures))
        if isinstance(node, ast.FunctionDef) and node.name == "fake_kms"
    )
    check_imports("provider", ast.unparse(provider))


def check_imports(module, source):
    import aegis

    allowed = {
        "disk": {"errors"},
        "rotate": {"disk", "keys", "format", "envelope", "errors"},
        "info": {"errors", "format"},
        "keys": {"envelope", "errors"},
        "readers": {"info", "stream", "format", "errors"},
        "vault": {
            "disk",
            "keys",
            "format",
            "context",
            "envelope",
            "errors",
            "info",
            "readers",
            "rotate",
            "stream",
        },
        "provider": set(aegis.__all__),
    }
    for path in imported_paths(source):
        root, _, member = path.partition(".")
        if root == "aegis":
            assert member.partition(".")[0] in allowed[module]
        if path == "os.urandom":
            assert module == "vault"
        if path in {"os.environ", "os.getenv"}:
            assert module == "keys"
        assert root not in {"random", "secrets", "cryptography", "click"}


def imported_paths(source):
    paths = set()
    os_names = set()
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                paths.add(alias.name)
                if alias.name == "os":
                    os_names.add(alias.asname or "os")
        elif isinstance(node, ast.ImportFrom):
            base = "aegis" if node.level else ""
            if node.module:
                base = f"{base}.{node.module}" if base else node.module
            paths.update(f"{base}.{alias.name}" for alias in node.names)
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and node.value.id in os_names
        ):
            paths.add(f"os.{node.attr}")
    return paths


@pytest.mark.req("US-018.AC2", "US-013.AC4")
def test_cli_imports():
    def sources(directory):
        for entry in directory.iterdir():
            if entry.is_dir():
                yield from sources(entry)
            elif entry.name.endswith(".py"):
                yield entry

    modules = list(sources(files("aegis").joinpath("cli")))
    assert "__main__.py" in {module.name for module in modules}
    for module in modules:
        check_cli_imports(module.read_text(encoding="utf-8"))
    check_cli_imports("from aegis import Vault, inspect\nfrom . import _files")


@pytest.mark.req("US-018.AC2", "US-013.AC4")
@pytest.mark.parametrize(
    "source",
    [
        "from aegis import *",
        "from aegis import keys",
        "from aegis.vault import Vault",
        "from ..keys import _LocalKeys",
        "import aegis.vault as hidden",
        "import aegis as a\na.vault.Vault",
        "import aegis as a\na.Vault._recover",
        "from aegis import BytesKey as Keys\nKeys(b'')._by_id",
        "from aegis import Vault as V\nV._recover",
        "from cryptography import hazmat",
        "import random",
        "import secrets",
        "import os as system\nsystem.getenv('NAME')",
        "from os import environ as env",
        "from os import environb as env",
        "import os as system\nsystem.getenvb(b'NAME')",
        "from os import urandom as draw",
    ],
)
def test_cli_import_violations(source):
    with pytest.raises(AssertionError):
        check_cli_imports(source)


def cli_bindings(tree, public):
    packages = set()
    exports = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith("aegis.")
                if alias.name == "aegis":
                    packages.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom):
            assert node.level <= 1
            assert all(alias.name != "*" for alias in node.names)
            if not node.level and node.module == "aegis":
                for alias in node.names:
                    assert alias.name in public
                    exports.add(alias.asname or alias.name)
    return packages, exports


def root_name(node):
    while isinstance(node, (ast.Call, ast.Attribute)):
        node = node.func if isinstance(node, ast.Call) else node.value
    return node.id if isinstance(node, ast.Name) else None


def check_cli_imports(source: str) -> None:
    import aegis

    tree = ast.parse(source)
    packages, exports = cli_bindings(tree, aegis.__all__)
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            if isinstance(node.value, ast.Name) and node.value.id in packages:
                assert node.attr in aegis.__all__
            if root_name(node.value) in packages | exports:
                assert not node.attr.startswith("_")
        if isinstance(node, ast.ImportFrom) and not node.level:
            assert not (node.module or "").startswith("aegis.")
    for path in imported_paths(source):
        assert path.partition(".")[0] not in {"random", "secrets", "cryptography"}
        assert path not in {
            "os.urandom",
            "os.getenv",
            "os.getenvb",
            "os.environ",
            "os.environb",
        }
