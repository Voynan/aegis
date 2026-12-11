"""Check the direction of dependencies without importing the modules under test."""

import ast
from importlib.resources import files

import pytest


def assert_pure(module: str, allowed: set[str]) -> None:
    source = files("aegis").joinpath(f"{module}.py").read_text(encoding="utf-8")
    assert_pure_source(source, allowed)


def assert_pure_source(source: str, allowed: set[str]) -> None:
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
    assert roots.isdisjoint({"os", "random", "secrets", "cryptography"})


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
