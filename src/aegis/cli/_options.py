"""Translate command options into public Aegis objects."""

import binascii
import os
import re
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import TypeVar

import click

from aegis import AegisError, BytesKey, EnvKey, FileKey, UsageError, Vault

_Command = TypeVar("_Command", bound=Callable[..., int])
Context = dict[str, str | bytes | int | bool | None]


@contextmanager
def option(name: str) -> Iterator[None]:
    """Name the option at fault, without its value."""
    try:
        yield
    except (AegisError, OSError) as error:
        error.add_note(name)
        raise


def single_key(
    ctx: click.Context, param: click.Parameter, values: tuple[str, ...]
) -> str | None:
    """Reject conflicting choices instead of letting the last one win."""
    if len(values) > 1:
        with option(param.opts[0]):
            raise UsageError(field="key", reason="conflict")
    return values[0] if values else None


def primary_options(command: _Command) -> _Command:
    """Select one primary local key source."""
    command = click.option(
        "--key-file",
        metavar="PATH",
        multiple=True,
        callback=single_key,
        help="File holding the base64 master key.",
    )(command)
    return click.option(
        "--key-env",
        metavar="NAME",
        multiple=True,
        callback=single_key,
        help="Master key variable (default AEGIS_MASTER_KEY).",
    )(command)


def previous_options(command: _Command) -> _Command:
    """Allow multiple local keys for opening and rotation."""
    command = click.option(
        "--previous-file",
        multiple=True,
        metavar="PATH",
        help="Older key file. Repeatable.",
    )(command)
    return click.option(
        "--previous-env",
        multiple=True,
        metavar="NAME",
        help="Older key variable. Repeatable.",
    )(command)


def require_file_name(path: str) -> None:
    """Reject directory syntax before Path can discard a final slash or dot."""
    if os.path.basename(path) in ("", ".", ".."):
        raise UsageError(field="path", reason="file_required")


def refuse_journal_name(path: str) -> None:
    """Rotation owns these names, and would skip or misread a file that has one."""
    if path.lower().endswith(".aegis-rotate"):
        raise UsageError(field="dst", reason="reserved")


def key_paths(
    key_env: str | None,
    key_file: str | None,
    previous_env: tuple[str, ...] = (),
    previous_file: tuple[str, ...] = (),
    *,
    key_in: str | None = None,
    key_out: str | None = None,
) -> list[Path]:
    """Check custody options without loading any key material."""
    named = [("--key-in", key_in), ("--key-out", key_out), ("--key-file", key_file)]
    named.extend(("--previous-file", path) for path in previous_file)
    for name, path in named:
        if path is not None:
            with option(name):
                require_file_name(path)
                if path == "-":
                    raise UsageError(field="key", reason="path")
    caller_path = key_in if key_in is not None else key_out
    if caller_path is not None:
        if key_env is not None or key_file is not None or previous_env or previous_file:
            raise UsageError(field="key", reason="conflict")
        return [Path(caller_path)]
    return [Path(path) for path in (key_file, *previous_file) if path is not None]


def local_vault(
    key_env: str | None,
    key_file: str | None,
    previous_env: tuple[str, ...] = (),
    previous_file: tuple[str, ...] = (),
) -> Vault:
    """Load every configured source once, after validating the options."""
    if key_env is not None and key_file is not None:
        raise UsageError(field="key", reason="conflict")
    primary: EnvKey | FileKey
    if key_file is not None:
        with option("--key-file"):
            primary = FileKey(key_file)
    elif key_env is not None:
        with option("--key-env"):
            primary = EnvKey(key_env)
    else:
        with option("AEGIS_MASTER_KEY"):
            primary = EnvKey("AEGIS_MASTER_KEY")
    previous: list[EnvKey | FileKey] = []
    with option("--previous-env"):
        previous.extend(EnvKey(name) for name in previous_env)
    with option("--previous-file"):
        previous.extend(FileKey(path) for path in previous_file)
    return Vault(key=BytesKey.from_sources(primary, previous) if previous else primary)


def context_options(command: _Command) -> _Command:
    """Expose the five context types on both streaming commands."""
    for flag, name, metavar in (
        ("--context-null", "nulls", "NAME"),
        ("--context-bool", "booleans", "NAME=true|false"),
        ("--context-hex", "hex_values", "NAME=HEX"),
        ("--context-int", "integers", "NAME=INTEGER"),
        ("--context", "text", "NAME=TEXT"),
    ):
        command = click.option(flag, name, multiple=True, metavar=metavar)(command)
    return command


def _value(kind: str, raw: str) -> str | bytes | int | bool | None:
    if kind == "text":
        return raw
    if kind == "null":
        return None
    if kind == "hex":
        return binascii.unhexlify(raw)
    if kind == "bool" and raw in ("true", "false"):
        return raw == "true"
    if kind == "int" and re.fullmatch(r"[+-]?[0-9]+", raw):
        number = int(raw)
        if -(2**63) <= number < 2**63:
            return number
    raise ValueError


def _assign(context: Context, kind: str, item: str) -> None:
    name, separator, value = item.partition("=")
    if not name or bool(separator) != (kind != "null"):
        raise UsageError(field="context", reason="assignment")
    if name in context:
        raise UsageError(field="context", reason="duplicate")
    try:
        item.encode()
    except UnicodeEncodeError:
        raise UsageError(field="context", reason="utf8") from None
    try:
        context[name] = _value(kind, value)
    except ValueError:
        raise UsageError(field="context", reason="value") from None


def parse_context(
    text: tuple[str, ...],
    integers: tuple[str, ...],
    hex_values: tuple[str, ...],
    booleans: tuple[str, ...],
    nulls: tuple[str, ...],
) -> Context:
    """Build typed values without replacing any earlier assignment."""
    context: Context = {}
    for flag, kind, items in (
        ("--context", "text", text),
        ("--context-int", "int", integers),
        ("--context-hex", "hex", hex_values),
        ("--context-bool", "bool", booleans),
        ("--context-null", "null", nulls),
    ):
        with option(flag):
            for item in items:
                _assign(context, kind, item)
    return context
