"""The aegis executable and python -m aegis.cli share this entry point."""

import base64
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

try:
    import click
except ModuleNotFoundError as error:
    # Only a missing click has this cure. A broken one keeps its own error.
    if error.name != "click":
        raise
    if sys.stderr is not None:
        sys.stderr.write(
            "The aegis command needs an extra package. "
            'Install it with: pip install "aegis-voynan[cli]"\n'
        )
    raise SystemExit(2) from None

from aegis import AegisError, CallerHeld, UsageError, Vault, inspect

from . import _exit_code, _rotation
from ._files import (
    RedirectError,
    binary_stdout,
    data_input,
    diagnostic,
    echo,
    place,
    protect_input,
    protect_reports,
    reject_aliases,
    require_stdout,
    seal_output,
    sync_key_file,
    sync_output,
    write_key,
)
from ._messages import describe
from ._options import (
    context_options,
    key_paths,
    local_vault,
    option,
    parse_context,
    previous_options,
    primary_options,
    refuse_journal_name,
    require_file_name,
    single_key,
)


class _Context(click.Context):
    def get_help(self) -> str:
        # Click 8.1 tries to write to None. Later versions can discard help.
        require_stdout()
        return super().get_help()


class _Command(click.Command):
    context_class = _Context


class _Group(click.Group):
    context_class = _Context


@click.command(cls=_Command)
@click.option("--force", is_flag=True, help="Allow key output to a non-terminal.")
def keygen(force: bool) -> int:
    """Write a fresh local master key as one base64 line.

    The key contains 32 random bytes. Keep it separate from sealed files.
    Use --force only when the destination is private.
    """
    output = binary_stdout()
    if not force and not output.isatty():
        diagnostic("Use --force to write a key to a non-terminal.")
        return 2
    with place("-", "standard output"):
        write_key(output, base64.b64encode(Vault.generate_kek()) + b"\n")
        sync_output(output)
    return 0


@click.command(cls=_Command)
@click.argument("src", default="-")
@click.argument("dst", default="-")
@primary_options
@click.option("--caller-held", is_flag=True, help="Keep the data key separately.")
@click.option(
    "--key-out",
    metavar="PATH",
    multiple=True,
    callback=single_key,
    help="New raw key file for --caller-held.",
)
@context_options
def seal(
    src: str,
    dst: str,
    key_env: str | None,
    key_file: str | None,
    caller_held: bool,
    key_out: str | None,
    **values: tuple[str, ...],
) -> int:
    """Seal binary input to a new file or stdout.

    Omit SRC or use - for stdin. Omit DST or use - for stdout. A named DST
    must be new. For caller custody, use --caller-held with --key-out to
    save the 32 raw key bytes in a separate new file (0600 on POSIX).

    Keep the context names, types and values for unseal.
    """
    reject_aliases(src, dst, key_paths(key_env, key_file, key_out=key_out))
    refuse_journal_name(dst)
    with option("--key-out"):
        refuse_journal_name(key_out or "")
    if caller_held != (key_out is not None):
        raise UsageError(field="key", reason="pair")
    context = parse_context(**values)
    vault = Vault(key=CallerHeld()) if caller_held else local_vault(key_env, key_file)
    with data_input(src) as source:
        key_path = Path(key_out) if key_out is not None else None
        seal_output(vault, source, dst, context, key_path)
    return 0


@click.command(cls=_Command)
@click.argument("src", default="-")
@click.argument("dst", default="-")
@primary_options
@previous_options
@click.option(
    "--key-in",
    metavar="PATH",
    multiple=True,
    callback=single_key,
    help="Raw 32-byte caller-held key file.",
)
@context_options
def unseal(
    src: str,
    dst: str,
    key_env: str | None,
    key_file: str | None,
    previous_env: tuple[str, ...],
    previous_file: tuple[str, ...],
    key_in: str | None,
    **values: tuple[str, ...],
) -> int:
    """Open binary input using the original typed context.

    Omit SRC or use - for stdin. Omit DST or use - for stdout, which may
    receive an authenticated prefix before a later failure. Use a named DST
    to replace it only after authentication. For caller custody use --key-in
    with the raw key saved by seal.
    """
    paths = key_paths(key_env, key_file, previous_env, previous_file, key_in=key_in)
    reject_aliases(src, dst, paths)
    context = parse_context(**values)
    if key_in is not None:
        vault = Vault(key=CallerHeld())
        with option("--key-in"):
            key = CallerHeld.read_key(key_in)
    else:
        vault = local_vault(key_env, key_file, previous_env, previous_file)
        key = None
    with data_input(src) as source, place(dst, "standard output"):
        if dst == "-":
            output = binary_stdout()
            vault.unseal(source, output, context=context, key=key)
            output.flush()
        else:
            vault.unseal_to_path(source, dst, context=context, key=key)
    return 0


@click.command("inspect", cls=_Command)
@click.argument("src", default="-")
def inspect_command(src: str) -> int:
    """Read the header without a key or decryption.

    Omit SRC or use - for stdin. Seek to the end of a file or read a pipe
    to EOF. Chunk and plaintext counts are unauthenticated size estimates.
    """
    require_stdout()
    protect_input(src)
    with place(src, "standard input"), data_input(src, header_only=True) as source:
        info = inspect(source)
    custody = ("caller-held", "local KEK", "external")[info.custody]
    echo(f"file              {ascii(src)[1:-1]}")
    echo(f"version           {info.version}")
    echo(
        f"suite             {info.suite}  (AES-256-GCM / HKDF-SHA256 / STREAM / 64 KiB)"
    )
    echo(f"custody           {custody}")
    if info.key_id is not None:
        echo(f"key_id            {info.key_id.hex()}")
    echo(f"header            {info.header_size} bytes")
    echo(f"size consistent   {'yes' if info.size_consistent else 'no'}")
    label = "(from the file size, not authenticated)"
    chunks = str(info.chunks) if info.chunks is not None else "unavailable"
    size = info.plaintext_size
    plaintext = f"{size} bytes" if size is not None else "unavailable"
    echo(f"chunks            {chunks}  {label}")
    echo(f"plaintext         {plaintext}  {label}")
    return 0


@click.command(cls=_Command)
@click.argument("path")
@click.option("--recursive", is_flag=True, help="Visit regular files in a tree.")
@click.option(
    "--fail-fast", is_flag=True, help="Stop a recursive run at the first failure."
)
@primary_options
@previous_options
def rotate(
    path: str,
    recursive: bool,
    fail_fast: bool,
    key_env: str | None,
    key_file: str | None,
    previous_env: tuple[str, ...],
    previous_file: tuple[str, ...],
) -> int:
    """Rotate a local wrapping key in place without opening the body.

    Keep any sibling .aegis-rotate journal for recovery. Use --recursive
    to visit a tree in name order, depth first, skipping links and special
    files. A summary follows the processed entries. The first failure sets
    the exit code. Use --fail-fast to stop there.
    """
    # Path("") would silently select the current working directory.
    if not path:
        raise UsageError(field="path", reason="missing")
    if fail_fast and not recursive:
        raise UsageError(field="fail_fast", reason="recursive")
    require_stdout()
    target = Path(path)
    paths = key_paths(key_env, key_file, previous_env, previous_file)
    protect_reports(_rotation.report_paths(target, paths, recursive=recursive))
    if not recursive:
        require_file_name(path)
        _rotation.check_target(target, paths)
    vault = local_vault(key_env, key_file, previous_env, previous_file)
    if key_file is not None:
        with option("--key-file"):
            sync_key_file(key_file)
    if recursive:
        return _rotation.rotate_tree(
            vault, target, key_paths=paths, fail_fast=fail_fast
        )
    outcome, recovered = _rotation.rotate_one(vault, target, recursive=False)
    _rotation.report(target, outcome, recovered)
    return 0


@click.group(
    name="aegis",
    cls=_Group,
    commands=[keygen, seal, unseal, inspect_command, rotate],
    no_args_is_help=False,
)
def group() -> None:
    """Seal, open, inspect and rotate Aegis files.

    Exit codes are 0 success, 2 usage error, 3 invalid or unsupported
    format, 4 unknown wrapping key, 5 key configuration error, 6 I/O
    failure and 7 authentication failure. Aegis never uses 1, which means
    that Python stopped the command.
    """


def _flush_after_error(stream: TextIO) -> None:
    try:
        stream.flush()
    except OSError:
        # A second failed flush at interpreter shutdown overrides our code with 120.
        with open(os.devnull, "wb") as discard:
            os.dup2(discard.fileno(), stream.fileno())


def _parser_text(error: click.UsageError) -> str:
    """Name only options that exist. Click repeats a key in the wrong place."""
    if isinstance(error, click.MissingParameter):
        return describe(UsageError(field="path", reason="missing"))
    cause = "Invalid arguments."
    if isinstance(error, click.NoSuchOption):
        cause = "There is no such option."
    elif isinstance(error, click.BadOptionUsage):
        for command in group.commands.values():
            for item in command.params:
                if isinstance(item, click.Option) and error.option_name in item.opts:
                    need = "takes no value" if item.is_flag else "needs a value"
                    return f"{error.option_name}: This option {need}."
    return f"{cause} Run aegis --help for usage."


def _invoke(args: list[str]) -> int:
    try:
        # Own the error boundary, including broken pipes and parser diagnostics.
        with group.make_context("aegis", args) as ctx:
            return int(group.invoke(ctx))
    except click.exceptions.Exit as exit_request:
        return exit_request.exit_code
    except click.UsageError as usage:
        diagnostic(_parser_text(usage))
        return 2
    except RedirectError:
        return 2
    except (AegisError, OSError) as error:
        diagnostic(describe(error))
        return _exit_code(error)


def main(argv: Sequence[str] | None = None) -> int:
    """Run one command and return its documented process status."""
    status = _invoke(list(sys.argv[1:] if argv is None else argv))
    if status and argv is None:
        if sys.stdout is sys.__stdout__ and sys.stdout is not None:
            _flush_after_error(sys.stdout)
        if sys.stderr is sys.__stderr__ and sys.stderr is not None:
            _flush_after_error(sys.stderr)
    return status


if __name__ == "__main__":
    sys.exit(main())
