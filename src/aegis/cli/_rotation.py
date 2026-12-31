"""Select local rotation targets and report public vault outcomes."""

import os
import stat
from collections.abc import Iterator, Sequence
from pathlib import Path

import click

from aegis import AegisError, NotAnAegisFile, UnknownKek, Vault

from . import _exit_code
from ._files import diagnostic, reject_aliases


def _journal(path: Path) -> Path:
    """Name the journal as the vault does, beside the real file."""
    return Path(f"{os.path.realpath(path)}.aegis-rotate")


def check_target(path: Path, key_paths: Sequence[Path]) -> None:
    """Recovery may consume the sibling journal, so protect that name too."""
    if key_paths:
        reject_aliases(str(path), None, key_paths)
        reject_aliases(str(_journal(path)), None, key_paths)


def rotate_one(vault: Vault, path: Path, *, recursive: bool) -> tuple[str, bool]:
    """Let the vault recover any torn record before classifying the file."""
    try:
        result = vault.rotate(path)
    except NotAnAegisFile:
        if recursive:
            return "skipped_non_aegis", False
        raise
    except UnknownKek as error:
        if error.file_custody == 2:
            return "skipped_external", False
        raise
    return result.outcome, result.recovered


def report(path: Path, outcome: str, recovered: bool) -> None:
    flag = "yes" if recovered else "no"
    click.echo(f"{outcome} recovered={flag} path={str(path)!a}")


def _is_link(info: os.stat_result) -> bool:
    # Windows junctions look like directories even to lstat.
    tag = getattr(info, "st_reparse_tag", None)
    return stat.S_ISLNK(info.st_mode) or (
        tag is not None and tag == getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", None)
    )


def _is_journal(path: Path) -> bool:
    """Recognize the vault's spelling on the volume that owns this entry."""
    suffix = ".aegis-rotate"
    if path.name.endswith(suffix):
        return True
    if not path.name.lower().endswith(suffix):
        return False
    canonical = path.with_name(path.name[: -len(suffix)] + suffix)
    try:
        return os.path.samestat(os.lstat(path), os.lstat(canonical))
    except OSError:
        # On a case-sensitive volume the other spelling can be a normal file.
        return False


def report_paths(
    root: Path, key_paths: Sequence[Path], *, recursive: bool
) -> Iterator[Path]:
    """Check the entire output destination before changing the first record."""
    yield from key_paths
    if not recursive:
        yield root
        yield _journal(root)
        return
    for path, kind, _ in walk(root):
        if kind in ("target", "skipped_journal"):
            yield path


def walk(root: Path) -> Iterator[tuple[Path, str, OSError | None]]:
    """Visit a sorted depth-first prefix, without following links."""
    pending = [(root, _is_journal(root))]
    while pending:
        path, journal = pending.pop()
        if journal:
            # The target comes first and usually removes its journal.
            if os.path.lexists(path):
                yield path, "skipped_journal", None
            continue
        try:
            info = os.lstat(path)
            if _is_link(info):
                yield path, "skipped_link", None
            elif stat.S_ISDIR(info.st_mode):
                # Classify names before recovery can remove a sibling journal.
                entries = sorted(path.iterdir(), key=lambda p: p.name, reverse=True)
                pending.extend((entry, _is_journal(entry)) for entry in entries)
            elif stat.S_ISREG(info.st_mode):
                yield path, "target", None
            else:
                yield path, "skipped_special", None
        except OSError as error:
            yield path, "failures", error


_OUTCOMES = (
    "rotated",
    "already_current",
    "skipped_caller_held",
    "skipped_external",
    "skipped_non_aegis",
    "skipped_link",
    "skipped_special",
    "skipped_journal",
    "failures",
)


def rotate_tree(
    vault: Vault, root: Path, *, key_paths: Sequence[Path], fail_fast: bool
) -> int:
    """Rotate regular files using a single snapshot of the local key ring."""
    counts = dict.fromkeys(_OUTCOMES, 0)
    recoveries = 0
    first_code = 0
    try:
        for path, outcome, traversal_error in walk(root):
            recovered = False
            try:
                if traversal_error is not None:
                    raise traversal_error
                if outcome == "target":
                    check_target(path, key_paths)
                    outcome, recovered = rotate_one(vault, path, recursive=True)
            except (AegisError, OSError) as error:
                code = _exit_code(error)
                first_code = first_code or code
                counts["failures"] += 1
                kind = type(error).__name__
                diagnostic(f"failed code={code} error={kind} path={str(path)!a}")
                if fail_fast:
                    break
                continue
            counts[outcome] += 1
            recoveries += recovered
            report(path, outcome, recovered)
        fields = " ".join(f"{name}={count}" for name, count in counts.items())
        click.echo(
            f"summary total={sum(counts.values())} {fields} recovered={recoveries}"
        )
    except OSError:
        # A broken report pipe cannot supersede a prior target failure.
        if not first_code:
            raise
    return first_code
