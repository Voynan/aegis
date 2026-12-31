"""Operate on disposable v2 files through the public rotation command."""

import base64
import os
import stat
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace

import pytest

from aegis import BytesKey, Vault, disk
from aegis.cli import _rotation
from aegis.cli.__main__ import main

OLD = bytes(range(32))
NEW = bytes(range(128, 160))
ENV = {"AEGIS_MASTER_KEY": base64.b64encode(NEW).decode("ascii")}
RING = {**ENV, "PREVIOUS": base64.b64encode(OLD).decode("ascii")}
CTX = {"account_id": 7}
PAYLOAD = (bytes(range(256)) * 257)[:65537]


def local(key=OLD):
    return Vault(key=BytesKey(key)).seal_bytes(PAYLOAD, context=CTX)


def sealed(source):
    dst = BytesIO()
    Vault(key=source).seal(BytesIO(PAYLOAD), dst, context=CTX)
    return dst.getvalue()


@pytest.mark.req("US-021.AC1", "US-016.AC2")
@pytest.mark.parametrize("primary", ["file", "env"])
def test_rotate_file(tmp_path, run_cli, primary):
    path = tmp_path / "sealed"
    before = local()
    path.write_bytes(before)
    if primary == "file":
        current = ["--key-file", "active"]
        previous = ["--previous-env", "PREVIOUS"]
        (tmp_path / "active").write_bytes(base64.b64encode(NEW))
    else:
        current = ["--key-env", "AEGIS_MASTER_KEY"]
        previous = ["--previous-file", "old"]
        (tmp_path / "old").write_bytes(base64.b64encode(OLD))
    first = run_cli("rotate", path.name, *current, *previous, env=RING)
    assert first.returncode == 0
    assert not first.stderr
    assert first.stdout.splitlines() == [b"rotated recovered=no path='sealed'"]
    after = path.read_bytes()
    assert after[:105] == before[:105]
    assert after[105:171] != before[105:171]
    assert after[171:] == before[171:]
    assert Vault(key=BytesKey(NEW)).unseal_bytes(after, context=CTX) == PAYLOAD
    second = run_cli("rotate", *current, path.name, env=ENV, installed=True)
    assert second.returncode == 0
    assert not second.stderr
    assert second.stdout.splitlines() == [b"already_current recovered=no path='sealed'"]
    assert path.read_bytes() == after
    assert not list(tmp_path.glob("*.aegis-rotate"))


def specimen(kind, sources):
    if kind in ("caller", "external"):
        return sealed(sources[kind])
    if kind == "unknown":
        return local()
    if kind == "wrap":
        raw = local(NEW)
        return raw[:170] + bytes([raw[170] ^ 1]) + raw[171:]
    return {
        "current": local(NEW),
        "other": b"unrelated",
        "malformed": b"AEG\x00\x02",
        "unsupported": b"AEG\x00\xff",
        "absent": None,
    }[kind]


@pytest.mark.req("US-021.AC1")
@pytest.mark.parametrize(
    ("kind", "code", "outcome"),
    [
        ("current", 0, "already_current"),
        ("caller", 0, "skipped_caller_held"),
        ("external", 0, "skipped_external"),
        ("unknown", 4, None),
        ("wrap", 7, None),
        ("other", 3, None),
        ("malformed", 3, None),
        ("unsupported", 3, None),
        ("absent", 6, None),
    ],
)
def test_rotate_classification(
    run_cli, tmp_path, monkeypatch, capsys, custody_source, kind, code, outcome
):
    path = tmp_path / "target"
    original = specimen(kind, custody_source)
    if original is not None:
        path.write_bytes(original)
    proc = run_cli("rotate", path.name, env=ENV)
    assert proc.returncode == code
    assert bool(proc.stderr) == bool(code)
    if outcome:
        assert proc.stdout.splitlines() == [
            f"{outcome} recovered=no path='target'".encode()
        ]
    else:
        assert not proc.stdout
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("AEGIS_MASTER_KEY", ENV["AEGIS_MASTER_KEY"])
    assert main(["rotate", path.name]) == code
    assert capsys.readouterr().out.splitlines() == proc.stdout.decode().splitlines()
    if original is None:
        assert not path.exists()
    else:
        assert path.read_bytes() == original
    assert not list(tmp_path.glob("*.aegis-rotate"))


@pytest.mark.req("US-021.AC1")
@pytest.mark.parametrize(
    ("args", "code"),
    [
        ([], 2),
        (["target", "--fail-fast"], 2),
        (["target", "--context", "n=7"], 2),
        (["target", "--key-file", "target"], 2),
        (["target", "--previous-file", "target"], 2),
        (["target", "--key-file", "target.aegis-rotate"], 2),
        (["target", "--key-file", "missing"], 5),
        (["target"], 5),
    ],
)
def test_rotate_classification_arguments(tmp_path, monkeypatch, args, code):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("AEGIS_MASTER_KEY", raising=False)
    path = tmp_path / "target"
    original = local(NEW)
    path.write_bytes(original)
    journal = tmp_path / "target.aegis-rotate"
    journal.write_bytes(base64.b64encode(NEW))
    assert main(["rotate", *args]) == code
    assert path.read_bytes() == original
    assert journal.read_bytes() == base64.b64encode(NEW)


def interrupted(path, *, different_size=False):
    before = local()
    record = before[105:171]
    if different_size:
        record = record[:-1]
    prefix = b"aegis-rotate-v1\0" + len(record).to_bytes(2, "big") + record
    journal = Path(str(path) + ".aegis-rotate")
    journal.write_bytes(prefix + sha256(prefix).digest())
    path.write_bytes(
        before if different_size else before[:121] + bytes(2) + before[123:]
    )
    return before, journal


@pytest.mark.req("US-021.AC2", "US-016.AC3")
@pytest.mark.parametrize("different_size", [False, True])
def test_cli_rotation_recovery(tmp_path, run_cli, different_size):
    path = tmp_path / "interrupted"
    original, journal = interrupted(path, different_size=different_size)
    saved = journal.read_bytes()
    result = run_cli("rotate", path.name, "--previous-env", "PREVIOUS", env=RING)
    if different_size:
        assert result.returncode == 2
        assert journal.read_bytes() == saved
        assert path.read_bytes() == original
    else:
        assert result.returncode == 0
        assert result.stdout.splitlines() == [
            b"rotated recovered=yes path='interrupted'"
        ]
        assert not journal.exists()
        raw = path.read_bytes()
        assert raw[:105] == original[:105]
        assert raw[171:] == original[171:]
        assert Vault(key=BytesKey(NEW)).unseal_bytes(raw, context=CTX) == PAYLOAD


def mixed_tree(root, sources):
    root.mkdir()
    (root / "z.aegis-rotate").write_bytes(b"reserved")
    (root / "f").write_bytes(local(NEW))
    (root / "e").write_bytes(local())
    (root / "d").write_bytes(sealed(sources["external"]))
    (root / "c").write_bytes(sealed(sources["caller"]))
    (root / "b").mkdir()
    (root / "a").mkdir()
    name = "two lines" if os.name == "nt" else "two\nlines"
    (root / "a" / name).write_bytes(b"ordinary")
    interrupted(root / "a" / "one")
    return [
        (root / "a" / "one", "rotated", "yes"),
        (root / "a" / name, "skipped_non_aegis", "no"),
        (root / "c", "skipped_caller_held", "no"),
        (root / "d", "skipped_external", "no"),
        (root / "e", "rotated", "no"),
        (root / "f", "already_current", "no"),
        (root / "z.aegis-rotate", "skipped_journal", "no"),
    ]


def summary(line):
    prefix, *pairs = line.split()
    assert prefix == "summary"
    return {name: int(count) for name, count in (item.split("=") for item in pairs)}


@pytest.mark.req("US-021.AC3")
@pytest.mark.parametrize("process", [True, False])
def test_rotate_mixed_tree(
    tmp_path, run_cli, custody_source, monkeypatch, capsys, process
):
    root = tmp_path / "tree"
    targets = mixed_tree(root, custody_source)
    args = ["rotate", str(root), "--recursive", "--previous-env", "PREVIOUS"]
    if process:
        result = run_cli(*args, env=RING)
        assert result.returncode == 0
        assert not result.stderr
        output = result.stdout.decode()
    else:
        visited, vaults = [], []
        rotate = Vault.rotate

        def observe(vault, path):
            visited.append(path)
            vaults.append(vault)
            return rotate(vault, path)

        monkeypatch.setattr(Vault, "rotate", observe)
        for key, value in RING.items():
            monkeypatch.setenv(key, value)
        assert main(args) == 0
        assert visited == [path for path, _, _ in targets[:-1]]
        assert all(vault is vaults[0] for vault in vaults)
        output = capsys.readouterr().out

    *entries, counts = output.splitlines()
    assert entries == [
        f"{outcome} recovered={flag} path={str(path)!a}"
        for path, outcome, flag in targets
    ]
    assert summary(counts) == {
        "total": 7,
        "rotated": 2,
        "already_current": 1,
        "skipped_caller_held": 1,
        "skipped_external": 1,
        "skipped_non_aegis": 1,
        "skipped_link": 0,
        "skipped_special": 0,
        "skipped_journal": 1,
        "recovered": 1,
        "failures": 0,
    }
    # Scripts may read the fields by position.
    assert list(summary(counts)) == [
        "total",
        "rotated",
        "already_current",
        "skipped_caller_held",
        "skipped_external",
        "skipped_non_aegis",
        "skipped_link",
        "skipped_special",
        "skipped_journal",
        "failures",
        "recovered",
    ]
    primary = Vault(key=BytesKey(NEW))
    for path in (root / "a" / "one", root / "e", root / "f"):
        assert primary.unseal_bytes(path.read_bytes(), context=CTX) == PAYLOAD
    assert (root / "z.aegis-rotate").read_bytes() == b"reserved"
    assert not (root / "a" / "one.aegis-rotate").exists()


@pytest.mark.req("US-021.AC3")
def test_remaining_journal_names_are_reported(tmp_path, run_cli):
    root = tmp_path / "tree"
    root.mkdir()
    (root / "lost").write_bytes(b"AEG\0broken")
    (root / "lost.aegis-rotate").write_bytes(b"aegis-rotate-v1\0")
    (root / "folder.aegis-rotate").mkdir()
    container = root / "report.aegis-rotate"
    container.write_bytes(local())
    original = container.read_bytes()
    result = run_cli(
        "rotate", "tree", "--recursive", "--previous-env", "PREVIOUS", env=RING
    )
    assert result.returncode == 3
    *entries, counts = result.stdout.decode().splitlines()
    names = ("folder", "lost", "report")
    assert entries == [
        f"skipped_journal recovered=no path={str(Path('tree', name))!a}"
        for name in (f"{name}.aegis-rotate" for name in names)
    ]
    counts = summary(counts)
    assert (counts["total"], counts["failures"]) == (4, 1)
    assert counts["skipped_journal"] == 3
    assert container.read_bytes() == original


@pytest.mark.req("US-021.AC3")
def test_dangling_link_with_a_journal_name(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("AEGIS_MASTER_KEY", RING["AEGIS_MASTER_KEY"])
    link = tmp_path / "gone.aegis-rotate"
    try:
        link.symlink_to(tmp_path / "missing")
    except OSError:
        pytest.skip("symbolic links unavailable")
    assert main(["rotate", str(tmp_path), "--recursive"]) == 0
    entry, counts = capsys.readouterr().out.splitlines()
    assert entry == f"skipped_journal recovered=no path={str(link)!a}"
    assert summary(counts)["skipped_journal"] == 1


@pytest.mark.req("US-021.AC3")
@pytest.mark.parametrize("link_root", [True, False])
def test_rotate_special_entries_links(tmp_path, run_cli, link_root):
    tree = tmp_path / "tree"
    tree.mkdir()
    outside = tmp_path / "outside"
    original = local()
    outside.write_bytes(original)
    link = tmp_path / "link"
    try:
        link.symlink_to(tree, target_is_directory=True)
        (tree / "loop").symlink_to(tree, target_is_directory=True)
        (tree / "outside").symlink_to(outside)
    except OSError:
        pytest.skip("symbolic links unavailable")
    targets = [link] if link_root else [tree / "loop", tree / "outside"]
    result = run_cli(
        "rotate",
        str(link if link_root else tree),
        "--recursive",
        "--previous-env",
        "PREVIOUS",
        env=RING,
    )
    assert result.returncode == 0
    assert not result.stderr
    *entries, counts = result.stdout.decode().splitlines()
    assert entries == [f"skipped_link recovered=no path={str(p)!a}" for p in targets]
    assert summary(counts)["skipped_link"] == len(targets)
    assert outside.read_bytes() == original


@pytest.mark.req("US-021.AC3")
def test_rotate_special_entries(tmp_path, monkeypatch, capsys):
    entry = tmp_path / "socket"
    junction = tmp_path / "junction"
    entry.touch()
    junction.mkdir()
    (junction / "child").write_bytes(local())
    tag = getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", object())
    monkeypatch.setattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", tag, raising=False)
    lstat = os.lstat

    def metadata(path, *args, **kwargs):
        if path == entry:
            return SimpleNamespace(st_mode=stat.S_IFSOCK)
        if path == junction:
            return SimpleNamespace(st_mode=stat.S_IFDIR, st_reparse_tag=tag)
        return lstat(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", metadata)
    monkeypatch.setenv("AEGIS_MASTER_KEY", ENV["AEGIS_MASTER_KEY"])
    assert main(["rotate", str(tmp_path), "--recursive"]) == 0
    *entries, counts = capsys.readouterr().out.splitlines()
    assert entries == [
        f"skipped_link recovered=no path={str(junction)!a}",
        f"skipped_special recovered=no path={str(entry)!a}",
    ]
    assert summary(counts)["total"] == 2


@pytest.mark.req("US-021.AC3")
def test_rotate_special_entries_empty(tmp_path, run_cli):
    result = run_cli("rotate", ".", "--recursive", env=ENV)
    assert result.returncode == 0
    assert not result.stderr
    assert set(summary(result.stdout.decode()).values()) == {0}


@pytest.mark.req("US-021.AC3", "US-020.AC2")
@pytest.mark.parametrize("journal", [False, True])
def test_rotate_special_entries_key(tmp_path, run_cli, journal):
    key = tmp_path / "master"
    key.write_bytes(base64.b64encode(NEW))
    root = tmp_path / "tree"
    root.mkdir()
    if journal:
        (root / "target").write_bytes(local(NEW))
    alias = root / ("target.aegis-rotate" if journal else "target")
    alias.hardlink_to(key)
    result = run_cli("rotate", "tree", "--recursive", "--key-file", "master")
    assert result.returncode == 2
    assert alias.read_bytes() == base64.b64encode(NEW)
    assert key.read_bytes() == base64.b64encode(NEW)


def check_failed_run(stdout, stderr, first, second, later, fail_fast):
    assert stdout.splitlines(), "missing rotation summary"
    *successes, counts = stdout.splitlines()
    failures = stderr.splitlines()
    errors = [first] if fail_fast else [first, second]
    assert len(failures) == len(errors)
    for line, (code, path) in zip(failures, errors, strict=True):
        assert line.startswith(f"failed code={code} ")
        assert line.endswith(f"path={str(path)!a}")
    assert successes == (
        [] if fail_fast else [f"rotated recovered=no path={str(later)!a}"]
    )
    numbers = summary(counts)
    assert numbers["failures"] == len(failures)
    assert numbers["rotated"] == len(successes)
    assert numbers["total"] == len(failures) + len(successes)


@pytest.mark.req("US-021.AC4", "US-018.AC5")
@pytest.mark.parametrize(("first_code", "other_code"), [(3, 4), (4, 3)])
@pytest.mark.parametrize("fail_fast", [False, True])
def test_rotate_first_error(tmp_path, run_cli, first_code, other_code, fail_fast):
    tree = tmp_path / "tree"
    tree.mkdir()
    first, other, later = tree / "a", tree / "b", tree / "c"
    data = {3: b"AEG", 4: local(bytes(range(192, 224)))}
    before = local()
    later.write_bytes(before)
    other.write_bytes(data[other_code])
    first.write_bytes(data[first_code])
    args = ["rotate", str(tree), "--recursive", "--previous-env", "PREVIOUS"]
    if fail_fast:
        args.append("--fail-fast")
    proc = run_cli(*args, env=RING)
    assert proc.returncode == first_code
    check_failed_run(
        proc.stdout.decode(),
        proc.stderr.decode(),
        (first_code, first),
        (other_code, other),
        later,
        fail_fast,
    )
    assert first.read_bytes() == data[first_code]
    assert other.read_bytes() == data[other_code]
    assert (later.read_bytes() == before) is fail_fast
    if not fail_fast:
        current = Vault(key=BytesKey(NEW))
        assert current.unseal_bytes(later.read_bytes(), context=CTX) == PAYLOAD


def fail_operation(monkeypatch, first, failure):
    original_iterdir = Path.iterdir
    original_sync = disk.sync
    failed = False

    def entries(path):
        if path == first:
            raise PermissionError("private details")
        return original_iterdir(path)

    def sync(fd):
        nonlocal failed
        if not failed:
            failed = True
            raise OSError("private details")
        original_sync(fd)

    if failure == "directory":
        first.mkdir()
        monkeypatch.setattr(Path, "iterdir", entries)
    else:
        first.write_bytes(local())
        if failure == "sync":
            monkeypatch.setattr(disk, "sync", sync)


@pytest.mark.req("US-021.AC4", "US-018.AC5")
@pytest.mark.parametrize("failure", ["directory", "metadata", "sync"])
@pytest.mark.parametrize("fail_fast", [False, True])
def test_traversal_error(tmp_path, monkeypatch, capsys, failure, fail_fast):
    first, other, later = (tmp_path / name for name in ("a", "b", "c"))
    fail_operation(monkeypatch, first, failure)
    other.write_bytes(local(bytes(range(192, 224))))
    original = local()
    later.write_bytes(original)
    lstat = os.lstat
    seen = []

    def watch(path, *args, **kwargs):
        if path in (first, other, later):
            seen.append(path)
            if path == first and failure == "metadata":
                raise OSError("private details")
        return lstat(path, *args, **kwargs)

    # Watch only the walk. The library also looks at each file, for a link.
    walk_os = SimpleNamespace(**{**vars(os), "lstat": watch})
    monkeypatch.setattr(_rotation, "os", walk_os)
    for key, value in RING.items():
        monkeypatch.setenv(key, value)
    args = ["rotate", str(tmp_path), "--recursive", "--previous-env", "PREVIOUS"]
    if fail_fast:
        args.append("--fail-fast")
    assert main(args) == 6
    out, err = capsys.readouterr()
    assert "private details" not in err
    check_failed_run(out, err, (6, first), (4, other), later, fail_fast)
    assert seen == ([first] if fail_fast else [first, other, later])
    assert (later.read_bytes() == original) is fail_fast


@pytest.mark.req("US-021.AC4")
def test_rotate_first_error_missing_root(tmp_path, run_cli):
    root = tmp_path / "missing"
    result = run_cli("rotate", str(root), "--recursive", env=ENV)
    assert result.returncode == 6
    assert result.stderr.decode().startswith("failed code=6 ")
    counts = summary(result.stdout.decode())
    assert counts["total"] == counts["failures"] == 1


@pytest.mark.req("US-021.AC1")
@pytest.mark.parametrize("flags", [[], ["--recursive"]])
def test_rotate_requires_nonempty_target(tmp_path, run_cli, flags):
    # An empty shell variable must not select the whole working directory.
    target = tmp_path / "unselected"
    before = local()
    target.write_bytes(before)
    result = run_cli("rotate", "", *flags, "--previous-env", "PREVIOUS", env=RING)
    assert result.returncode == 2
    assert not result.stdout
    assert target.read_bytes() == before


@pytest.mark.req("US-021.AC4", "US-018.AC5")
@pytest.mark.skipif(os.name != "posix", reason="POSIX pipe descriptors")
def test_rotate_broken_diagnostic_pipe(tmp_path):
    import subprocess
    import sys

    (tmp_path / "a").write_bytes(local())
    (tmp_path / "b").write_bytes(local(NEW))
    read, write = os.pipe()
    os.close(read)
    with os.fdopen(write, "wb") as diagnostics:
        result = subprocess.run(
            [sys.executable, "-m", "aegis.cli", "rotate", ".", "--recursive"],
            input=b"",
            cwd=tmp_path,
            env=ENV,
            stdout=subprocess.PIPE,
            stderr=diagnostics,
            check=False,
            timeout=20,
        )
    assert result.returncode == 4
    counts = summary(result.stdout.decode().splitlines()[-1])
    assert counts["total"] == 2
    assert counts["failures"] == 1
    assert counts["already_current"] == 1


@pytest.mark.req("US-021.AC4", "US-018.AC5")
@pytest.mark.parametrize("earlier_failure", [False, True])
@pytest.mark.parametrize("fail_fast", [False, True])
def test_rotate_broken_report_pipe(tmp_path, monkeypatch, earlier_failure, fail_fast):
    import click

    if earlier_failure:
        (tmp_path / "a").write_bytes(local())
    (tmp_path / "b").write_bytes(local(NEW))
    report_attempts = []

    def closed(message, *, err=False):
        if not err:
            report_attempts.append(message)
            raise BrokenPipeError

    monkeypatch.setenv("AEGIS_MASTER_KEY", ENV["AEGIS_MASTER_KEY"])
    monkeypatch.setattr(click, "echo", closed)
    args = ["rotate", str(tmp_path), "--recursive"]
    if fail_fast:
        args.append("--fail-fast")
    assert main(args) == (4 if earlier_failure else 6)
    assert len(report_attempts) == 1


@pytest.mark.req("US-021.AC1")
@pytest.mark.parametrize("suffix", ["/", "/."])
def test_rotate_rejects_directory_spelling(tmp_path, run_cli, suffix):
    target = tmp_path / "file"
    original = local()
    target.write_bytes(original)
    result = run_cli("rotate", "file" + suffix, "--previous-env", "PREVIOUS", env=RING)
    assert result.returncode == 2
    assert not result.stdout
    assert target.read_bytes() == original


@pytest.mark.req("US-021.AC1", "US-021.AC3", "US-020.AC2")
@pytest.mark.parametrize("recursive", [False, True])
@pytest.mark.parametrize("stream", ["stdout", "stderr"])
@pytest.mark.parametrize("destination", ["current", "old", "target", "journal"])
def test_rotate_protects_report_destinations(
    tmp_path, monkeypatch, destination, stream, recursive
):
    import sys

    current, old = tmp_path / "current", tmp_path / "old"
    current.write_bytes(base64.b64encode(NEW))
    old.write_bytes(base64.b64encode(OLD))
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "first").write_bytes(local())
    target = tree / "last"
    _, journal = interrupted(target)
    files = {"current": current, "old": old, "target": target, "journal": journal}
    args = ["rotate", "--key-file", str(current), "--previous-file", str(old)]
    args.extend([str(tree), "--recursive"] if recursive else [str(target)])
    link = tmp_path / "redirect"
    link.hardlink_to(files[destination])
    before = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    with link.open("a") as redirected:
        monkeypatch.setattr(sys, stream, redirected)
        status = main(args)
    assert status == 2
    unchanged = before == {
        p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()
    }
    assert unchanged


@pytest.mark.req("US-021.AC1", "US-016.AC8")
@pytest.mark.parametrize("through", ["file", "parent"])
@pytest.mark.parametrize("conflict", ["key", "stdout", "stderr"])
def test_link_protects_the_real_journal(tmp_path, monkeypatch, conflict, through):
    import sys

    folder = tmp_path / "folder"
    folder.mkdir()
    target = folder / "asset"
    before = local()
    target.write_bytes(before)
    # Rotation would create, and later delete, this name beside the real file.
    journal = folder / "asset.aegis-rotate"
    content = base64.b64encode(NEW)
    journal.write_bytes(content)
    link = tmp_path / "link"
    try:
        link.symlink_to(target if through == "file" else folder)
    except OSError:
        pytest.skip("symbolic links unavailable")
    path = link if through == "file" else link / "asset"
    for name, value in RING.items():
        monkeypatch.setenv(name, value)
    args = ["rotate", str(path), "--previous-env", "PREVIOUS"]
    if conflict == "key":
        status = main([*args, "--key-file", str(journal)])
    else:
        with journal.open("a") as redirected:
            monkeypatch.setattr(sys, conflict, redirected)
            status = main(args)
    assert status == 2
    assert target.read_bytes() == before
    assert journal.read_bytes() == content


@pytest.mark.req("US-021.AC2", "US-021.AC3")
def test_journal_spelling_follows_volume_case_rules(tmp_path, run_cli):
    target = tmp_path / "asset"
    original, journal = interrupted(target)
    alternate = tmp_path / "asset.AEGIS-ROTATE"
    # A case-preserving rename may require a separate intermediate name.
    journal.rename(tmp_path / "intermediate").rename(alternate)
    same_name = journal.exists()
    if not same_name:
        # The uppercase name is a separate, ordinary file on this volume.
        alternate.write_bytes(local())
        target.write_bytes(original)
    result = run_cli(
        "rotate", ".", "--recursive", "--previous-env", "PREVIOUS", env=RING
    )
    assert result.returncode == 0
    assert not result.stderr
    counts = summary(result.stdout.decode().splitlines()[-1])
    assert counts["total"] == counts["rotated"] == (1 if same_name else 2)
    assert counts["recovered"] == int(same_name)
    assert alternate.exists() is not same_name
    assert target.read_bytes()[171:] == original[171:]
