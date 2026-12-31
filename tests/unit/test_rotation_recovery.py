"""Construct interrupted updates independently of the journal writer."""

import os
from hashlib import sha256
from io import BytesIO
from itertools import product
from pathlib import Path

import pytest

from aegis import (
    BytesKey,
    CallerHeld,
    KeyMismatch,
    MalformedHeader,
    RotationResult,
    UnknownKek,
    UsageError,
    Vault,
    disk,
    rotate,
)

OLD = bytes(range(32))
NEW = bytes(range(100, 132))
DATA = bytes(65537)
CTX = {"id": 4}


def journal_bytes(record, *, label=b"aegis-rotate-v1\0", size=None):
    size = len(record) if size is None else size
    content = label + size.to_bytes(2, "big") + record
    return content + sha256(content).digest()


@pytest.fixture
def rotation(tmp_path):
    old = Vault(key=BytesKey(OLD))
    vault = Vault(key=BytesKey(NEW, previous=[OLD]))
    before = old.seal_bytes(DATA, context=CTX)
    dst = BytesIO()
    vault.rewrap(BytesIO(before), dst)
    path = tmp_path / "asset"
    path.write_bytes(before)
    journal = tmp_path / "asset.aegis-rotate"
    journal.write_bytes(journal_bytes(before[105:171]))
    return path, journal, vault, before, dst.getvalue()


@pytest.mark.req("US-016.AC3")
@pytest.mark.parametrize(
    ("case", "writes", "syncs", "result"),
    [
        ("old", 1, 2, "rotated"),
        ("new", 0, 1, "already_current"),
        ("torn", 2, 2, "rotated"),
        ("length", 2, 2, "rotated"),
        ("checksum", 0, 0, "already_current"),
        ("incomplete", 0, 0, "already_current"),
    ],
)
def test_reconcile_journal(rotation, monkeypatch, case, writes, syncs, result):
    path, journal, vault, before, after = rotation
    if case == "torn":
        path.write_bytes(after[:138] + before[138:])
    elif case == "length":
        path.write_bytes(before[:121] + bytes(2) + before[123:])
    elif case != "old":
        path.write_bytes(after)
    backup = journal.read_bytes()
    if case == "checksum":
        journal.write_bytes(backup[:-1] + bytes([backup[-1] ^ 1]))
    elif case == "incomplete":
        journal.write_bytes(backup[:30])
    written = []
    durable = []
    write, sync = rotate._write_record, disk.sync

    def observe_write(file, record):
        assert journal.read_bytes() == backup
        written.append(record)
        write(file, record)

    def observe_sync(fd):
        if os.path.samestat(os.fstat(fd), path.stat()):
            assert journal.exists()
            durable.append(path.read_bytes())
        sync(fd)

    monkeypatch.setattr(rotate, "_write_record", observe_write)
    monkeypatch.setattr(disk, "sync", observe_sync)
    assert vault.rotate(path) == RotationResult(outcome=result, recovered=syncs > 0)
    assert written == [before[105:171], after[105:171]][2 - writes :]
    assert durable == [before, after][2 - syncs :]
    assert path.read_bytes() == after
    assert Vault(key=BytesKey(NEW)).unseal_bytes(after, context=CTX) == DATA
    assert not journal.exists()


@pytest.mark.req("US-016.AC3")
@pytest.mark.parametrize(
    ("case", "error", "reason"),
    [
        ("neither", MalformedHeader, "invalid"),
        ("other_core", KeyMismatch, "unwrap"),
        ("different_size", UsageError, "journal"),
        ("declared_size", UsageError, "journal"),
        ("label", UsageError, "journal"),
        ("oversize", UsageError, "journal"),
        ("core", MalformedHeader, "invalid"),
    ],
)
def test_reconcile_preserves_failures(rotation, case, error, reason):
    path, journal, vault, before, _ = rotation
    saved = before[105:171]
    if case == "neither":
        path.write_bytes(before[:121] + bytes(2) + before[123:])
        journal.write_bytes(journal_bytes(bytes(16) + saved[16:]))
    elif case == "other_core":
        path.write_bytes(before[:123] + bytes(48) + before[171:])
        other = Vault(key=BytesKey(OLD)).seal_bytes(DATA, context=CTX)
        journal.write_bytes(journal_bytes(other[105:171]))
    elif case == "different_size":
        journal.write_bytes(journal_bytes(saved[:-1]))
    elif case == "declared_size":
        journal.write_bytes(journal_bytes(saved, size=67))
    elif case == "label":
        journal.write_bytes(journal_bytes(saved, label=b"X" * 16))
    elif case == "oversize":
        journal.write_bytes(journal_bytes(bytes(4097)))
    else:
        path.write_bytes(before[:6] + b"\x04" + before[7:])
    original, backup = path.read_bytes(), journal.read_bytes()
    with pytest.raises(error) as exc:
        vault.rotate(path)
    assert type(exc.value) is error
    assert exc.value.reason == reason
    if case == "neither":
        assert exc.value.field == "payload_len"
    if reason == "journal":
        assert exc.value.field == "path"
    assert path.read_bytes() == original
    assert journal.read_bytes() == backup


@pytest.fixture
def linked(rotation):
    """The real file, a link to it and a path through a linked directory."""
    path, journal, vault, before, after = rotation
    journal.unlink()
    file_link = path.with_name("link")
    parent_link = path.with_name("folder")
    try:
        file_link.symlink_to(path)
        parent_link.symlink_to(path.parent, target_is_directory=True)
    except OSError:
        pytest.skip("symbolic links unavailable")
    paths = {"real": path, "file": file_link, "parent": parent_link / path.name}
    return paths, journal, vault, before, after


@pytest.mark.req("US-016.AC8")
@pytest.mark.parametrize(
    ("first", "second"),
    [("file", "real"), ("parent", "real"), ("real", "file"), ("file", "parent")],
)
def test_recovery_across_links(linked, monkeypatch, first, second):
    paths, journal, vault, _, after = linked

    def torn(target, record):
        os.lseek(target.fileno(), 105, os.SEEK_SET)
        os.write(target.fileno(), record[:33])
        raise PermissionError

    with monkeypatch.context() as patch:
        patch.setattr(rotate, "_write_record", torn)
        with pytest.raises(PermissionError):
            vault.rotate(paths[first])
    assert [p for p in journal.parent.iterdir() if "rotate" in p.name] == [journal]
    assert vault.rotate(paths[second]) == RotationResult(
        outcome="rotated", recovered=True
    )
    assert paths["real"].read_bytes() == after
    assert paths["file"].is_symlink()
    assert not journal.exists()


@pytest.mark.req("US-016.AC8")
def test_relative_path_below_a_closed_directory(tmp_path, monkeypatch):
    # A service can start in a directory whose parents it may not search.
    closed = tmp_path / "closed"
    work = closed / "work"
    work.mkdir(parents=True)
    path = work / "asset"
    path.write_bytes(Vault(key=BytesKey(OLD)).seal_bytes(DATA, context=CTX))
    monkeypatch.chdir(work)
    closed.chmod(0)
    try:
        try:
            path.stat()
        except PermissionError:
            result = Vault(key=BytesKey(NEW, previous=[OLD])).rotate("asset")
        else:
            pytest.skip("this account or system ignores directory permissions")
    finally:
        closed.chmod(0o700)
    assert result == RotationResult(outcome="rotated", recovered=False)
    assert Vault(key=BytesKey(NEW)).unseal_bytes(path.read_bytes(), context=CTX) == DATA


@pytest.mark.req("US-016.AC8")
@pytest.mark.parametrize("kind", ["missing", "dangling", "loop"])
def test_missing_and_looping_links(tmp_path, kind):
    path = tmp_path / "asset"
    if kind != "missing":
        try:
            path.symlink_to(path if kind == "loop" else tmp_path / "gone")
        except OSError:
            pytest.skip("symbolic links unavailable")
    entries = list(tmp_path.iterdir())
    with pytest.raises(OSError):  # noqa: PT011 - the class of a loop varies by system
        Vault(key=BytesKey(OLD)).rotate(path)
    assert list(tmp_path.iterdir()) == entries


@pytest.mark.req("US-016.AC2")
@pytest.mark.parametrize("case", ["none", "old", "new", "damaged"])
def test_deleted_journal_cannot_come_back(rotation, monkeypatch, case):
    # A journal that returns after a power cut can restore the old record.
    path, journal, vault, _, after = rotation
    if case == "none":
        journal.unlink()
    elif case != "old":
        path.write_bytes(after)
    if case == "damaged":
        damage(journal, "checksum")
    events = []
    unlink, sync_directory = Path.unlink, disk.sync_directory

    def observe_unlink(name):
        events.append(("unlink", name))
        unlink(name)

    def observe_directory(name):
        events.append(("sync", name))
        sync_directory(name)

    monkeypatch.setattr(Path, "unlink", observe_unlink)
    monkeypatch.setattr(disk, "sync_directory", observe_directory)
    vault.rotate(path)
    deleted = [i for i, event in enumerate(events) if event == ("unlink", journal)]
    assert len(deleted) == (2 if case == "old" else 1)
    assert all(events[i + 1 : i + 2] == [("sync", path.parent)] for i in deleted)


@pytest.mark.req("US-016.AC9")
@pytest.mark.parametrize(
    ("fault", "at"),
    [
        # The last four bytes and not one, which can be a zero by chance.
        *product(["cut", "zeros"], [0, 1, 8, 14, 15, 16, 17, 18, 30, 84, 112]),
        ("lost start", 16),
        ("lost start", 100),
    ],
)
def test_unfinished_journal_is_recognized(rotation, fault, at):
    path, journal, vault, _, after = rotation
    path.write_bytes(after)
    data = journal.read_bytes()
    if fault == "cut":
        data = data[:at]
    elif fault == "zeros":
        data = data[:at] + bytes(len(data) - at)
    else:
        data = bytes(at) + data[at:]
    journal.write_bytes(data)
    result = vault.rotate(path)
    assert result == RotationResult(outcome="already_current", recovered=False)
    assert not journal.exists()


@pytest.mark.req("US-016.AC9")
@pytest.mark.parametrize("record", ["old", "new", "torn"])
@pytest.mark.parametrize(
    "content", ["container", "text", "key", "other label", "same start"]
)
def test_other_file_under_the_journal_name(rotation, content, record):
    path, journal, vault, before, after = rotation
    path.write_bytes(
        {"old": before, "new": after, "torn": after[:138] + before[138:]}[record]
    )
    journal.write_bytes(
        {
            "container": vault.seal_bytes(b"another file", context={}),
            "text": b"a note",
            "key": NEW,
            "other label": b"aegis-rotate-v2\0" + bytes(100),
            "same start": b"aegisX",
        }[content]
    )
    original, other = path.read_bytes(), journal.read_bytes()
    with pytest.raises(UsageError) as exc:
        vault.rotate(path)
    assert (exc.value.field, exc.value.reason) == ("path", "journal")
    assert path.read_bytes() == original
    assert journal.read_bytes() == other


def damage(journal, kind):
    data = journal.read_bytes()
    cut = data[:30] if kind == "incomplete" else data[:-1] + bytes([data[-1] ^ 1])
    journal.write_bytes(cut)
    return cut


@pytest.mark.req("US-016.AC3")
@pytest.mark.parametrize("kind", ["checksum", "incomplete"])
@pytest.mark.parametrize(
    ("record", "error"),
    [("torn", KeyMismatch), ("other key", UnknownKek), ("invalid", MalformedHeader)],
)
def test_damaged_journal_is_kept(rotation, kind, record, error):
    # Nothing on disk opens, so even a damaged journal may help the user.
    path, journal, vault, before, after = rotation
    if record == "torn":
        path.write_bytes(after[:138] + before[138:])
    elif record == "invalid":
        path.write_bytes(before[:121] + bytes(2) + before[123:])
    else:
        vault = Vault(key=BytesKey(bytes(range(7, 39))))
    original, backup = path.read_bytes(), damage(journal, kind)
    with pytest.raises(error) as exc:
        vault.rotate(path)
    assert type(exc.value) is error
    assert path.read_bytes() == original
    assert journal.read_bytes() == backup


@pytest.mark.req("US-016.AC3")
@pytest.mark.parametrize("kind", ["checksum", "incomplete"])
def test_damaged_journal_beside_caller_held(rotation, kind):
    # A caller-held file has no record to verify, so the journal proves nothing.
    path, journal, vault, _, _ = rotation
    sealed = BytesIO()
    Vault(key=CallerHeld()).seal(BytesIO(DATA), sealed, context=CTX)
    path.write_bytes(sealed.getvalue())
    backup = damage(journal, kind)
    assert vault.rotate(path) == RotationResult(
        outcome="skipped_caller_held", recovered=False
    )
    assert path.read_bytes() == sealed.getvalue()
    assert journal.read_bytes() == backup


@pytest.mark.req("US-016.AC9")
@pytest.mark.parametrize("content", [b"my own notes", bytes(5000), None])
def test_other_file_beside_caller_held(rotation, content):
    # Rotation has nothing to do here, so the file beside it cannot stop it.
    path, journal, vault, _, _ = rotation
    sealed = BytesIO()
    Vault(key=CallerHeld()).seal(BytesIO(DATA), sealed, context=CTX)
    path.write_bytes(sealed.getvalue())
    if content is not None:
        journal.write_bytes(content)
    backup = journal.read_bytes()
    assert vault.rotate(path).outcome == "skipped_caller_held"
    assert path.read_bytes() == sealed.getvalue()
    assert journal.read_bytes() == backup


@pytest.mark.req("US-016.AC3")
@pytest.mark.parametrize("fault", ["padding", "outage", "saved_outage"])
def test_reconcile_external(rotating_kms, tmp_path, fault):
    old, ring, current = rotating_kms
    path = tmp_path / "external"
    journal = Path(str(path) + ".aegis-rotate")
    before = old.seal_bytes(DATA, context=CTX)
    original = before if fault == "outage" else before[:186] + b"\x01" + before[187:]
    path.write_bytes(original)
    backup = journal_bytes(before[105:187])
    journal.write_bytes(backup)
    vault = Vault(key=ring)
    if fault == "padding":
        assert vault.rotate(path) == RotationResult(outcome="rotated", recovered=True)
        assert current.unseal_bytes(path.read_bytes(), context=CTX) == DATA
        assert not journal.exists()
        return
    outage = PermissionError()

    def unavailable(*args):
        raise outage

    ring.unwrap = unavailable
    with pytest.raises(PermissionError) as exc:
        vault.rotate(path)
    assert exc.value is outage
    assert path.read_bytes() == original
    assert journal.read_bytes() == backup


@pytest.mark.req("US-016.AC3")
def test_reconcile_non_file_sibling(tmp_path):
    path = tmp_path / "asset"
    journal = tmp_path / "asset.aegis-rotate"
    journal.mkdir()
    vault = Vault(key=BytesKey(OLD))
    before = vault.seal_bytes(DATA, context=CTX)
    path.write_bytes(before)
    with pytest.raises(UsageError) as exc:
        vault.rotate(path)
    assert (exc.value.field, exc.value.reason) == ("path", "journal")
    assert path.read_bytes() == before
    assert journal.is_dir()


def observe_files(patch, path, fault):
    fdopen, real_open = os.fdopen, Path.open
    handles = []

    def observe_backup(fd, mode, **kwargs):
        file = fdopen(fd, mode, **kwargs)
        handles.append(file)
        if fault == "write":
            write = file.write
            file.write = lambda data: write(data[:30])
        return file

    def observe_target(name, *args, **kwargs):
        file = real_open(name, *args, **kwargs)
        handles.append(file)
        if name == path and fault == "short":
            write = file.write
            file.write = lambda data: write(data[:33])
        return file

    patch.setattr(Path, "open", observe_target)
    patch.setattr(os, "fdopen", observe_backup)
    return handles


def inject_failure(patch, path, journal, fault):
    create, sync = os.open, disk.sync
    error = PermissionError

    def conflict(name, flags, mode):
        journal.write_bytes(b"competitor")
        return create(name, flags, mode)

    def fail_sync(fd):
        meta = os.fstat(fd)
        if os.path.samestat(meta, path.stat()):
            phase = "target"
        elif os.path.samestat(meta, journal.stat()):
            phase = "journal"
        else:
            phase = "dir"
        if fault == phase:
            raise PermissionError
        sync(fd)

    def fail_unlink(name):
        assert name == journal
        raise PermissionError

    if fault == "conflict":
        patch.setattr(os, "open", conflict)
        error = FileExistsError
    elif fault == "unlink":
        patch.setattr(Path, "unlink", fail_unlink)
    elif fault in {"short", "write"}:
        patch.delattr(os, "pwrite", raising=False)
        error = OSError
    patch.setattr(disk, "sync", fail_sync)
    return error


@pytest.mark.req("US-016.AC3")
@pytest.mark.parametrize(
    "fault", ["conflict", "write", "journal", "dir", "short", "target", "unlink"]
)
def test_rotate_io_failure(rotation, monkeypatch, fault):
    if fault == "dir" and os.name != "posix":
        pytest.skip("POSIX directory sync")
    path, journal, vault, before, after = rotation
    saved = journal.read_bytes()
    journal.unlink()
    with monkeypatch.context() as patch:
        handles = observe_files(patch, path, fault)
        error = inject_failure(patch, path, journal, fault)
        with pytest.raises(error) as exc:
            vault.rotate(path)
    assert type(exc.value) is error
    assert all(file.closed for file in handles)
    if fault in {"target", "unlink"}:
        assert path.read_bytes() == after
    elif fault == "short":
        assert path.read_bytes() == after[:138] + before[138:]
    else:
        assert path.read_bytes() == before
    if fault == "conflict":
        assert journal.read_bytes() == b"competitor"
        journal.unlink()
    elif fault == "write":
        assert journal.read_bytes() == saved[:30]
    else:
        assert journal.read_bytes() == saved
    expected = "already_current" if fault in {"unlink", "target"} else "rotated"
    assert vault.rotate(path) == RotationResult(
        outcome=expected, recovered=fault not in {"write", "conflict"}
    )
    assert path.read_bytes() == after
    assert Vault(key=BytesKey(NEW)).unseal_bytes(after, context=CTX) == DATA
    assert not journal.exists()


@pytest.mark.req("US-016.AC3")
def test_journal_descriptor_closed_on_open_failure(rotation, monkeypatch):
    path, journal, vault, before, after = rotation
    journal.unlink()
    opened, closed = [], []
    close = os.close

    def unavailable(fd, *args, **kwargs):
        opened.append(fd)
        raise PermissionError

    def observe_close(fd):
        closed.append(fd)
        close(fd)

    with monkeypatch.context() as patch:
        patch.setattr(os, "fdopen", unavailable)
        patch.setattr(os, "close", observe_close)
        with pytest.raises(PermissionError):
            vault.rotate(path)
    assert len(opened) == 1
    assert opened[0] in closed
    assert path.read_bytes() == before
    assert journal.read_bytes() == b""
    assert vault.rotate(path) == RotationResult(outcome="rotated", recovered=False)
    assert path.read_bytes() == after
    assert not journal.exists()


@pytest.mark.req("US-016.AC3")
def test_largest_torn_record(tmp_path, filling_kms):
    service = filling_kms(4078)
    vault = Vault(key=service)
    before = vault.seal_bytes(DATA, context=CTX)
    old = before[105 : 105 + 4096]
    service.key_id = b"R" * 16
    path = tmp_path / "asset"
    path.write_bytes(before[:105] + bytes(2048) + before[105 + 2048 :])
    journal = tmp_path / "asset.aegis-rotate"
    journal.write_bytes(journal_bytes(old))
    assert vault.rotate(path) == RotationResult(outcome="rotated", recovered=True)
    after = path.read_bytes()
    assert after[105:121] == service.key_id
    assert after[:105] + old + after[105 + 4096 :] == before
    assert vault.unseal_bytes(after, context=CTX) == DATA
    assert not journal.exists()


@pytest.mark.req("US-016.AC3")
def test_complete_journal_without_a_record(rotation):
    path, journal, vault, before, _ = rotation
    empty = journal_bytes(b"")
    journal.write_bytes(empty)
    with pytest.raises(UsageError) as caught:
        vault.rotate(path)
    assert (caught.value.field, caught.value.reason) == ("path", "journal")
    assert path.read_bytes() == before
    assert journal.read_bytes() == empty
