"""Path spelling and durable writes, on every system through a fake fcntl."""

import errno
import os
import sys
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace

import pytest

from aegis import BytesKey, UsageError, Vault, disk

VAULT = Vault(key=BytesKey(bytes(range(32))))


@pytest.mark.req("US-011.AC8")
@pytest.mark.parametrize("path", ["", ".", "..", "d/", "d/.", "d/..", f"d{os.sep}"])
def test_directory_spelling(path):
    with pytest.raises(UsageError) as caught:
        disk.require_file(path)
    assert (caught.value.field, caught.value.reason) == ("path", "file_required")


@pytest.mark.req("US-011.AC8")
@pytest.mark.parametrize("path", ["f", "d/f", Path("d/f"), ".hidden", "d/...", "d/ "])
def test_file_spelling(path):
    assert disk.require_file(path) == Path(path)


@pytest.mark.req("US-011.AC8")
@pytest.mark.parametrize("ending", ["/", "/.", "/.."])
def test_vault_refuses_directory_spelling(tmp_path, ending):
    # Path() drops the final slash or dot, so "t/" would name the file "t".
    blob = VAULT.seal_bytes(b"data", context={})
    target = tmp_path / "t"
    target.write_bytes(blob)
    src = BytesIO(blob)
    for call in (
        lambda: VAULT.rotate(f"{target}{ending}"),
        lambda: VAULT.unseal_to_path(src, f"{target}{ending}", context={}),
    ):
        with pytest.raises(UsageError) as caught:
            call()
        assert (caught.value.field, caught.value.reason) == ("path", "file_required")
    assert src.tell() == 0
    assert target.read_bytes() == blob
    assert list(tmp_path.iterdir()) == [target]


@pytest.fixture
def full_sync(monkeypatch):
    """Record both kinds of sync, and let the full one fail with a chosen errno."""

    def run(platform, code=None):
        calls = []

        def fcntl(fd, command):
            calls.append((command, fd))
            if code is not None:
                raise OSError(code, "full sync")

        fake = SimpleNamespace(fcntl=fcntl, F_FULLFSYNC="full")
        monkeypatch.setitem(sys.modules, "fcntl", fake)
        monkeypatch.setattr(os, "fsync", lambda fd: calls.append(("fsync", fd)))
        monkeypatch.setattr(sys, "platform", platform)
        return calls

    return run


@pytest.mark.req("US-016.AC6")
def test_full_sync(full_sync):
    calls = full_sync("darwin")
    disk.sync(7)
    assert calls == [("full", 7)]


@pytest.mark.req("US-016.AC6")
@pytest.mark.parametrize("code", [errno.ENOTSUP, errno.EINVAL, errno.ENOTTY])
def test_full_sync_unsupported(full_sync, code):
    calls = full_sync("darwin", code)
    disk.sync(7)
    assert calls == [("full", 7), ("fsync", 7)]


@pytest.mark.req("US-016.AC6")
@pytest.mark.parametrize("code", [errno.EIO, errno.ENOSPC, errno.EBADF])
def test_full_sync_error(full_sync, code):
    calls = full_sync("darwin", code)
    with pytest.raises(OSError, match="full sync") as caught:
        disk.sync(7)
    assert caught.value.errno == code
    assert calls == [("full", 7)]


@pytest.mark.req("US-016.AC6")
@pytest.mark.parametrize("platform", ["linux", "win32"])
def test_other_platforms(full_sync, platform):
    calls = full_sync(platform)
    disk.sync(7)
    assert calls == [("fsync", 7)]


@pytest.fixture
def directory(monkeypatch):
    """Record the descriptor that a directory sync opens, syncs and closes."""

    def run(name, error=None):
        calls = []

        def sync(fd):
            calls.append(("sync", fd))
            if error:
                raise error

        # Path() reads os.name too, so only the module sees the fake one.
        fake = SimpleNamespace(
            name=name,
            O_RDONLY=os.O_RDONLY,
            open=lambda path, flags: 7,
            close=lambda fd: calls.append(("close", fd)),
        )
        monkeypatch.setattr(disk, "sync", sync)
        monkeypatch.setattr(disk, "os", fake)
        return calls

    return run


@pytest.mark.req("US-016.AC6")
@pytest.mark.parametrize("name", ["posix", "nt"])
def test_directory_sync(tmp_path, directory, name):
    calls = directory(name)
    disk.sync_directory(tmp_path)
    assert calls == ([("sync", 7), ("close", 7)] if name == "posix" else [])


@pytest.mark.req("US-016.AC6")
def test_directory_sync_failure_closes(tmp_path, directory):
    calls = directory("posix", PermissionError())
    with pytest.raises(PermissionError):
        disk.sync_directory(tmp_path)
    assert calls == [("sync", 7), ("close", 7)]


@pytest.mark.req("US-016.AC6")
@pytest.mark.skipif(os.name != "posix", reason="POSIX directory sync")
def test_real_sync(tmp_path):
    path = tmp_path / "f"
    with path.open("wb") as file:
        file.write(b"data")
        file.flush()
        disk.sync(file.fileno())
    disk.sync_directory(tmp_path)
    assert path.read_bytes() == b"data"
