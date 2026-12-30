"""Atomic publication, durability and cleanup of decrypted files."""

import os
import re
import stat
from io import BytesIO
from pathlib import Path

import pytest

from aegis import BytesKey, UnsealFailed, Vault, disk, stream


def watch_output(monkeypatch, failure, data, dest):
    events = []
    sync, replace, write = disk.sync, os.replace, stream.write_all
    files = []

    def observe_write(dst, block):
        if failure == "write":
            raise OSError
        if failure == "interrupt":
            write(dst, block[:100])
            raise KeyboardInterrupt
        files.append(dst)
        write(dst, block)

    def observe_sync(fd):
        meta = os.fstat(fd)
        event = "dir" if stat.S_ISDIR(meta.st_mode) else "file"
        if event == "file":
            assert meta.st_size == len(data)
            if os.name == "posix":
                assert stat.S_IMODE(meta.st_mode) == 0o600
        events.append(event)
        if event == failure:
            raise OSError
        sync(fd)

    def observe_replace(src, target):
        assert Path(src).parent == dest.parent
        assert Path(target) == dest
        assert files
        assert all(handle.closed for handle in files)
        events.append("replace")
        if failure == "replace":
            raise OSError
        replace(src, target)

    monkeypatch.setattr(stream, "write_all", observe_write)
    monkeypatch.setattr(disk, "sync", observe_sync)
    monkeypatch.setattr(os, "replace", observe_replace)
    return events


@pytest.mark.req("US-011.AC6")
@pytest.mark.parametrize("exists", [True, False])
@pytest.mark.parametrize(
    "failure", [None, "auth", "write", "interrupt", "file", "replace", "dir"]
)
def test_path_output(tmp_path, monkeypatch, exists, failure):
    if failure == "dir" and os.name != "posix":
        pytest.skip("POSIX directory sync")
    vault = Vault(key=BytesKey(bytes(range(32))))
    dest = tmp_path / "document"
    if exists:
        dest.write_bytes(b"original")
    data = b"p" * 65537
    blob = vault.seal_bytes(data, context={})
    if failure == "auth":
        blob = blob[:-1] + bytes([blob[-1] ^ 1])
    events = watch_output(monkeypatch, failure, data, dest)
    src = BytesIO(blob)
    if failure:
        errors = {"auth": UnsealFailed, "interrupt": KeyboardInterrupt}
        with pytest.raises(errors.get(failure, OSError)):
            vault.unseal_to_path(src, dest, context={})
    else:
        vault.unseal_to_path(src, dest, context={})
        assert events == (
            ["file", "replace", "dir"] if os.name == "posix" else ["file", "replace"]
        )
    published = failure in (None, "dir")
    assert list(tmp_path.iterdir()) == ([dest] if exists or published else [])
    if dest.exists():
        assert dest.read_bytes() == (data if published else b"original")
    assert not src.closed


@pytest.mark.req("US-011.AC6")
def test_temporary_name(tmp_path, monkeypatch):
    # A killed process leaves plaintext behind, under a name the user can find.
    vault = Vault(key=BytesKey(bytes(range(32))))
    names, write = [], stream.write_all

    def observe(dst, block):
        names.extend(path.name for path in tmp_path.iterdir())
        write(dst, block)

    blob = vault.seal_bytes(b"data", context={})
    monkeypatch.setattr(stream, "write_all", observe)
    vault.unseal_to_path(BytesIO(blob), tmp_path / "document", context={})
    assert len(names) == 1
    assert re.fullmatch(r"\.aegis-\w+\.tmp", names[0])
