"""Real filesystem observations for journal durability and P7."""

import os
import stat
from hashlib import sha256
from pathlib import Path

import pytest

from aegis import BytesKey, RotationResult, Vault, disk, rotate

OLD = bytes(range(32))
NEW = bytes(range(100, 132))
VAULT = Vault(key=BytesKey(NEW, previous=[OLD]))


@pytest.mark.req("US-016.AC2")
@pytest.mark.parametrize("n", [66, 82])
def test_rotate_order(tmp_path, monkeypatch, rotating_kms, n):
    old, ring, _ = rotating_kms
    if n == 66:
        old = Vault(key=BytesKey(OLD))
    vault = VAULT if n == 66 else Vault(key=ring)
    path = tmp_path / "asset.bin"
    journal = tmp_path / "asset.bin.aegis-rotate"
    before = old.seal_bytes(bytes(65537), context={})
    path.write_bytes(before)
    prefix = b"aegis-rotate-v1\0" + n.to_bytes(2, "big") + before[105 : 105 + n]
    expected = prefix + sha256(prefix).digest()
    events = []
    create, sync, unlink = os.open, disk.sync, Path.unlink
    write = rotate._write_record

    def observe_create(name, flags, *args, **kwargs):
        if Path(name) == journal:
            assert flags & os.O_EXCL
            assert flags & os.O_CREAT
            events.append("create")
        return create(name, flags, *args, **kwargs)

    def observe_sync(fd):
        meta = os.fstat(fd)
        if stat.S_ISDIR(meta.st_mode):
            events.append("dir")
        elif os.path.samestat(meta, path.stat()):
            events.append("target")
        else:
            assert meta.st_size == len(expected)
            if os.name == "posix":
                assert stat.S_IMODE(meta.st_mode) == 0o600
            events.append("journal")
        sync(fd)

    def observe_write(file, record):
        assert journal.read_bytes() == expected
        assert path.read_bytes() == before
        events.append("write")
        write(file, record)

    def observe_unlink(name):
        assert name == journal
        events.append("unlink")
        unlink(name)

    monkeypatch.setattr(os, "open", observe_create)
    monkeypatch.setattr(disk, "sync", observe_sync)
    monkeypatch.setattr(rotate, "_write_record", observe_write)
    monkeypatch.setattr(Path, "unlink", observe_unlink)
    assert vault.rotate(path) == RotationResult(outcome="rotated", recovered=False)
    assert events == [
        "create",
        "journal",
        *(["dir"] if os.name == "posix" else []),
        "write",
        "target",
        "unlink",
        *(["dir"] if os.name == "posix" else []),
    ]
    assert not journal.exists()


@pytest.mark.req("US-016.AC4")
@pytest.mark.parametrize("n", [66, 82])
@pytest.mark.parametrize(
    "positional", [False, True] if hasattr(os, "pwrite") else [False]
)
def test_rotate_p7(tmp_path, monkeypatch, rotating_kms, n, positional):
    old, ring, _ = rotating_kms
    if n == 66:
        old = Vault(key=BytesKey(OLD))
    vault = VAULT if n == 66 else Vault(key=ring)
    path = tmp_path / "asset"
    journal = tmp_path / "asset.aegis-rotate"
    path.write_bytes(old.seal_bytes(bytes(65537), context={}))
    reads, writes, sizes = [], [], []
    real_open = Path.open

    def observed_open(name, *args, **kwargs):
        if name != path:
            return real_open(name, *args, **kwargs)
        assert kwargs["buffering"] == 0
        file = real_open(name, *args, **kwargs)
        read, write = file.read, file.write

        def observed_read(count):
            assert 0 < count <= 105 + n - sum(reads)
            data = read(count)
            reads.append(len(data))
            return data

        def observed_write(data):
            assert not positional
            writes.append((file.tell(), len(data)))
            sizes.append(journal.stat().st_size)
            return write(data)

        file.read = observed_read
        file.write = observed_write
        return file

    monkeypatch.setattr(Path, "open", observed_open)
    if positional:
        pwrite = os.pwrite

        def observe_positional(fd, data, offset):
            assert os.path.samestat(os.fstat(fd), path.stat())
            writes.append((offset, len(data)))
            sizes.append(journal.stat().st_size)
            return pwrite(fd, data, offset)

        monkeypatch.setattr(os, "pwrite", observe_positional)
    else:
        monkeypatch.delattr(os, "pwrite", raising=False)
    assert vault.rotate(path).outcome == "rotated"
    assert sum(reads) == 105 + n
    assert writes == [(105, n)]
    assert sizes == [50 + n]
    reads.clear()
    assert vault.rotate(path).outcome == "already_current"
    assert sum(reads) == 105 + n
    assert writes == [(105, n)]
    assert sizes == [50 + n]
    assert not journal.exists()
