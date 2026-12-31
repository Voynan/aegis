"""Inject failures at seal reservation, delivery and close boundaries."""

import base64
import errno
import gc
import os
import signal
import stat
import subprocess
import sys
from contextlib import contextmanager, suppress
from io import BytesIO, TextIOWrapper
from pathlib import Path
from threading import Thread

import click
import pytest

from aegis import BytesKey, CallerHeld, TruncatedFile, Vault, disk
from aegis.cli import _files
from aegis.cli.__main__ import main

PAYLOAD = b"private data" * 6000
SENTINEL = b"not ours"


class SealFault:
    """Keep real files and inject one failure in their lifetime."""

    def __init__(self, monkeypatch, failure, sealed, key, previous):
        self.failure = failure
        self.sealed, self.key, self.previous = sealed, key, previous
        self.create, self.wrap, self.close = os.open, os.fdopen, os.close
        self.opened, self.held, self.closed = {}, [], []
        self.delivered = None
        monkeypatch.setattr(os, "open", self.reserve)
        monkeypatch.setattr(os, "fdopen", self.stream)
        monkeypatch.setattr(os, "close", self.finish)

    def reserve(self, path, flags, mode=0o777):
        if Path(path).is_dir():  # opened only to sync the new name
            return self.create(path, flags)
        assert flags & os.O_CREAT
        assert flags & os.O_EXCL
        assert flags & os.O_WRONLY
        assert mode == 0o600
        if Path(path) == self.key and self.failure == "reserve":
            raise OSError
        fd = self.create(path, flags, mode)
        self.opened[fd] = Path(path)
        return fd

    @contextmanager
    def stream(self, fd, *args, **kwargs):
        path = self.opened[fd]
        if path == self.key and self.failure == "wrap-fd":
            raise OSError
        with self.wrap(fd, *args, **kwargs) as target:
            self.held.append(target)
            if path == self.key and self.failure == "write":
                write = target.write
                partial = iter([4, 0])
                target.write = lambda data: write(data[: next(partial)])
            which = "key" if path == self.key else "cipher"
            if self.failure == f"{which}-flush":
                target.flush = self.broken_flush
            yield target

    def broken_flush(self):
        raise OSError

    def finish(self, fd):
        path = self.opened.get(fd)
        self.close(fd)
        if path is None:
            return
        self.closed.append(fd)
        if path == self.key:
            # Windows refuses both while the command still holds the key file.
            with suppress(PermissionError):
                if self.failure == "replaced":
                    self.previous.replace(path)
                if self.failure == "removed":
                    path.unlink()
            if self.failure == "key-close":
                raise OSError
        elif self.failure == "cipher-close":
            self.delivered = path.read_bytes()
            raise OSError

    def plaintext(self):
        fault = self

        class Source(BytesIO):
            def read(self, size=-1):
                if size:
                    assert list(fault.opened.values()) == [fault.sealed, fault.key]
                    if fault.failure in ("read", "replaced", "removed"):
                        raise OSError
                return super().read(size)

        return Source(PAYLOAD)


@pytest.mark.req("US-020.AC4")
@pytest.mark.parametrize(
    "failure",
    [
        "existing",
        "reserve",
        "wrap-fd",
        "read",
        "write",
        "key-flush",
        "key-close",
        "cipher-flush",
        "cipher-close",
        "replaced",
        "removed",
    ],
)
def test_seal_cleanup(tmp_path, monkeypatch, failure):
    sealed, key = tmp_path / "sealed", tmp_path / "key"
    previous = tmp_path / "previous"
    previous.write_bytes(SENTINEL)
    if failure == "existing":
        key.write_bytes(SENTINEL)
    fault = SealFault(monkeypatch, failure, sealed, key, previous)
    source = fault.plaintext()
    monkeypatch.setattr(sys, "stdin", TextIOWrapper(source))
    status = main(["seal", "--caller-held", "--key-out", str(key), "-", str(sealed)])
    assert status == (2 if failure == "existing" else 6)
    if failure in ("existing", "reserve", "wrap-fd"):
        assert source.tell() == 0
    assert fault.closed == list(reversed(fault.opened))
    assert all(handle.closed for handle in fault.held)
    assert not sealed.exists()
    replaced = failure == "replaced" and not previous.exists()
    if os.name == "posix":
        assert replaced == (failure == "replaced")
    if failure == "existing" or replaced:
        assert key.read_bytes() == SENTINEL
    elif failure == "cipher-close":
        # The container was complete, so someone may already have copied it.
        vault = Vault(key=CallerHeld())
        assert (
            vault.unseal_bytes(fault.delivered, context={}, key=key.read_bytes())
            == PAYLOAD
        )
    else:
        assert not key.exists()
    if not replaced:
        assert previous.read_bytes() == SENTINEL


@pytest.mark.req("US-020.AC4")
def test_seal_cleanup_delayed_stdout(tmp_path, monkeypatch):
    class LateFailure(BytesIO):
        def flush(self):
            if self.tell():
                raise OSError

    key = tmp_path / "data.key"
    src, output = BytesIO(PAYLOAD), LateFailure()
    monkeypatch.setattr(
        click, "open_file", lambda path, mode: src if mode == "rb" else output
    )
    assert main(["seal", "--caller-held", "--key-out", str(key)]) == 6
    assert not output.closed
    assert len(key.read_bytes()) == 32
    vault = Vault(key=CallerHeld())
    assert (
        vault.unseal_bytes(output.getvalue(), context={}, key=key.read_bytes())
        == PAYLOAD
    )


def _streams(monkeypatch, src, output):
    monkeypatch.setattr(
        click, "open_file", lambda path, mode: src if mode == "rb" else output
    )


def _opens_what_was_sent(key, sent):
    """The key belongs to this container, up to its last whole block."""
    blocks = (len(sent) - 105) // 65_552
    vault, out = Vault(key=CallerHeld()), BytesIO()
    cut = BytesIO(sent[: 105 + blocks * 65_552])
    with pytest.raises(TruncatedFile):
        vault.unseal(cut, out, context={}, key=key.read_bytes())
    # The last block verifies only as not final, which proves the cut.
    return out.getvalue() == bytes(max(blocks - 1, 0) * 65_536)


@pytest.mark.req("US-020.AC4")
def test_key_is_saved_first(tmp_path, monkeypatch):
    key = tmp_path / "data.key"
    events, sync, close = [], _files.sync, os.close

    def label(fd):
        return "key" if os.path.samestat(os.fstat(fd), key.stat()) else "folder"

    def synced(fd):
        sync(fd)
        events.append(("sync", label(fd), key.stat().st_size))

    def closed(fd):
        events.append(("close", label(fd)))
        close(fd)

    class Output(BytesIO):
        def write(self, data):
            events.append(("send", len(key.read_bytes())))
            return super().write(data)

    output = Output()
    _streams(monkeypatch, BytesIO(PAYLOAD), output)
    monkeypatch.setattr(_files, "sync", synced)
    monkeypatch.setattr(os, "close", closed)
    status = main(["seal", "--caller-held", "--key-out", str(key)])
    monkeypatch.undo()
    assert status == 0
    folder = [("sync", "folder", 32), ("close", "folder")] if os.name == "posix" else []
    assert events[: 3 + len(folder)] == [
        ("sync", "key", 32),
        *folder,
        ("close", "key"),
        ("send", 32),
    ]
    vault = Vault(key=CallerHeld())
    blob = output.getvalue()
    assert vault.unseal_bytes(blob, context={}, key=key.read_bytes()) == PAYLOAD


@pytest.mark.req("US-020.AC4")
@pytest.mark.parametrize("failure", ["write", "sync", "close"])
def test_unsaved_key_delivers_nothing(tmp_path, monkeypatch, failure):
    key = tmp_path / "data.key"
    src, output = BytesIO(PAYLOAD), BytesIO()
    _streams(monkeypatch, src, output)
    fault = SealFault(monkeypatch, failure, None, key, None)
    if failure == "sync":

        def broken_sync(fd):
            raise OSError

        monkeypatch.setattr(_files, "sync", broken_sync)
    elif failure == "close":
        fault.failure = "key-close"
    status = main(["seal", "--caller-held", "--key-out", str(key)])
    assert status == 6
    assert output.getvalue() == b""
    assert src.tell() == 0
    assert not key.exists()


@pytest.mark.req("US-020.AC4")
@pytest.mark.parametrize("failure", ["read", "write"])
def test_late_failure_keeps_key(tmp_path, monkeypatch, failure):
    class Source(BytesIO):
        def read(self, size=-1):
            if failure == "read" and self.tell() >= 200_000:
                raise OSError
            return super().read(size)

    class Output(BytesIO):
        def write(self, data):
            if failure == "write" and self.tell() >= 131_072:
                raise OSError
            return super().write(data)

    key = tmp_path / "data.key"
    output = Output()
    _streams(monkeypatch, Source(bytes(500_000)), output)
    assert main(["seal", "--caller-held", "--key-out", str(key)]) == 6
    assert len(output.getvalue()) >= 131_072
    assert len(key.read_bytes()) == 32
    assert _opens_what_was_sent(key, output.getvalue())


def _is_open(info):
    """Report whether a descriptor of this process still holds the file."""
    for fd in range(256):
        with suppress(OSError):
            if os.path.samestat(os.fstat(fd), info):
                return True
    return False


@pytest.mark.req("US-020.AC4")
@pytest.mark.skipif(os.name != "posix", reason="Windows cannot replace an open file")
def test_failed_seal_keeps_the_key_of_another(tmp_path, monkeypatch):
    key, sealed = tmp_path / "data.key", tmp_path / "sealed"

    class Source(BytesIO):
        def read(self, size=-1):
            if self.tell() >= 200_000:
                # The user moved the finished key, and another seal took its name.
                first = key.stat()
                key.unlink()
                key.write_bytes(SENTINEL)
                if not _is_open(first):
                    # FAT and ext4 give a free number to the next file at once.
                    monkeypatch.setattr(os.path, "samestat", lambda one, two: True)
                raise OSError
            return super().read(size)

    _streams(monkeypatch, Source(bytes(500_000)), None)
    assert main(["seal", "--caller-held", "--key-out", str(key), "-", str(sealed)]) == 6
    monkeypatch.undo()
    assert key.exists()
    assert key.read_bytes() == SENTINEL


@pytest.mark.req("US-020.AC4")
@pytest.mark.parametrize("held", [True, False])
def test_unfinished_output_with_a_late_number(tmp_path, monkeypatch, held):
    # On macOS, FAT gives a file its number at the first write.
    fstat = os.fstat

    def late(fd):
        info = fstat(fd)
        if info.st_size or not stat.S_ISREG(info.st_mode):
            return info
        return os.stat_result((info.st_mode, info.st_ino + 1, *info[2:]))

    class Source(BytesIO):
        def read(self, size=-1):
            if self.tell() >= 200_000:
                raise OSError
            return super().read(size)

    monkeypatch.setenv("AEGIS_MASTER_KEY", base64.b64encode(bytes(range(32))).decode())
    _streams(monkeypatch, Source(bytes(500_000)), None)
    monkeypatch.setattr(os, "fstat", late)
    args = ["--caller-held", "--key-out", str(tmp_path / "key")] if held else []
    assert main(["seal", *args, "-", str(tmp_path / "sealed")]) == 6
    assert list(tmp_path.iterdir()) == []


@pytest.mark.req("US-020.AC4")
@pytest.mark.skipif(os.name != "posix", reason="SIGKILL")
def test_killed_process_leaves_key(tmp_path):
    data, key = tmp_path / "data", tmp_path / "data.key"
    data.write_bytes(bytes(200_000))
    command = [sys.executable, "-m", "aegis.cli", "seal", "--caller-held"]
    with (
        data.open("rb") as source,
        subprocess.Popen(  # noqa: S603 - this interpreter and test files
            [*command, "--key-out", str(key)],
            stdin=source,
            stdout=subprocess.PIPE,
        ) as process,
    ):
        # The pipe is smaller than the container, so the process cannot finish.
        head = os.read(process.stdout.fileno(), 1)
        process.send_signal(signal.SIGKILL)
        sent = head + process.stdout.read()
    assert process.returncode == -signal.SIGKILL
    assert 0 < len(sent) < 200_000
    assert len(key.read_bytes()) == 32
    assert _opens_what_was_sent(key, sent)


@pytest.mark.req("US-020.AC4")
@pytest.mark.parametrize("fails", [False, True])
def test_stdin_stays_open(tmp_path, monkeypatch, fails):
    class Source(BytesIO):
        def read(self, size=-1):
            if fails and self.tell():
                raise OSError
            return super().read(size)

    source = Source(PAYLOAD)
    monkeypatch.setattr(sys, "stdin", TextIOWrapper(source))
    args = ["seal", "--caller-held", "--key-out", str(tmp_path / "key"), "-"]
    assert main([*args, str(tmp_path / "sealed")]) == (6 if fails else 0)
    gc.collect()
    assert not source.closed
    assert (tmp_path / "key").exists() is not fails
    assert (tmp_path / "sealed").exists() is not fails


@pytest.fixture
def syncs(monkeypatch):
    """Record each path that the command syncs, with the content it had then."""
    seen = []
    known = {}
    fail = {}

    def sync(fd):
        info = os.fstat(fd)
        for path in known.values():
            if path.exists() and os.path.samestat(info, path.stat()):
                name = path.name
                seen.append((name, path.is_file() and path.read_bytes()))
                if name in fail:
                    raise OSError(fail[name], os.strerror(fail[name]))
                return
        raise AssertionError("synced an unknown file")

    monkeypatch.setattr(_files, "sync", sync)

    def watch(*paths, **errors):
        known.update((str(path), path) for path in paths)
        fail.update({name.replace("_", "."): code for name, code in errors.items()})
        return seen

    return watch


POSIX = os.name == "posix"


@pytest.mark.req("US-018.AC7")
def test_new_master_key_reaches_the_disk(tmp_path, monkeypatch, syncs):
    path = tmp_path / "master"
    seen = syncs(path)
    with path.open("w") as output:
        monkeypatch.setattr(sys, "stdout", output)
        assert main(["keygen", "--force"]) == 0
    assert seen == [("master", path.read_bytes())]
    assert len(base64.b64decode(path.read_bytes())) == 32
    syncs(path, master=errno.EIO)
    with path.open("w") as output:
        monkeypatch.setattr(sys, "stdout", output)
        assert main(["keygen", "--force"]) == 6


@pytest.mark.req("US-018.AC7")
def test_new_master_key_in_a_pipe(monkeypatch, syncs):
    seen = syncs()
    reading, writing = os.pipe()
    with open(reading, "rb") as source:
        with open(writing, "w") as output:
            monkeypatch.setattr(sys, "stdout", output)
            assert main(["keygen", "--force"]) == 0
        assert len(source.read()) == 45
    assert seen == []


def _seal_command(folder, custody, dst="sealed"):
    (folder / "plain").write_bytes(PAYLOAD)
    (folder / "master").write_bytes(base64.b64encode(bytes(range(32))))
    keys = ["--key-file", str(folder / "master")]
    if custody == "caller":
        keys = ["--caller-held", "--key-out", str(folder / "key")]
    target = dst if dst == "-" else str(folder / "out" / dst)
    (folder / "out").mkdir(exist_ok=True)
    return ["seal", str(folder / "plain"), target, *keys]


@pytest.mark.req("US-020.AC6")
@pytest.mark.parametrize("custody", ["local", "caller"])
def test_container_reaches_the_disk(tmp_path, syncs, custody):
    command = _seal_command(tmp_path, custody)
    sealed = tmp_path / "out" / "sealed"
    seen = syncs(sealed, sealed.parent, tmp_path / "key", tmp_path)
    assert main(command) == 0
    expected = [("sealed", sealed.read_bytes())]
    if POSIX:
        expected.append(("out", False))
    assert seen[-len(expected) :] == expected
    assert len(sealed.read_bytes()) > len(PAYLOAD)


@pytest.mark.req("US-020.AC6")
def test_container_on_standard_output_reaches_the_disk(tmp_path, monkeypatch, syncs):
    command = _seal_command(tmp_path, "local", "-")
    path = tmp_path / "redirected"
    seen = syncs(path)
    with path.open("w") as output:
        monkeypatch.setattr(sys, "stdout", output)
        assert main(command) == 0
    assert seen == [("redirected", path.read_bytes())]


@pytest.mark.req("US-020.AC6", "US-020.AC4")
@pytest.mark.parametrize("custody", ["local", "caller"])
def test_container_that_cannot_reach_the_disk(tmp_path, syncs, custody):
    command = _seal_command(tmp_path, custody)
    sealed, key = tmp_path / "out" / "sealed", tmp_path / "key"
    syncs(sealed, sealed.parent, key, tmp_path, sealed=errno.EIO)
    assert main(command) == 6
    assert not sealed.exists()
    # The container was complete, so someone may already have copied it.
    assert key.exists() is (custody == "caller")


@pytest.mark.req("US-020.AC6")
@pytest.mark.skipif(not POSIX, reason="POSIX directory sync")
@pytest.mark.parametrize(
    ("code", "status"), [(errno.EACCES, 0), (errno.EINVAL, 0), (errno.EIO, 6)]
)
def test_directory_of_the_container(tmp_path, syncs, code, status):
    # A finished container stays. A folder that only accepts files is no error.
    command = _seal_command(tmp_path, "local")
    sealed = tmp_path / "out" / "sealed"
    syncs(sealed, sealed.parent, out=code)
    assert main(command) == status
    assert sealed.exists()


@pytest.fixture
def rotation(tmp_path, monkeypatch):
    """A file under an old key, and a new key file in a folder of its own."""
    old, new = bytes(range(32)), bytes(range(100, 132))
    folder = tmp_path / "keys"
    folder.mkdir()
    (folder / "new.key").write_bytes(base64.b64encode(new))
    (folder / "old.key").write_bytes(base64.b64encode(old))
    path = tmp_path / "asset"
    path.write_bytes(Vault(key=BytesKey(old)).seal_bytes(b"data", context={}))
    return path, folder, Vault(key=BytesKey(new))


@pytest.mark.req("US-021.AC5")
@pytest.mark.parametrize("recursive", [False, True])
@pytest.mark.parametrize(
    ("code", "status"),
    [
        (None, 0),
        (errno.EACCES, 0),
        (errno.EPERM, 0),
        (errno.EBADF, 0),
        (errno.EINVAL, 0),
        (errno.ENOTSUP, 0),
        (errno.ENOTTY, 0),
        (errno.EIO, 6),
    ],
)
def test_new_key_reaches_the_disk_before_rotation(
    rotation, monkeypatch, capsys, syncs, code, status, recursive
):
    path, folder, vault = rotation
    before = path.read_bytes()
    seen = syncs(folder / "new.key", folder, **({"new_key": code} if code else {}))
    rotate = Vault.rotate
    monkeypatch.setattr(
        Vault, "rotate", lambda *args: seen.append("rotate") or rotate(*args)
    )
    command = ["rotate", str(path), "--key-file", str(folder / "new.key")]
    command += ["--previous-file", str(folder / "old.key")]
    assert main(command + ["--recursive"] * recursive) == status
    names = [item if item == "rotate" else item[0] for item in seen]
    after_key = ["keys"] * POSIX + ["rotate"] if not status else []
    assert names == ["new.key", *after_key]
    if status:
        assert path.read_bytes() == before
        assert "--key-file" in capsys.readouterr().err
    else:
        assert vault.unseal_bytes(path.read_bytes(), context={}) == b"data"


@pytest.mark.req("US-021.AC5")
@pytest.mark.parametrize(("platform", "status"), [("darwin", 0), ("linux", 6)])
@pytest.mark.parametrize("name", ["new.key"] + ["keys"] * POSIX)
def test_key_on_a_read_only_volume(
    rotation, monkeypatch, syncs, platform, status, name
):
    # Linux reports this only for a volume that became read-only after an error.
    path, folder, _ = rotation
    before = path.read_bytes()
    syncs(folder / "new.key", folder, **{name.replace(".", "_"): errno.EROFS})
    monkeypatch.setattr(disk, "sync", lambda fd: None)
    monkeypatch.setattr(sys, "platform", platform)
    command = ["rotate", str(path), "--key-file", str(folder / "new.key")]
    assert main([*command, "--previous-file", str(folder / "old.key")]) == status
    assert (path.read_bytes() == before) is bool(status)


@pytest.mark.req("US-021.AC5")
@pytest.mark.parametrize("name", ["new.key", "."])
def test_key_that_cannot_be_opened_for_the_sync(rotation, monkeypatch, name):
    path, folder, vault = rotation
    opened = os.open

    def refuse(target, *args, **options):
        if Path(target) == folder / name:
            raise PermissionError(errno.EACCES, os.strerror(errno.EACCES))
        return opened(target, *args, **options)

    monkeypatch.setattr(os, "open", refuse)
    command = ["rotate", str(path), "--key-file", str(folder / "new.key")]
    assert main([*command, "--previous-file", str(folder / "old.key")]) == 0
    assert vault.unseal_bytes(path.read_bytes(), context={}) == b"data"


@pytest.mark.req("US-021.AC5")
def test_system_accepts_the_sync_of_a_key(rotation, monkeypatch):
    # The command goes on after a refused sync, so a refusal would stay unseen.
    path, folder, _ = rotation
    key = (folder / "new.key").read_bytes()
    refused, sync = [], _files.sync

    def observe(fd):
        try:
            sync(fd)
        except OSError as error:
            refused.append(error)
            raise

    monkeypatch.setattr(_files, "sync", observe)
    command = ["rotate", str(path), "--key-file", str(folder / "new.key")]
    assert main([*command, "--previous-file", str(folder / "old.key")]) == 0
    assert refused == []
    assert (folder / "new.key").read_bytes() == key


@pytest.mark.req("US-021.AC5")
def test_new_key_behind_a_link(rotation, syncs):
    # The key is in the folder of the real file, and only that folder can lose it.
    path, folder, _ = rotation
    link = path.with_name("link.key")
    try:
        link.symlink_to(folder / "new.key")
    except OSError:
        pytest.skip("symbolic links unavailable")
    seen = syncs(folder / "new.key", folder, path.parent)
    command = ["rotate", str(path), "--key-file", str(link)]
    assert main([*command, "--previous-file", str(folder / "old.key")]) == 0
    assert [name for name, _ in seen] == ["new.key"] + ["keys"] * POSIX


@pytest.mark.req("US-021.AC5")
@pytest.mark.skipif(not POSIX, reason="needs a named pipe")
def test_rotation_with_a_key_from_a_named_pipe(rotation):
    # The pipe gives the key once. A second open would wait for ever.
    path, folder, vault = rotation
    pipe = folder / "pipe"
    os.mkfifo(pipe)
    command = [sys.executable, "-m", "aegis.cli", "rotate", str(path)]
    command += ["--key-file", str(pipe)]
    command += ["--previous-file", str(folder / "old.key")]
    key = (folder / "new.key").read_bytes()
    Thread(target=pipe.write_bytes, args=[key], daemon=True).start()
    done = subprocess.run(command, capture_output=True, check=False, timeout=10)  # noqa: S603
    assert (done.returncode, done.stderr) == (0, b"")
    assert vault.unseal_bytes(path.read_bytes(), context={}) == b"data"


@pytest.mark.req("US-021.AC5")
@pytest.mark.skipif(not POSIX, reason="needs /dev/fd")
def test_rotation_with_a_key_from_a_pipe(rotation):
    # A shell passes --key-file <(command) like this.
    path, folder, vault = rotation
    reading, writing = os.pipe()
    os.write(writing, (folder / "new.key").read_bytes())
    os.close(writing)
    command = [sys.executable, "-m", "aegis.cli", "rotate", str(path)]
    command += ["--key-file", f"/dev/fd/{reading}"]
    command += ["--previous-file", str(folder / "old.key")]
    try:
        done = subprocess.run(  # noqa: S603 - current installation
            command, pass_fds=[reading], capture_output=True, check=False, timeout=20
        )
    finally:
        os.close(reading)
    assert (done.returncode, done.stderr) == (0, b"")
    assert vault.unseal_bytes(path.read_bytes(), context={}) == b"data"
