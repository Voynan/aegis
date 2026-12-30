"""Inject failures at seal reservation, delivery and close boundaries."""

import gc
import os
import signal
import subprocess
import sys
from contextlib import contextmanager
from io import BytesIO, TextIOWrapper
from pathlib import Path

import click
import pytest

from aegis import CallerHeld, TruncatedFile, Vault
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
    if failure in ("existing", "replaced"):
        assert key.read_bytes() == SENTINEL
    elif failure in ("cipher-flush", "cipher-close"):
        assert len(key.read_bytes()) == 32
        if failure == "cipher-close":
            vault = Vault(key=CallerHeld())
            assert (
                vault.unseal_bytes(fault.delivered, context={}, key=key.read_bytes())
                == PAYLOAD
            )
    else:
        assert not key.exists()
    if failure != "replaced":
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
