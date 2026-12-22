"""Inject failures at seal reservation, delivery and close boundaries."""

import os
import sys
from contextlib import contextmanager
from io import BytesIO, TextIOWrapper
from pathlib import Path

import click
import pytest

from aegis import CallerHeld, Vault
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

    def reserve(self, path, flags, mode):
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
        path = self.opened[fd]
        self.close(fd)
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
