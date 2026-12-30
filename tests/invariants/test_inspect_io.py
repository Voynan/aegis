"""Physical I/O performed by inspection."""

from io import BytesIO

import pytest

from aegis import format as fmt
from aegis import info
from aegis.errors import UsageError


@pytest.mark.req("US-010.AC3")
def test_inspect_io(tmp_path, fragmented_reader):
    raw = fmt.Header(fmt.Core(0, bytes(32), bytes(32), bytes(32), 0), None).to_bytes()
    packed = raw + bytes(65_569)

    class Counted:
        consumed = 0

        def __init__(self, source):
            self.source = source

        def __getattr__(self, name):
            return getattr(self.source, name)

        def read(self, size):
            data = self.source.read(size)
            self.consumed += len(data)
            return data

    path = tmp_path / "container"
    path.write_bytes(b"offset" + packed)
    with path.open("rb") as file:
        for handle in (file, BytesIO(path.read_bytes())):
            handle.seek(6)
            watched = Counted(handle)
            result = info.inspect(watched)
            assert result.container_size == len(packed)
            assert watched.consumed == len(raw)
            assert not handle.closed
    pipe = fragmented_reader(packed, [1, 2048])
    assert info.inspect(pipe) == result
    assert pipe.position == len(packed)


@pytest.mark.req("US-010.AC3")
@pytest.mark.parametrize("bad", [None, "x"])
def test_inspect_io_rejects_bad_body(bad):
    class Pipe(BytesIO):
        def seekable(self):
            return False

        def read(self, size):
            return super().read(size) if self.tell() < 105 else bad

    with pytest.raises(UsageError):
        info.inspect(Pipe(fmt.Core(0, bytes(32), bytes(32), bytes(32), 0).to_bytes()))


@pytest.mark.req("US-018.AC4", "US-010.AC3")
@pytest.mark.parametrize(
    ("mode", "expected_header"), [("caller", 105), ("local", 171), ("external", 187)]
)
@pytest.mark.parametrize("seekable", [True, False])
def test_cli_inspection_budget(
    monkeypatch, custody_source, mode, expected_header, seekable
):
    import sys
    from io import SEEK_END, TextIOWrapper

    from aegis import Vault, envelope, stream
    from aegis.cli.__main__ import main

    dst = BytesIO()
    vault = Vault(key=custody_source[mode])
    vault.seal(BytesIO(bytes(65537)), dst, context={})
    container = dst.getvalue()
    reads, seeks = [], []

    class Counted(BytesIO):
        def read(self, size=-1):
            data = super().read(size)
            reads.append(len(data))
            return data

        def seekable(self):
            return seekable

        def seek(self, offset, whence=0):
            seeks.append((offset, whence))
            return super().seek(offset, whence)

    def forbidden(*args, **kwargs):
        pytest.fail("inspection attempted key setup or decryption")

    monkeypatch.setattr(Vault, "__init__", forbidden)
    monkeypatch.setattr(stream, "decrypt_chunk", forbidden)
    monkeypatch.setattr(envelope, "unwrap_local", forbidden)
    monkeypatch.setattr(custody_source["external"], "unwrap", forbidden)
    source = Counted(container)
    monkeypatch.setattr(sys, "stdin", TextIOWrapper(source))
    assert main(["inspect"]) == 0
    assert not source.closed
    assert sum(reads) == (expected_header if seekable else len(container))
    assert seeks == ([(0, SEEK_END)] if seekable else [])
    if not seekable:
        assert reads[-1] == 0


@pytest.mark.req("US-018.AC4", "US-010.AC3")
@pytest.mark.parametrize(
    ("mode", "header_size"), [("caller", 105), ("local", 171), ("external", 187)]
)
def test_cli_inspect_redirected_buffer(
    tmp_path, monkeypatch, custody_source, mode, header_size
):
    import sys
    from io import BufferedReader, FileIO, TextIOWrapper

    from aegis import Vault
    from aegis.cli.__main__ import main

    class CountedFile(FileIO):
        consumed = 0

        def readinto(self, buffer):
            received = super().readinto(buffer)
            self.consumed += received
            return received

        def read(self, size=-1):
            part = super().read(size)
            self.consumed += len(part)
            return part

    path = tmp_path / "redirected"
    with path.open("wb") as dst:
        Vault(key=custody_source[mode]).seal(BytesIO(bytes(65537)), dst, context={})
    with CountedFile(path, "rb") as raw, TextIOWrapper(BufferedReader(raw)) as source:
        monkeypatch.setattr(sys, "stdin", source)
        assert main(["inspect", "-"]) == 0
        assert raw.consumed == header_size
        assert raw.tell() == path.stat().st_size
        assert not source.closed
