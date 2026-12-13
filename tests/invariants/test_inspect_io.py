"""Physical I/O performed by inspection."""

from io import BytesIO

import pytest

from aegis import format as fmt
from aegis import info
from aegis.errors import UsageError


@pytest.mark.req("US-010.AC3")
def test_inspect_io(tmp_path, fragmented_reader):
    raw = fmt.Header(fmt.Core(0, bytes(32), bytes(32), 0), None).to_bytes()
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
            return super().read(size) if self.tell() < 73 else bad

    with pytest.raises(UsageError):
        info.inspect(Pipe(fmt.Core(0, bytes(32), bytes(32), 0).to_bytes()))
