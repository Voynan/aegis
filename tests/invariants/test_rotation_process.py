"""Stop a real writer on either side of the target write and sync."""

import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from aegis import BytesKey, RotationResult, Vault, rotate

OLD = bytes(range(32))
NEW = bytes(range(100, 132))


def child(path, phase):
    write_record = rotate._write_record

    def pause(target, record):
        if phase == "synced":
            write_record(target, record)
        sys.stdout.write(phase + "\n")
        sys.stdout.flush()
        sys.stdin.readline()

    rotate._write_record = pause
    Vault(key=BytesKey(NEW, previous=[OLD])).rotate(path)


@pytest.mark.req("US-016.AC5")
@pytest.mark.parametrize("phase", ["before", "synced"])
def test_killed_rotation(tmp_path, phase):
    path = tmp_path / "asset"
    journal = tmp_path / "asset.aegis-rotate"
    old = Vault(key=BytesKey(OLD))
    new = Vault(key=BytesKey(NEW))
    rotating = Vault(key=BytesKey(NEW, previous=[OLD]))
    data = bytes(65537)
    ctx = {"id": 42}
    original = old.seal_bytes(data, context=ctx)
    path.write_bytes(original)

    with (
        ThreadPoolExecutor(max_workers=1) as reader,
        subprocess.Popen(  # noqa: S603 — this module with a temporary test file
            [sys.executable, __file__, str(path), phase],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        ) as writer,
    ):
        try:
            signal = reader.submit(writer.stdout.readline)
            assert signal.result(timeout=15).strip() == phase
            assert writer.poll() is None
        finally:
            writer.kill()
            writer.wait(timeout=10)
        assert writer.returncode != 0

    assert journal.exists()
    interrupted = path.read_bytes()
    expected_reader = old if phase == "before" else new
    assert expected_reader.unseal_bytes(interrupted, context=ctx) == data
    assert interrupted[:105] == original[:105]
    assert interrupted[171:] == original[171:]
    expected = "rotated" if phase == "before" else "already_current"
    assert rotating.rotate(path) == RotationResult(outcome=expected, recovered=True)
    recovered = path.read_bytes()
    assert new.unseal_bytes(recovered, context=ctx) == data
    assert recovered[:105] == original[:105]
    assert recovered[171:] == original[171:]
    assert not journal.exists()


if __name__ == "__main__":
    child(Path(sys.argv[1]), sys.argv[2])
