"""Local key validation, startup snapshots and the public custody protocol."""

import base64

import pytest

from aegis import errors, keys

KEK = bytes(range(32))
PREVIOUS = bytes(range(16, 48))


@pytest.mark.req("US-009.AC1")
@pytest.mark.parametrize(
    "bad",
    [
        bytes(range(15)) * 2 + b"\0\0",
        bytes(range(32, 64)),
        b"x" * 31,
        bytes(range(33)),
        "x" * 32,
    ],
)
def test_material_floor(bad):
    keys.BytesKey(bytes(range(16)) * 2)
    with pytest.raises(errors.ConfigurationError):
        keys.BytesKey(bad)


@pytest.mark.req("US-009.AC1")
@pytest.mark.parametrize(
    ("last", "text"), [(b"\x1f", False), (b" ", True), (b"~", True), (b"\x7f", False)]
)
def test_limits_of_printable_text(last, text):
    # A passphrase of 32 characters is not a key. One other byte is enough.
    key = bytes(range(33, 64)) + last
    if not text:
        assert len(keys.BytesKey(key)._key_ids) == 1
        return
    with pytest.raises(errors.ConfigurationError) as caught:
        keys.BytesKey(key)
    assert caught.value.reason == "entropy"


@pytest.mark.req("US-009.AC1")
@pytest.mark.parametrize("previous", [[KEK], [PREVIOUS, PREVIOUS]])
def test_material_duplicates(previous):
    with pytest.raises(errors.ConfigurationError):
        keys.BytesKey(KEK, previous=previous)


@pytest.mark.req("US-009.AC2", "US-004.AC4")
@pytest.mark.parametrize("kind", ["file", "env"])
@pytest.mark.parametrize(
    "suffix",
    [b"", b"\n", b"\r\n", b"\r", b"\n\n", b"\r\nX", b" ", b"!", b"\xff"],
)
def test_transport(tmp_path, monkeypatch, kind, suffix):
    value = base64.b64encode(KEK) + suffix
    if kind == "file":
        arg = tmp_path / "secret"
        arg.write_bytes(value)
        source = keys.FileKey
    else:
        arg = "TEST_AEGIS_KEY"
        monkeypatch.setenv(arg, value.decode("latin1"))
        source = keys.EnvKey
    if not suffix or (kind == "file" and suffix in (b"\n", b"\r\n")):
        source(arg)
    else:
        with pytest.raises(errors.ConfigurationError) as exc:
            source(arg)
        assert exc.value.field == "key"
        assert exc.value.reason == "encoding"
        assert "os.urandom(32)" in str(exc.value)
        assert value.decode("latin1") not in str(exc.value)


@pytest.mark.req("US-009.AC2")
@pytest.mark.parametrize(
    "value",
    [
        None,
        b"",
        base64.b64encode(KEK)[:-1],
        base64.b64encode(KEK[:-1]),
        base64.b64encode(KEK) + b"=",
        base64.b64encode(KEK) + b"A",
        # The decoder of the standard library skips these characters.
        base64.b64encode(KEK)[:20] + b"\n" + base64.b64encode(KEK)[20:],
        base64.b64encode(KEK)[:20] + b"-" + base64.b64encode(KEK)[20:],
        base64.urlsafe_b64encode(b"\xff" * 3 + KEK[3:]),
    ],
)
def test_bad_transport(tmp_path, monkeypatch, value):
    path = tmp_path / "secret"
    name = "TEST_AEGIS_KEY"
    monkeypatch.delenv(name, raising=False)
    if value is not None:
        path.write_bytes(value)
        monkeypatch.setenv(name, value.decode())
    for source, arg in [(keys.FileKey, path), (keys.EnvKey, name)]:
        with pytest.raises(errors.ConfigurationError) as caught:
            source(arg)
        if value and len(value) > 44:
            assert caught.value.reason == "encoding"


@pytest.mark.req("US-009.AC2")
@pytest.mark.parametrize("name", ["", "no\0name", "no\ud800name"])
def test_impossible_names(name):
    for source, reason in [(keys.EnvKey, "missing"), (keys.FileKey, "unreadable")]:
        with pytest.raises(errors.ConfigurationError) as caught:
            source(name)
        assert (caught.value.field, caught.value.reason) == ("key", reason)


@pytest.mark.req("US-009.AC3")
def test_equal_rings():
    ring = keys.BytesKey(KEK, previous=[PREVIOUS])
    assert ring == keys.BytesKey(KEK, previous=[PREVIOUS])
    assert ring != keys.BytesKey(PREVIOUS, previous=[KEK])
    assert ring != keys.BytesKey(KEK)


@pytest.mark.req("US-009.AC3")
@pytest.mark.parametrize("kind", ["bytes", "file", "env"])
def test_lookup_snapshot(tmp_path, monkeypatch, kind):
    from aegis.envelope import kek_id

    if kind == "env":
        monkeypatch.setenv("K1", base64.b64encode(KEK).decode())
        monkeypatch.setenv("K0", base64.b64encode(PREVIOUS).decode())
        ring = keys.EnvKey("K1", previous=["K0"])
        monkeypatch.delenv("K0")
    elif kind == "file":
        main, old = tmp_path / "main", tmp_path / "old"
        main.write_bytes(base64.b64encode(KEK))
        old.write_bytes(base64.b64encode(PREVIOUS))
        ring = keys.FileKey(main, previous=[old])
        old.unlink()
    else:
        previous = [PREVIOUS]
        ring = keys.BytesKey(KEK, previous=previous)
        previous.clear()
    assert bytes(ring._primary) == KEK
    assert bytes(ring._lookup(kek_id(PREVIOUS))) == PREVIOUS
    with pytest.raises(errors.UnknownKek) as caught:
        ring._lookup(bytes(16))
    assert caught.value.file_key_id == bytes(16)
    assert caught.value.available_key_ids == (kek_id(KEK), kek_id(PREVIOUS))
    assert repr(KEK) not in repr(ring)


@pytest.mark.req("US-009.AC4")
def test_public_custody_types(tmp_path):
    import subprocess
    import sys

    import aegis

    names = {"EnvKey", "FileKey", "BytesKey", "CallerHeld", "KeySource"}
    assert all(getattr(aegis, name, None) is not None for name in names)
    probe = tmp_path / "provider.py"
    probe.write_text(
        "from aegis import KeySource\n"
        "class Source:\n"
        "    key_id = bytes(16)\n"
        "    capacity = 80\n"
        "    def wrap(self, dek: bytes, aad: bytes) -> tuple[bytes, bytes]:\n"
        "        return self.key_id, dek\n"
        "    def unwrap(self, key_id: bytes, payload: bytes, aad: bytes) -> bytes:\n"
        "        return payload\n"
        "good: KeySource = Source()\n"
        "class BadSource:\n"
        "    key_id = b'P' * 16\n"
        "    capacity = 80\n"
        "    def wrap(self, dek: bytes, aad: bytes) -> tuple[bytes, bytes]:\n"
        "        return self.key_id, dek\n"
        "    def unwrap(self, key_id: bytes, payload: bytes, aad: bytes) -> str:\n"
        "        return 'invalid'\n"
        "bad: KeySource = BadSource()\n"
        "class OldSource:\n"
        "    key_id = b'P' * 16\n"
        "    capacity = 80\n"
        "    def wrap(self, dek: bytes, aad: bytes) -> bytes: return dek\n"
        "    def unwrap(self, key_id: bytes, payload: bytes, aad: bytes) -> bytes:\n"
        "        return payload\n"
        "old: KeySource = OldSource()\n"
    )
    out = subprocess.run(  # noqa: S603 - fixed local probe
        [sys.executable, "-m", "mypy", "--strict", str(probe)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert "provider.py:17: error" in out.stdout
    assert "provider.py:24: error" in out.stdout
    assert out.stdout.count(": error:") == 2


@pytest.mark.req("US-009.AC1", "US-009.AC2")
@pytest.mark.parametrize("kind", ["file", "env"])
@pytest.mark.parametrize(
    ("encoded", "reason"),
    [
        (base64.b64encode(KEK), "duplicate"),
        (base64.b64encode(bytes(range(32, 64))), "entropy"),
        (base64.b64encode(bytes(range(8)) * 4), "entropy"),
        # Changing unused pad bits preserves the decoded value.
        (base64.b64encode(KEK)[:-2] + b"9=", "encoding"),
    ],
)
def test_previous_material_validation(tmp_path, monkeypatch, kind, encoded, reason):
    primary = base64.b64encode(KEK)
    if kind == "file":
        first, second = tmp_path / "first", tmp_path / "second"
        first.write_bytes(primary)
        second.write_bytes(encoded)
        source = keys.FileKey
    else:
        first, second = "AEGIS_FIRST", "AEGIS_SECOND"
        monkeypatch.setenv(first, primary.decode())
        monkeypatch.setenv(second, encoded.decode())
        source = keys.EnvKey
    with pytest.raises(errors.ConfigurationError) as exc:
        source(first, previous=[second])
    assert exc.value.reason == reason


@pytest.mark.req("US-017.AC2", "US-009.AC3")
def test_combine_sources(monkeypatch, tmp_path):
    from aegis import Vault
    from aegis.envelope import kek_id

    ordered = [bytes(range(i, i + 32)) for i in (0, 16, 100, 128, 160)]
    with monkeypatch.context() as env:
        env.setenv("AEGIS_FIRST", base64.b64encode(ordered[0]).decode())
        env.setenv("AEGIS_SECOND", base64.b64encode(ordered[1]).decode())
        primary = keys.EnvKey("AEGIS_FIRST", previous=["AEGIS_SECOND"])
    first, second = tmp_path / "first", tmp_path / "second"
    first.write_bytes(base64.b64encode(ordered[2]))
    second.write_bytes(base64.b64encode(ordered[3]))
    file_ring = keys.FileKey(first, previous=[second])
    first.unlink()
    second.unlink()

    raw = keys.BytesKey(ordered[4])
    ring = keys.BytesKey.from_sources(primary, previous=[file_ring, raw])
    assert ring._key_ids == tuple(kek_id(k) for k in ordered)
    assert bytes(ring._primary) == ordered[0]
    assert all(bytes(ring._lookup(kek_id(k))) == k for k in ordered)
    assert all(repr(k) not in repr(ring) for k in ordered)
    old = Vault(key=keys.BytesKey(ordered[3])).seal_bytes(b"old", context={})
    assert Vault(key=ring).unseal_bytes(old, context={}) == b"old"


@pytest.mark.req("US-017.AC2", "US-009.AC1")
def test_combine_sources_duplicate(tmp_path):
    path = tmp_path / "previous"
    path.write_bytes(base64.b64encode(PREVIOUS))
    file_ring = keys.FileKey(path)
    duplicate = keys.BytesKey(bytes(range(100, 132)), previous=[PREVIOUS])
    with pytest.raises(errors.ConfigurationError) as exc:
        keys.BytesKey.from_sources(keys.BytesKey(KEK), previous=[file_ring, duplicate])
    assert exc.value.reason == "duplicate"


@pytest.mark.req("US-017.AC3")
@pytest.mark.parametrize("ending", [b"\n", b"\r\n", b"\x00"])
def test_read_caller_key(tmp_path, ending):
    path = tmp_path / "data-key"
    expected = bytes(32 - len(ending)) + ending
    path.write_bytes(expected)
    assert keys.CallerHeld.read_key(path) == expected
    assert keys.CallerHeld.read_key(str(path)) == expected


@pytest.mark.req("US-017.AC3")
@pytest.mark.parametrize("size", [0, 31, 33, 44])
def test_read_caller_key_wrong_length(tmp_path, size):
    path = tmp_path / "data-key"
    path.write_bytes(bytes(size))
    with pytest.raises(errors.UsageError) as exc:
        keys.CallerHeld.read_key(path)
    assert exc.value.field == "key"


@pytest.mark.req("US-017.AC3")
def test_read_caller_key_missing(tmp_path):
    missing = tmp_path / "missing"
    with pytest.raises(FileNotFoundError):
        keys.CallerHeld.read_key(missing)
    assert not missing.exists()
