"""A failed call leaves no key in the frames that an error tracker records."""

import base64
import os
from collections.abc import Mapping
from hashlib import sha256
from io import BytesIO
from itertools import cycle
from pathlib import Path
from traceback import walk_tb
from types import FunctionType, SimpleNamespace

import pytest

import aegis
from aegis import (
    BytesKey,
    CallerHeld,
    ConfigurationError,
    ContextMismatch,
    EnvKey,
    FileKey,
    KeyMismatch,
    UnsealFailed,
    UsageError,
    Vault,
    envelope,
)

PACKAGE = Path(aegis.__file__).parent
OLD, NEW, DEK, SALT = (sha256(name).digest() for name in (b"old", b"new", b"dek", b"s"))
WEAK = b"weak key, thirty-two bytes long!"
KEYS = envelope.schedule(DEK, SALT)
# Real bytes: a redacted value would match every redacted variable, or nothing.
SECRETS = [
    bytes(key) for key in (OLD, NEW, DEK, WEAK, KEYS.body_key, KEYS.nonce_prefix)
]
CONTEXT = {"a": 1}
TEXT = base64.b64encode(OLD).decode()


def _forms(key):
    # A long prefix also finds a key that was cut or joined to something.
    size = min(len(key), 31)
    return (
        repr(key[:size])[2:-1],
        key[:size].hex(),
        base64.b64encode(key[: size // 3 * 3]).decode(),
    )


def _rendered(value):
    """Render a local as trackers do: a container also item by item."""
    yield repr(value)
    if isinstance(value, Mapping):
        value = [*value.keys(), *value.values()]
    if isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            yield from _rendered(item)


def exposed(error, secrets=SECRETS):
    """Name each exception and each local of an Aegis frame that shows a key."""
    forms = [form for key in secrets for form in _forms(key)]
    found, queue, seen = set(), [error], []
    while queue:
        error = queue.pop()
        if error is None or error in seen:
            continue
        seen.append(error)
        queue += [error.__cause__, error.__context__]
        values = {type(error).__name__: [error, str(error)]}
        for frame, _ in walk_tb(error.__traceback__):
            path = Path(frame.f_code.co_filename)
            if PACKAGE in path.parents:
                for name, value in frame.f_locals.items():
                    where = f"{path.stem}.{frame.f_code.co_name}.{name}"
                    values.setdefault(where, []).append(value)
        for where, items in values.items():
            texts = [text for item in items for text in _rendered(item)]
            if any(form in text for form in forms for text in texts):
                found.add(where)
    return found


class BrokenSource(BytesIO):
    """Fail at the first read that starts at or after limit."""

    def __init__(self, data, limit):
        super().__init__(data)
        self.limit = limit

    def read(self, size=-1):
        if self.tell() >= self.limit:
            raise OSError("read")
        return super().read(size)


class BrokenSink(BytesIO):
    def write(self, data):
        raise OSError("write")


class Pipe(BytesIO):
    def seekable(self):
        return False


class Kms:
    key_id = b"k" * 16
    capacity = 60
    wrapped = b"w" * 48
    unwrapped = DEK

    def wrap(self, dek, aad):
        if self.wrapped is None:
            raise OSError("down")
        return self.wrapped

    def unwrap(self, key_id, payload, aad):
        return self.unwrapped


def _damaged(blob, index):
    data = bytearray(blob)
    data[index] ^= 1
    return bytes(data)


def _changed(target, **values):
    for name, value in values.items():
        setattr(target, name, value)
    return target


@pytest.fixture
def world(tmp_path, monkeypatch):
    """Files that all use the known DEK and salt, and one vault per custody mode."""
    draws = cycle([DEK, SALT])
    monkeypatch.setattr("aegis.vault.urandom", lambda size: next(draws))
    monkeypatch.setenv("GOOD", TEXT)
    monkeypatch.setenv("CUT", TEXT[:-2])
    monkeypatch.setenv("ACCENT", TEXT + "\u00e9")
    (tmp_path / "extra").write_text(TEXT + "xx")
    (tmp_path / "long").write_bytes(OLD + b"x")
    kms = Kms()
    local = Vault(key=BytesKey(OLD))
    caller = Vault(key=CallerHeld())
    external = Vault(key=kms)
    data = bytes(100_000)
    held = BytesIO()
    caller.seal(BytesIO(data), held, context=CONTEXT)
    return SimpleNamespace(
        path=tmp_path,
        data=data,
        kms=kms,
        local=local,
        caller=caller,
        external=external,
        both=Vault(key=BytesKey(NEW, previous=[OLD])),
        file=local.seal_bytes(data, context=CONTEXT),
        held=held.getvalue(),
        remote=external.seal_bytes(data, context=CONTEXT),
    )


def _rotate_damaged(world):
    path = world.path / "file"
    path.write_bytes(_damaged(world.file, 130))
    world.both.rotate(path)


def _seal_remote(world, wrapped):
    world.kms.wrapped = wrapped
    world.external.seal_bytes(world.data, context=CONTEXT)


def _open_remote(world, **changes):
    _changed(world.kms, **changes)
    world.external.unseal_bytes(world.remote, context=CONTEXT)


def _open(world, blob, context=CONTEXT):
    world.local.unseal_bytes(blob, context=context)


def _open_held(world, blob, key):
    world.caller.unseal_bytes(blob, context=CONTEXT, key=key)


CASES = {
    "weak key": (ConfigurationError, lambda w: BytesKey(WEAK)),
    "weak previous key": (
        ConfigurationError,
        lambda w: BytesKey(NEW, previous=[OLD, WEAK]),
    ),
    "duplicate key": (ConfigurationError, lambda w: BytesKey(OLD, previous=[OLD])),
    "previous key without a list": (
        ConfigurationError,
        lambda w: BytesKey(NEW, previous=OLD),
    ),
    "previous key that is not iterable": (
        TypeError,
        lambda w: BytesKey(OLD, previous=1),
    ),
    "base64 text as a key": (ConfigurationError, lambda w: BytesKey(TEXT)),
    "EnvKey, duplicate": (ConfigurationError, lambda w: EnvKey("GOOD", ["GOOD"])),
    "EnvKey, cut text": (ConfigurationError, lambda w: EnvKey("CUT")),
    "EnvKey, accent": (ConfigurationError, lambda w: EnvKey("ACCENT")),
    "FileKey, extra bytes": (
        ConfigurationError,
        lambda w: FileKey(w.path / "extra"),
    ),
    "from_sources, duplicate": (
        ConfigurationError,
        lambda w: BytesKey.from_sources(BytesKey(OLD), [BytesKey(OLD)]),
    ),
    "read_key, 33 bytes": (
        UsageError,
        lambda w: CallerHeld.read_key(w.path / "long"),
    ),
    "open, damaged record": (KeyMismatch, lambda w: _open(w, _damaged(w.file, 130))),
    "open, damaged commitment": (
        KeyMismatch,
        lambda w: _open(w, _damaged(w.file, 40)),
    ),
    "open, wrong context": (ContextMismatch, lambda w: _open(w, w.file, {})),
    "open, damaged body": (UnsealFailed, lambda w: _open(w, _damaged(w.file, 200))),
    "open, source fails": (
        OSError,
        lambda w: w.local.unseal(BrokenSource(w.file, 171), BytesIO(), context=CONTEXT),
    ),
    "open, sink fails": (
        OSError,
        lambda w: w.local.unseal(BytesIO(w.file), BrokenSink(), context=CONTEXT),
    ),
    "unsealed, damaged end": (
        UnsealFailed,
        lambda w: w.local.unsealed(BytesIO(_damaged(w.file, -1)), context=CONTEXT),
    ),
    "unsealed, later read": (
        UnsealFailed,
        lambda w: w.local.unsealed(
            BytesIO(_damaged(w.file, 200)), context=CONTEXT
        ).read(),
    ),
    "unsealed, later read of a pipe": (
        UnsealFailed,
        lambda w: w.local.unsealed(Pipe(_damaged(w.file, 200)), context=CONTEXT).read(),
    ),
    "unseal_to_path, damaged body": (
        UnsealFailed,
        lambda w: w.local.unseal_to_path(
            BytesIO(_damaged(w.file, 200)), w.path / "out", context=CONTEXT
        ),
    ),
    "caller key, another key": (KeyMismatch, lambda w: _open_held(w, w.held, OLD)),
    "caller key, damaged body": (
        UnsealFailed,
        lambda w: _open_held(w, _damaged(w.held, 200), DEK),
    ),
    "caller key, 33 bytes": (
        UsageError,
        lambda w: _open_held(w, w.held, DEK + b"x"),
    ),
    "caller key, unseal": (
        UsageError,
        lambda w: w.caller.unseal(
            BytesIO(w.held), BytesIO(), context=CONTEXT, key=DEK + b"x"
        ),
    ),
    "caller key, unsealed": (
        UsageError,
        lambda w: w.caller.unsealed(BytesIO(w.held), context=CONTEXT, key=DEK + b"x"),
    ),
    "caller key, unseal_to_path": (
        UsageError,
        lambda w: w.caller.unseal_to_path(
            BytesIO(w.held), w.path / "out", context=CONTEXT, key=DEK + b"x"
        ),
    ),
    "caller key, local vault": (
        UsageError,
        lambda w: w.local.unseal_bytes(w.file, context=CONTEXT, key=OLD),
    ),
    "seal, source fails": (
        OSError,
        lambda w: w.local.seal(
            BrokenSource(w.data, 65_536), BytesIO(), context=CONTEXT
        ),
    ),
    "seal, sink fails": (
        OSError,
        lambda w: w.local.seal(BytesIO(w.data), BrokenSink(), context=CONTEXT),
    ),
    "sealed, source fails": (
        OSError,
        lambda w: w.local.sealed(BrokenSource(w.data, 65_536), context=CONTEXT).read(),
    ),
    "rotate, damaged record": (KeyMismatch, _rotate_damaged),
    "rewrap, damaged record": (
        KeyMismatch,
        lambda w: w.both.rewrap(BytesIO(_damaged(w.file, 130)), BytesIO()),
    ),
    "provider down": (OSError, lambda w: _seal_remote(w, None)),
    "provider wraps nothing": (UsageError, lambda w: _seal_remote(w, b"")),
    "provider returns another key": (
        KeyMismatch,
        lambda w: _open_remote(w, unwrapped=OLD),
    ),
    "provider returns 31 bytes": (
        KeyMismatch,
        lambda w: _open_remote(w, unwrapped=OLD[:31]),
    ),
    "provider changed its capacity": (
        UsageError,
        lambda w: Vault(key=_changed(Kms(), capacity=61)).rewrap(
            BytesIO(w.remote), BytesIO()
        ),
    ),
}


@pytest.mark.req("US-013.AC6")
@pytest.mark.parametrize("case", CASES)
def test_failed_call_hides_keys(world, case):
    expected, call = CASES[case]
    with pytest.raises(expected) as caught:
        call(world)
    assert exposed(caught.value) == set()


def _planted(function):
    """Move a function into a file of the package, as a new bug would be."""
    code = function.__code__.replace(co_filename=str(PACKAGE / "planted.py"))
    return FunctionType(code, globals())


def _inner(key):
    raise LookupError


def _outer(key):
    try:
        _planted(_inner)(key)
    except LookupError:
        key = None
        raise BufferError from None


@pytest.mark.req("US-013.AC6")
@pytest.mark.parametrize("key", SECRETS, ids=range(len(SECRETS)))
@pytest.mark.parametrize(
    "shape",
    [
        lambda key: key,
        lambda key: b"x" + key + b"x",
        lambda key: key.hex(),
        base64.b64encode,
        lambda key: [(key,)],
        lambda key: {"k": key},
        lambda key: envelope.FileKeys(key, b"", b""),
    ],
    ids=["bytes", "joined", "hex", "base64", "nested", "mapping", "named tuple"],
)
def test_walker_finds_a_plain_key(shape, key):
    with pytest.raises(BufferError) as caught:
        _planted(_outer)(shape(key))
    # The first exception is hidden by "from None", but its frame still exists.
    assert exposed(caught.value) == {"planted._inner.key"}


@pytest.mark.req("US-013.AC6")
def test_walker_finds_a_key_in_an_exception():
    with pytest.raises(LookupError) as caught:
        raise LookupError(TEXT)
    assert exposed(caught.value) == {"LookupError"}


@pytest.mark.req("US-013.AC6")
def test_keys_leave_as_plain_bytes(world, monkeypatch):
    key_file = world.path / "key"
    key_file.write_bytes(DEK)
    given = []
    monkeypatch.setattr(
        world.kms, "wrap", lambda dek, aad: given.append(dek) or b"w", raising=False
    )
    world.external.seal_bytes(b"", context=CONTEXT)
    receipt = world.caller.seal(BytesIO(), BytesIO(), context=CONTEXT)
    monkeypatch.setattr("aegis.vault.urandom", os.urandom)
    values = [*given, receipt.key, CallerHeld.read_key(key_file), Vault.generate_kek()]
    assert [type(value) for value in values] == [bytes] * 4
    assert values[:3] == [DEK] * 3
