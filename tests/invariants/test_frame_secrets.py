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
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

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
    rotate,
)
from aegis import format as fmt

PACKAGE = Path(aegis.__file__).parent
OLD, NEW, DEK, SALT = (sha256(name).digest() for name in (b"old", b"new", b"dek", b"s"))
WEAK = b"weak key, thirty-two bytes long!"
KEYS = envelope.schedule(DEK, SALT, bytes(32))
# Real bytes: a redacted value would match every redacted variable, or nothing.
SECRETS = [
    bytes(key) for key in (OLD, NEW, DEK, WEAK, KEYS.body_key, KEYS.nonce_prefix)
]
# The output of HKDF-Extract gives every key of the file, as the data key does.
SECRETS.append(HKDF.extract(SHA256(), SALT, DEK))
CONTEXT = {"a": 1}
TEXT = base64.b64encode(OLD).decode()


def _forms(key):
    # A prefix also finds a key that was cut or joined to something.
    size = min(len(key), 15)
    return (
        repr(key[:size])[2:-1],
        repr([*key[:size]])[1:-1],
        key[:size].hex(),
        base64.b64encode(key[: size // 3 * 3]).decode(),
    )


def _attributes(value):
    """Return what an Aegis object holds, as a tracker that walks attributes sees it."""
    if type(value).__module__.partition(".")[0] != aegis.__name__:
        return []
    slots = [
        name for kind in type(value).__mro__ for name in vars(kind).get("__slots__", ())
    ]
    return [
        getattr(value, name, None) for name in [*slots, *getattr(value, "__dict__", ())]
    ]


def _rendered(value):
    """Render a local in every way that a tracker does.

    Some call repr() or str(). Others read the content of bytes and text, whatever
    their class says, open containers, or walk the attributes of an object.
    """
    yield repr(value)
    yield str(value)
    if isinstance(value, (bytes, bytearray)):
        yield repr(memoryview(value).tobytes())
    elif isinstance(value, str):
        yield "".join(value)
    if isinstance(value, Mapping):
        value = [*value.keys(), *value.values()]
    if isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            yield from _rendered(item)
    for item in _attributes(value):
        yield from _rendered(item)


def exposed(error, secrets=SECRETS):
    """Name each exception and each local outside this file that shows a key.

    Trackers also record the frames of the standard library under an Aegis call.
    """
    forms = [form for key in secrets for form in _forms(key)]
    found, queue, seen = set(), [error], []
    while queue:
        error = queue.pop()
        if error is None or error in seen:
            continue
        seen.append(error)
        queue += [error.__cause__, error.__context__]
        notes = getattr(error, "__notes__", ())
        values = {type(error).__name__: [error, str(error), *notes]}
        for frame, _ in walk_tb(error.__traceback__):
            path = Path(frame.f_code.co_filename)
            if path != Path(__file__):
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
        return self.key_id, self.wrapped

    def unwrap(self, key_id, payload, aad):
        if payload != b"w" * 48:
            raise KeyMismatch(reason="unwrap")
        return self.unwrapped


def _damaged(blob, index):
    data = bytearray(blob)
    data[index] ^= 1
    return bytes(data)


def _changed(target, **values):
    for name, value in values.items():
        setattr(target, name, value)
    return target


def _wrapping_key(kek, blob):
    """Derive the key that wraps the data key of this file."""
    core = fmt.Header.from_bytes(blob[:171]).core
    info = fmt.INFO_DEK_WRAP + sha256(fmt.L_CUSTODY + core.to_bytes()).digest()
    return bytes(envelope._derive(kek, core.salt, info, 32))


@pytest.fixture
def world(tmp_path, monkeypatch):
    """Files that all use the known DEK and salt, and one vault per custody mode."""
    draws = cycle([DEK, SALT])
    monkeypatch.setattr("aegis.vault.urandom", lambda size: next(draws))
    monkeypatch.setenv("GOOD", TEXT)
    monkeypatch.setenv("CUT", TEXT[:-2])
    monkeypatch.setenv("ACCENT", TEXT + "\u00e9")
    (tmp_path / "good").write_text(TEXT)
    (tmp_path / "extra").write_text(TEXT + "xx")
    (tmp_path / "long").write_bytes(OLD + b"x")
    kms = Kms()
    local = Vault(key=BytesKey(OLD))
    caller = Vault(key=CallerHeld())
    external = Vault(key=kms)
    data = bytes(100_000)
    held = BytesIO()
    caller.seal(BytesIO(data), held, context=CONTEXT)
    sealed = local.seal_bytes(data, context=CONTEXT)
    return SimpleNamespace(
        secrets=[*SECRETS, _wrapping_key(OLD, sealed), _wrapping_key(NEW, sealed)],
        path=tmp_path,
        data=data,
        kms=kms,
        local=local,
        caller=caller,
        external=external,
        both=Vault(key=BytesKey(NEW, previous=[OLD])),
        file=sealed,
        held=held.getvalue(),
        remote=external.seal_bytes(data, context=CONTEXT),
    )


def _rotate_damaged(world):
    path = world.path / "file"
    path.write_bytes(_damaged(world.file, 130))
    world.both.rotate(path)


def _rotate(world):
    path = world.path / "file"
    path.write_bytes(world.file)
    world.both.rotate(path)


def _seal_remote(world, wrapped):
    world.kms.wrapped = wrapped
    world.external.seal_bytes(world.data, context=CONTEXT)


def _rotate_remote(world, on_disk):
    """Resolve a journal first, then fail while wrapping under the next key."""
    path = world.path / "file"
    path.write_bytes(on_disk)
    journal = world.path / "file.aegis-rotate"
    journal.write_bytes(rotate._journal_bytes(world.remote[105:183]))
    _changed(world.kms, key_id=b"n" * 16, wrapped=None)
    world.external.rotate(path)


def _rewrap_remote(world, wrapped):
    _changed(world.kms, key_id=b"n" * 16, wrapped=wrapped)
    world.external.rewrap(BytesIO(world.remote), BytesIO())


def _finished(world, use, source=BytesIO):
    """Use a caller-held reader that already gave out the whole container."""
    reader = world.caller.sealed(source(world.data), context=CONTEXT)
    reader.read()
    assert reader.receipt is not None
    use(reader)


class _FailingClose(BytesIO):
    def close(self):
        super().close()
        raise OSError("close")


def _failing_keys():
    yield OLD
    raise OSError("load")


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
    "previous keys that fail to load": (
        OSError,
        lambda w: BytesKey(NEW, previous=_failing_keys()),
    ),
    "raw key as a source": (ConfigurationError, lambda w: Vault(key=OLD)),
    "base64 text as a source": (ConfigurationError, lambda w: Vault(key=TEXT)),
    "raw key as a ring": (AttributeError, lambda w: BytesKey.from_sources(OLD)),
    "raw key as a previous ring": (
        AttributeError,
        lambda w: BytesKey.from_sources(BytesKey(NEW), [OLD]),
    ),
    "raw key in a list as a source": (ConfigurationError, lambda w: Vault(key=[OLD])),
    "raw key in a tuple as a source": (ConfigurationError, lambda w: Vault(key=(OLD,))),
    "raw key in a dict as a source": (
        ConfigurationError,
        lambda w: Vault(key={"primary": OLD}),
    ),
    "raw key instead of previous rings": (
        AttributeError,
        lambda w: BytesKey.from_sources(BytesKey(NEW), previous=OLD),
    ),
    "raw key in a list as a ring": (
        AttributeError,
        lambda w: BytesKey.from_sources([OLD]),
    ),
    "raw key in a list as a key": (ConfigurationError, lambda w: BytesKey([OLD])),
    "EnvKey, value in a list": (ConfigurationError, lambda w: EnvKey([TEXT])),
    "FileKey, value in a list": (ConfigurationError, lambda w: FileKey([TEXT])),
    "EnvKey, value as a name": (ConfigurationError, lambda w: EnvKey(TEXT)),
    "EnvKey, value as a previous name": (
        ConfigurationError,
        lambda w: EnvKey("GOOD", [TEXT]),
    ),
    "EnvKey, raw key": (ConfigurationError, lambda w: EnvKey(OLD)),
    "EnvKey, value with a null character": (
        ConfigurationError,
        lambda w: EnvKey(TEXT + "\0"),
    ),
    "EnvKey, value that has no encoding": (
        ConfigurationError,
        lambda w: EnvKey(TEXT + "\ud800"),
    ),
    "FileKey, value as a path": (ConfigurationError, lambda w: FileKey(TEXT)),
    "FileKey, value as a previous path": (
        ConfigurationError,
        lambda w: FileKey(w.path / "good", [TEXT]),
    ),
    "FileKey, raw key": (ConfigurationError, lambda w: FileKey(OLD)),
    "FileKey, value with a null character": (
        ConfigurationError,
        lambda w: FileKey(TEXT + "\0"),
    ),
    "FileKey, value that has no encoding": (
        ConfigurationError,
        lambda w: FileKey(TEXT + "\ud800"),
    ),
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
    "unsealed, a buffer that held a key": (
        # RawIOBase.read passes a buffer that is not cleared: it can hold a freed key.
        UnsealFailed,
        lambda w: w.local.unsealed(
            BytesIO(_damaged(w.file, 200)), context=CONTEXT
        ).readinto(bytearray(OLD * 2)),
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
    "sealed, caller key, source fails": (
        OSError,
        lambda w: w.caller.sealed(BrokenSource(w.data, 65_536), context=CONTEXT).read(),
    ),
    "sealed, caller key, read after close": (
        ValueError,
        lambda w: _finished(w, lambda reader: (reader.close(), reader.read())),
    ),
    "sealed, caller key, wrong size after the end": (
        ValueError,
        lambda w: _finished(w, lambda reader: reader.chunks(0)),
    ),
    "sealed, caller key, source does not close": (
        OSError,
        lambda w: _finished(w, lambda reader: reader.close(), _FailingClose),
    ),
    "rotate, damaged record": (KeyMismatch, _rotate_damaged),
    "rewrap, damaged record": (
        KeyMismatch,
        lambda w: w.both.rewrap(BytesIO(_damaged(w.file, 130)), BytesIO()),
    ),
    "rewrap, provider fails after the check": (
        OSError,
        lambda w: _rewrap_remote(w, None),
    ),
    "rewrap, new record does not open": (
        UsageError,
        lambda w: _rewrap_remote(w, b"x" * 48),
    ),
    "rotate, provider fails after the disk record opens": (
        OSError,
        lambda w: _rotate_remote(w, w.remote),
    ),
    "rotate, provider fails after the saved record opens": (
        OSError,
        lambda w: _rotate_remote(w, _damaged(w.remote, 130)),
    ),
    "provider down": (OSError, lambda w: _seal_remote(w, None)),
    "seal, new record does not open": (UsageError, lambda w: _seal_remote(w, b"x")),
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
    assert exposed(caught.value, world.secrets) == set()


def _fail_at(monkeypatch, step):
    """Fail one step of the schedule: 0 is the extraction, 1 to 4 the expansions."""
    real, steps = (envelope.HKDF, envelope.HKDFExpand), iter(range(5))

    class Extract:
        def __new__(cls, *args):
            return real[0](*args)  # the key that wraps the data key

        @staticmethod
        def extract(*args):
            if next(steps) == step:
                raise MemoryError
            return real[0].extract(*args)

    class Expand:
        def __init__(self, *args):
            self.args = args

        def derive(self, key):
            if next(steps) == step:
                raise MemoryError
            return real[1](*self.args).derive(key)

    monkeypatch.setattr(envelope, "HKDF", Extract)
    monkeypatch.setattr(envelope, "HKDFExpand", Expand)


@pytest.mark.req("US-013.AC6")
@pytest.mark.parametrize(
    ("operation", "step"),
    [(name, step) for name in ("seal", "open") for step in range(5)]
    + [("rotate", 0), ("rotate", 1)],
)
def test_failed_derivation_hides_keys(world, monkeypatch, operation, step):
    calls = {
        "seal": lambda: world.local.seal_bytes(world.data, context=CONTEXT),
        "open": lambda: _open(world, world.file),
        "rotate": lambda: _rotate(world),
    }
    _fail_at(monkeypatch, step)
    with pytest.raises(MemoryError) as caught:
        calls[operation]()
    assert exposed(caught.value, world.secrets) == set()


class _HiddenBytes(bytes):
    def __repr__(self):
        return "<redacted>"

    __str__ = __repr__


class _HiddenText(str):
    def __repr__(self):
        return "<redacted>"

    __str__ = __repr__


def _holder(key):
    """An object of the package that keeps a key where anyone can read it."""
    kind = type("Holder", (), {"__slots__": ("value",), "__module__": "aegis.planted"})
    holder = kind()
    holder.value = key
    return holder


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
        lambda key: key[:16],
        lambda key: key.hex(),
        base64.b64encode,
        list,
        lambda key: [(key,)],
        lambda key: {"k": key},
        lambda key: envelope.FileKeys(key, b"", b"", b""),
        _HiddenBytes,
        lambda key: _HiddenText(base64.b64encode(key).decode()),
        _holder,
    ],
    ids=[
        "bytes",
        "joined",
        "half",
        "hex",
        "base64",
        "integers",
        "nested",
        "mapping",
        "named tuple",
        "bytes that hide only their repr",
        "text that hides only its repr",
        "attribute",
    ],
)
def test_walker_finds_a_plain_key(shape, key):
    with pytest.raises(BufferError) as caught:
        _planted(_outer)(shape(key))
    # The first exception is hidden by "from None", but its frame still exists.
    assert exposed(caught.value) == {"planted._inner.key"}


@pytest.mark.req("US-013.AC6")
@pytest.mark.parametrize("place", ["message", "note"])
def test_walker_finds_a_key_in_an_exception(place):
    error = LookupError(TEXT if place == "message" else "")
    if place == "note":
        error.add_note(TEXT)
    with pytest.raises(LookupError) as caught:
        raise error
    assert exposed(caught.value) == {"LookupError"}


@pytest.mark.req("US-013.AC6")
def test_keys_leave_as_plain_bytes(world, monkeypatch):
    key_file = world.path / "key"
    key_file.write_bytes(DEK)
    given = []
    monkeypatch.setattr(
        world.kms,
        "wrap",
        lambda dek, aad: given.append(dek) or (b"k" * 16, world.kms.wrapped),
    )
    world.external.seal_bytes(b"", context=CONTEXT)
    receipt = world.caller.seal(BytesIO(), BytesIO(), context=CONTEXT)
    monkeypatch.setattr("aegis.vault.urandom", os.urandom)
    values = [*given, receipt.key, CallerHeld.read_key(key_file), Vault.generate_kek()]
    assert [type(value) for value in values] == [bytes] * 4
    assert values[:3] == [DEK] * 3
