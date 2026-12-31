"""Shared test configuration: the Hypothesis profiles `ci` and `nightly`."""

import os
from collections.abc import Mapping
from itertools import cycle

import pytest
from hypothesis import settings

# Not derandomized: every run explores new inputs (tests.md § 4.2). No deadline: shared
# runners are too noisy for a per-example time limit.
settings.register_profile("ci", derandomize=False, deadline=None)
settings.register_profile(
    "nightly", parent=settings.get_profile("ci"), max_examples=10_000
)


def load_hypothesis_profile(environ: Mapping[str, str]) -> None:
    # An unknown name raises InvalidArgument, so a typo cannot silently run the default.
    settings.load_profile(environ.get("HYPOTHESIS_PROFILE", "ci"))


load_hypothesis_profile(os.environ)

# A terminal can force colours. The programs that the tests start would then put colour
# codes into the text that the tests compare.
for _name in ("FORCE_COLOR", "MYPY_FORCE_COLOR", "CLICOLOR_FORCE"):
    os.environ.pop(_name, None)


@pytest.fixture(scope="session")
def fragmented_reader():
    """Build a forward-only source that records the amount actually consumed."""

    class Reader:
        def __init__(self, data, sizes):
            self.data = data
            self.sizes = cycle(sizes)
            self.position = 0
            self.calls = 0

        def read(self, size):
            assert size > 0
            self.calls += 1
            count = min(size, next(self.sizes))
            part = self.data[self.position : self.position + count]
            self.position += len(part)
            return part

    return Reader


@pytest.fixture(scope="session")
def partial_sink():
    class Sink:
        def __init__(self, size):
            self.size = size
            self.data = bytearray()
            self.writes = 0

        def write(self, data):
            # A writer that never finishes must fail here instead of hanging.
            self.writes += 1
            assert self.writes < 100_000, "wrote too often"
            accepted = data[: self.size]
            self.data.extend(accepted)
            return len(accepted)

    return Sink


@pytest.fixture
def filling_kms():
    """A provider whose payloads always have the full capacity."""
    from aegis import KeyMismatch

    class Provider:
        key_id = b"F" * 16

        def __init__(self, capacity):
            self.capacity = capacity
            self.records = {}

        def wrap(self, dek, aad):
            token = bytes([len(self.records) + 1]) * self.capacity
            self.records[token] = (self.key_id, aad, dek)
            return self.key_id, token

        def unwrap(self, key_id, payload, aad):
            wrapped_by, wrapped_for, dek = self.records.get(payload, (b"", b"", b""))
            if (wrapped_by, wrapped_for) != (key_id, aad):
                raise KeyMismatch(reason="unwrap")
            return dek

    return Provider


@pytest.fixture
def fake_kms():
    """An opaque, in-memory provider using only the public Aegis protocol."""
    from threading import Lock

    class Provider:
        key_id = b"P" * 16
        capacity = 64

        def __init__(self):
            self.records = {}
            self.lock = Lock()

        def wrap(self, dek, aad):
            with self.lock:
                token = (len(self.records) + 1).to_bytes(8, "big") + b"\0"
                self.records[token] = (self.key_id, aad, dek)
            return self.key_id, token

        def unwrap(self, key_id, payload, aad):
            from aegis import KeyMismatch, UnknownKek

            with self.lock:
                if key_id != self.key_id:
                    raise UnknownKek(
                        file_key_id=key_id,
                        available_key_ids=(self.key_id,),
                        file_custody=2,
                    )
                item = self.records.get(payload)
                if item is None or item[:2] != (key_id, aad):
                    raise KeyMismatch(reason="unwrap")
                return item[2]

    return Provider()


@pytest.fixture
def custody_source(fake_kms):
    import aegis

    return {
        "caller": aegis.CallerHeld(),
        "local": aegis.BytesKey(bytes(range(32))),
        "external": fake_kms,
    }


@pytest.fixture
def rotating_kms(fake_kms):
    """A primary and a previous key, each with its own token namespace."""
    import aegis

    current = type(fake_kms)()
    current.key_id = b"C" * 16

    class Ring:
        key_id = current.key_id
        capacity = current.capacity

        def __init__(self):
            self.opened = []

        def wrap(self, dek, aad):
            return current.wrap(dek, aad)

        def unwrap(self, key_id, payload, aad):
            self.opened.append((key_id, payload, aad))
            provider = fake_kms if key_id == fake_kms.key_id else current
            return provider.unwrap(key_id, payload, aad)

    return aegis.Vault(key=fake_kms), Ring(), aegis.Vault(key=current)
