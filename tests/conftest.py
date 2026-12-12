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

        def write(self, data):
            accepted = data[: self.size]
            self.data.extend(accepted)
            return len(accepted)

    return Sink
