"""Invoke only this installation of Aegis, with explicit key sources."""

import os
import subprocess
import sys
import sysconfig
from pathlib import Path

import pytest


@pytest.fixture
def run_cli(tmp_path):
    script = Path(sysconfig.get_path("scripts")) / (
        "aegis.exe" if os.name == "nt" else "aegis"
    )
    essentials = {"SYSTEMROOT", "PATH", "TEMP", "TMP", "TMPDIR", "LANG", "LC_ALL"}
    base = {k: v for k, v in os.environ.items() if k.upper() in essentials}

    def run(*args, data=b"", env=None, installed=False):
        prefix = [str(script)] if installed else [sys.executable, "-m", "aegis.cli"]
        return subprocess.run(  # noqa: S603 - current installation and test fixtures
            [*prefix, *args],
            input=data,
            env={**base, **(env or {})},
            cwd=tmp_path,
            capture_output=True,
            check=False,
            timeout=20,
        )

    return run
