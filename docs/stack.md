# Stack

Every dependency and tool, the version policy for each, and why it was chosen over the
alternatives. Floors are as of 2026-09-14, except where an ADR dates a later one. The versions
locked in `uv.lock` are those of **2026-10-19**, when M0 created it.

---

## 1. Principles

1. **One runtime dependency.** The core depends on `cryptography` and nothing else. A second
   one needs an ADR ([contributing.md § 2](contributing.md#2-before-you-open-a-pull-request)).
2. **Floors for runtime dependencies, a lockfile for development.** Users get security
   updates without a release from us; contributors and CI get byte-identical tool versions
   ([security.md § 9](security.md#9-supply-chain)).
3. **Pure Python.** No native code of our own. Speed comes from OpenSSL through
   `cryptography` ([performance.md](performance.md)).
4. **The standard library first.** A stdlib module beats a dependency, even a small one.
5. **CI runs what contributors run.** The same `uv` commands, locally and in CI.
6. **Users never need our tooling.** `pip install aegis-voynan` works without `uv`,
   Hatchling or anything else in this document except `cryptography`.

## 2. At a glance

| Layer | Choice | Version policy |
|---|---|---|
| Language | CPython | 3.12–3.15 ([ADR-0090](decisions.md#adr-0090-support-the-four-newest-versions-of-python)) |
| Cryptography | `cryptography` | `>=50.0`, no ceiling ([ADR-0069](decisions.md#adr-0069-raise-the-cryptography-floor-to-500)) |
| Build backend | Hatchling | pinned in `[build-system]` ([ADR-0022](decisions.md#adr-0022-hatchling-as-the-build-backend)) |
| Project and environment tool | `uv` | `required-version`, pinned in CI ([ADR-0024](decisions.md#adr-0024-uv-for-development-and-ci)) |
| Distribution | PyPI `aegis-voynan`, pure-Python wheel + sdist | [ADR-0018](decisions.md#adr-0018-distribute-as-aegis-voynan-import-as-aegis) |
| CLI extra | `click` | `>=8.1` ([ADR-0021](decisions.md#adr-0021-the-cli-is-built-on-click)) |
| Django | — | not a 1.0 dependency; the adapter is V2 ([ADR-0034](decisions.md#adr-0034-the-django-adapter-moves-to-v2)) |
| Lint + format | `ruff`, rules in § 6.3 | locked in `uv.lock` |
| Types | `mypy --strict` | locked |
| Supply-chain checks | `pip-audit` (dependencies), `zizmor` (workflows) | locked |
| Tests | `pytest`, `pytest-cov`, `hypothesis` | locked |
| Mutation testing | `mutmut` | locked |
| Benchmarks | `pytest-benchmark` | locked |
| Git hooks | `pre-commit` | locked |
| CI/CD | GitHub Actions, PyPI trusted publishing (OIDC) | actions pinned by commit SHA |
| Repository | [github.com/voynan/aegis](https://github.com/voynan/aegis) | — |

## 3. Runtime

### 3.1 Python

**Decision ([ADR-0090](decisions.md#adr-0090-support-the-four-newest-versions-of-python), accepted 2026-12-31):** each minor
release supports the four newest CPython versions that are final on its date — **3.12 to 3.15** for 1.0. The CI
matrix is the same, and `requires-python` excludes anything older.

| Version | Released | End of life |
|---|---|---|
| 3.11 | 2022-10 | 2027-10-31 — not supported |
| 3.12 | 2023-10 | 2028-10-31 |
| 3.13 | 2024-10 | 2029-10-31 |
| 3.14 | 2025-10 | 2030-10-31 |
| 3.15 | 2026-10 | 2031-10-31 |

- Every supported version still receives security fixes.
- The system Python of Debian 12 is 3.11. There, install a newer Python first, for example with `uv python install`.
- `requires-python` has no upper limit, so `pip` also installs Aegis on versions that came after a release. They are
  not tested until a release lists them.

CI installs interpreters with `uv python install`, so the matrix does not depend on what a
runner image ships. Free-threaded builds (`3.13t` to `3.15t`) are not in the 1.0 matrix.

### 3.2 `cryptography`

Used for exactly two primitives, and nothing else:

| Import | For |
|---|---|
| `cryptography.hazmat.primitives.ciphers.aead.AESGCM` | chunk encryption, local DEK wrap |
| `cryptography.hazmat.primitives.kdf.hkdf.HKDF`, `HKDFExpand` | the per-file key schedule (body key, nonce prefix, commitment, context tag) and the wrap key |

`AESGCM.encrypt_into` and `decrypt_into` stay unused although the floor has them. A reused
output buffer could change under a destination that keeps a reference to it. At the floor a
failed `decrypt_into` also leaves the unauthenticated plaintext in the buffer (51.0.0 and later
clear it). The key schedule calls `HKDF.extract` once per file and `HKDFExpand` for each output
([ADR-0092](decisions.md#adr-0092-extract-once-per-file)).

- **Floor `>=50.0`** (2026-07). It is the first release that frees the GIL during AES-GCM, which
  the [thread pool advice](architecture.md#8-concurrency) needs
  ([ADR-0069](decisions.md#adr-0069-raise-the-cryptography-floor-to-500)). `cryptography`
  maintains only its latest release, so a floor is a courtesy to applications that pin, not a
  support branch.
- **Platforms.** One `abi3` wheel per platform covers every Python in the matrix. `cryptography`
  49.0.0 removed support for Intel Macs and 32-bit Windows, wheels included. `pip` falls back to
  a source build there, which needs Rust and OpenSSL and which upstream no longer supports.
- **Both ends are tested.** CI runs the locked (latest) resolution and a
  floor job that installs exactly the published floors with `uv pip install --resolution
  lowest-direct` ([ADR-0040](decisions.md#adr-0040-the-floor-job-installs-the-published-floors-not-the-lock))
  ([tests.md § 9](tests.md#9-ci)). A floor that is not tested is a guess.
- **Raised** in a minor Aegis release when `cryptography`, or the OpenSSL its wheels bundle,
  fixes something that affects AES-GCM, HKDF or SHA-256.
- **The floor is not a recommendation.** 50.0.0 bundles OpenSSL 4.0.1, and later releases ship
  newer security fixes. An application that pins should pin the latest version.
- **Never a ceiling.**
- Its wheels bundle OpenSSL, which provides the AES hardware acceleration the performance
  objectives assume ([performance.md § 4](performance.md#4-reference-hardware)).

### 3.3 Standard library

| Module | Used for |
|---|---|
| `hashlib` | SHA-256 for `kek_id`, the AAD hashes, the custody AAD and the rotation journal's checksum |
| `hmac` | `compare_digest` for the key commitment |
| `os` | `urandom` for the DEK, salt and generated KEK in `vault.py`, `replace` and `fsync` for authenticated output, `pwrite` and `fsync` for rotation, exclusive CLI output creation |
| `fcntl` | `F_FULLFSYNC` on macOS, in `disk.py` ([ADR-0077](decisions.md#adr-0077-keep-recovery-evidence-and-sync-to-the-medium)) |
| `os`, `stat` | CLI file identity and [non-following metadata](https://docs.python.org/3.11/library/os.html#os.lstat), including [Windows junction tags](https://docs.python.org/3.11/library/stat.html#stat.IO_REPARSE_TAG_MOUNT_POINT) |
| `binascii`, `base64` | strict KEK decoding with `binascii`, whose functions have no Python frame that could show a key ([ADR-0015](decisions.md#adr-0015-keks-in-environment-variables-are-base64), [ADR-0080](decisions.md#adr-0080-keep-keys-in-objects-that-hold-no-readable-bytes)). `base64` writes the key of `aegis keygen` |
| `io`, `tempfile` | stream handling and the readers; the temporary file of `unseal_to_path`, in the destination directory. `tempfile` loads with the first call ([ADR-0087](decisions.md#adr-0087-load-only-the-modules-that-an-import-needs)) |
| `dataclasses` | frozen `Header`, `Receipt`, `FileInfo`, `RotationResult` |
| `typing` | `Protocol` for `KeySource` |
| `importlib.metadata` | `aegis.__version__`, resolved lazily so it costs nothing at import |

**Platform note.** `os.pwrite` does not exist on Windows; rotation falls back to one `seek` and
one `write`, then the sync of `disk.py`
([ADR-0035](decisions.md#adr-0035-rotation-write-path-torn-write-journal-public-calls-recursive-runs)).

## 4. Optional extras

### 4.1 `[cli]` — `click`

- **Why `click`.** It has no runtime dependencies of its own. `typer` adds `rich`,
  `shellingham` and `annotated-doc`. The CLI is five commands with a fixed exit-code
  contract ([architecture.md § 12](architecture.md#12-the-cli)) and binary standard streams.
  Use [`click.open_file`](https://click.palletsprojects.com/en/stable/api/#click.open_file)
  with `-` and `rb` or `wb` to borrow those streams. It supports the 8.1
  floor and avoids [`get_binary_stream`, deprecated in 8.5](https://click.palletsprojects.com/en/stable/api/#click.get_binary_stream).
- **Process status.** The adapter invokes the Click group directly. It
  [handles failed standard stream flushes](https://docs.python.org/3.11/library/signal.html#note-on-sigpipe)
  before interpreter shutdown. A broken data pipe returns [exit 6](decisions.md#adr-0060-report-operational-io-failures-with-exit-code-6).
  Failure to write a diagnostic preserves the original status.
- **Entry point:** `[project.scripts] aegis = "aegis.cli.__main__:main"`, plus
  `python -m aegis.cli`.
- **Isolation:** `import aegis` never imports `click` (a test checks `sys.modules`).

### 4.2 Django — not in 1.0

The `[django]` extra and `pytest-django` arrive with the adapter in V2
([ADR-0034](decisions.md#adr-0034-the-django-adapter-moves-to-v2)). The plan records the
version policy to start from: floor at the LTS current on the adapter's release date (5.2 LTS
today, end of life 2028-04), tested against that LTS on the lowest supported Python and the
latest release on the newest ([dev/v2-django.md](dev/v2-django.md)).

## 5. Packaging

- **`pyproject.toml` only** (PEP 621). No `setup.py`, no `setup.cfg`.
- **Hatchling** builds the artifacts, invoked by `uv build`. It is maintained by the PyPA,
  needs one line of configuration for this layout, and keeps the build independent of `uv`:
  `python -m build` produces the same wheel.
- **The distribution name differs from the package directory**, so Hatchling cannot
  auto-discover it. The wheel target names it explicitly.
- **Development dependencies are a dependency group (PEP 735), not an extra.** An extra is
  part of the published metadata: `pip install "aegis-voynan[dev]"` would install our
  linters into a user's environment. A group never leaves the repository.
- **Wheel** `py3-none-any`. **sdist** includes `tests/vectors/`, so downstream packagers can
  run the frozen vectors, and `tools/` and `benchmarks/`, which the unit tests load. Its contents are an
  allowlist (`only-include`), so files elsewhere in the repository stay out. Hatchling reads only the
  root `.gitignore`, so a local build also packs untracked files inside the listed folders. Releases
  are built from a clean checkout.
- **`uv.lock` is committed.** It governs development and CI only; it is not published and
  does not constrain users.

```toml
[build-system]
requires = ["hatchling==1.33.0"]
build-backend = "hatchling.build"

[project]
name = "aegis-voynan"
version = "1.0.0"
description = "A simple, secure and streaming-friendly file encryption library built on modern cryptography."
readme = "README.md"                 # the PyPI page
requires-python = ">=3.12"          # ADR-0090
license = "MIT"
authors = [{ name = "Kaio Vinícios" }]
keywords = ["encryption", "aes-gcm", "envelope-encryption", "streaming", "kms"]
classifiers = [ … ]                  # Production/Stable; Python 3.12–3.15; Security :: Cryptography; Typed
                                     # no license classifier: `license` is an SPDX expression (PEP 639)
dependencies = ["cryptography>=50.0"]

[project.optional-dependencies]      # published: what users can ask for
cli = ["click>=8.1"]                 # [django] arrives with the V2 adapter (ADR-0034)

[dependency-groups]                  # not published: exact versions live in uv.lock
test = ["pytest>=9.1.1", "hypothesis>=6.168.0", "mypy>=2.3.1"]   # what the suite runs (ADR-0040)
dev = [
  { include-group = "test" },
  "ruff>=0.16.7", "pytest-cov>=7.1.0", "pytest-benchmark>=5.3.0",
  "mutmut>=3.8.0", "pre-commit>=4.6.2",
  "pip-audit>=2.9", "zizmor>=1.0",
]

[project.urls]                       # Homepage, Documentation, Changelog, Issues, Security

[project.scripts]
aegis = "aegis.cli.__main__:main"

[tool.hatch.build.targets.wheel]
packages = ["src/aegis"]             # installed as `aegis` (ADR-0025)

[tool.hatch.build.targets.sdist]     # an allowlist, but it packs untracked files in these folders
only-include = ["src", "tests", "benchmarks", "tools", "docs", "LICENSE", "README.md", "CHANGELOG.md", "SECURITY.md", "pyproject.toml"]

[tool.uv]
required-version = ">=0.12"
```

Tool configuration (`[tool.ruff]`, `[tool.mypy]`, `[tool.pytest]`, `[tool.coverage]`) lives
in the same file: § 6.3.

## 6. Development tooling

### 6.1 `uv`

| Task | Command |
|---|---|
| Create the environment with every extra and the `dev` group | `uv sync --all-extras` |
| Run anything in it | `uv run pytest`, `uv run mypy` |
| Test another Python | `uv sync --all-extras --python 3.13` |
| Test the dependency floors | `uv venv && uv pip install --resolution lowest-direct -e ".[cli]" --group test` ([ADR-0040](decisions.md#adr-0040-the-floor-job-installs-the-published-floors-not-the-lock)) |
| Update one tool | `uv lock --upgrade-package ruff` |
| Build the wheel and sdist | `uv build` |

**What `uv` changes, and what it does not:**

| Changes | Does not change |
|---|---|
| Contributor setup: one command instead of `venv` + `pip` | How users install Aegis |
| Dev tools: exact versions in `uv.lock` instead of `==` pins | The runtime policy: floors, no ceilings |
| `[dev]` extra → `dev` dependency group | The build backend (Hatchling) |
| CI installs Python with `uv python install` | The publishing path (trusted publishing, attestations) |
| The floor job becomes `--resolution lowest-direct`, through `uv pip` ([ADR-0040](decisions.md#adr-0040-the-floor-job-installs-the-published-floors-not-the-lock)) | The test matrix itself |

**`pip` still works** for contributors who prefer it. pip 25.1+ reads dependency groups:
`pip install -e ".[cli]" --group dev`. Without the lockfile you get the latest
compatible tools instead of the locked ones, so CI remains the reference.

### 6.2 Tools

| Tool | Locked at (2026-10-19) | Used for |
|---|---|---|
| `uv` | 0.13.2 in CI (`setup-uv`); `required-version >= 0.12` | environments, lockfile, Python installs, `uv build` |
| `ruff` | 0.17.1 | lint and format — no style debate ([contributing.md § 5](contributing.md#5-code-style)) |
| `mypy` | 2.4.0 | `--strict` on `src/aegis/` |
| `pytest` | 9.1.1 | the suite |
| `pytest-cov` | 7.1.0 | per-file coverage gates ([tests.md § 8](tests.md#8-coverage)) |
| `hypothesis` | 6.170.4 | round-trip and adversarial properties |
| `pytest-benchmark` | 5.3.0 | the benchmark suite ([performance.md](performance.md)) |
| `mutmut` | 3.8.0 | mutation testing of `stream.py`, `envelope.py`, `format.py`, `context.py` |
| `pre-commit` | 4.7.0 | local hooks: `ruff check`, `ruff format`, `uv lock --check` |
| `pip-audit` | 2.10.1 | known vulnerabilities in the locked dependency tree |
| `zizmor` | 1.31.1 | security lint of `.github/workflows/` (injection, unpinned actions, token scope) |

The M3 lock uses `pytest` 9.1.1 with `pytest-benchmark` 5.3.0. The plugin
accesses `_nodeid` in its benchmark fixture, which fails with `pytest` 9.2.0.
Exercise `uv run pytest benchmarks --benchmark-only` when updating the pair.

The vendored documentation checker declares PyYAML and jsonschema in its script
metadata. Contributors run it in an isolated environment with `uv run --script`.
See the [trace-check guide](testing/trace-check.md) for the command and matrix.

- **Updates:** Dependabot opens PRs for `uv.lock` and for GitHub Actions.
  For a transitive development dependency, target each affected package.
  For example, `uv lock --upgrade-package filelock --upgrade-package virtualenv`
  updates two dependencies of `pre-commit`. Review the lock diff and repeat the
  [Nightly audit](../.github/workflows/nightly.yml) across all groups.
- `mypy` runs in CI, not in `pre-commit`, to keep commits fast.
- **The `pre-commit` hooks are `repo: local`** and run `uv run ruff …`, so the hook uses the
  `ruff` in `uv.lock`. A `ruff-pre-commit` mirror would carry its own `rev:` and drift from
  what CI runs (§ 1, principle 5).

### 6.3 Tool configuration

Everything lives in `pyproject.toml`; there are no `ruff.toml`, `mypy.ini`, `pytest.ini` or
`.coveragerc` files.

#### `ruff`

`target-version` is not set: `ruff` reads it from `requires-python`, so `UP` rewrites code to
the floor's syntax and moves with it. `UP047` is ignored in 1.0: it asks for the generic syntax of 3.12 in four
functions, one of them in `keys.py`, and reviewed code keeps its form. The line length is the default
(88), because the default is the choice nobody argues about.

```toml
[tool.ruff]
extend-exclude = ["tools/trace-check"]  # keep the vendored upstream files reproducible

[tool.ruff.format]
docstring-code-format = true           # examples in docstrings are formatted too
exclude = ["*.md"]                     # docs' code blocks are aligned by hand, for reading

[tool.ruff.lint]
select = [
  "E", "W", "F",   # pycodestyle, pyflakes
  "I",             # import order
  "UP",            # modern syntax for the requires-python floor
  "B",             # bugbear: likely bugs
  "BLE",           # blind except                      — contributing.md § 3, rule 3
  "S",             # bandit: `random`, `pickle`, `assert`, hardcoded secrets
  "T20",           # no `print` in the library
  "TID",           # banned APIs, below                — contributing.md § 3, rules 6-7
  "D",             # docstrings on the public API      — contributing.md § 5
  "C90",           # complexity ceiling                — "stream.py stays small"
  "N", "C4", "SIM", "PIE", "RET", "PERF", "PT", "PGH", "RUF",
]
ignore = [
  "W191", "D206", "D300",               # conflict with `ruff format`
  "D105", "D107",                       # dunder methods and __init__: the class docstring covers them
  "UP047",                              # the generic syntax of 3.12: reviewed code keeps its form in 1.0
]

[tool.ruff.lint.pydocstyle]
convention = "google"                   # `Raises:` names the exception the caller should expect

[tool.ruff.lint.mccabe]
max-complexity = 10

[tool.ruff.lint.flake8-tidy-imports.banned-api]
"os.urandom".msg = "Randomness enters only in vault.py (architecture.md § 4, ADR-0026)."
"os.environ".msg = "The environment is read only in keys.py (architecture.md § 4)."
"os.getenv".msg  = "The environment is read only in keys.py (architecture.md § 4)."
"click".msg      = "`import aegis` must never import click (ADR-0021). Only aegis.cli may."

[tool.ruff.lint.per-file-ignores]
"src/aegis/keys.py"   = ["TID251"]      # the edges: the environment
"src/aegis/vault.py"  = ["TID251"]      # the edges: randomness
"src/aegis/cli/**"    = ["TID251"]
"tests/**"            = ["S101", "D", "TID251"]
"benchmarks/**"       = ["S101"]
"tools/**"            = ["T20"]         # scripts print their verdicts
```

- **Why these rule groups.** Each one either enforces a rule in
  [contributing.md](contributing.md) mechanically (`BLE`, `TID`, `D`, `C90`), catches a class
  of bug a crypto library cannot afford (`B`, `S`, `PGH`: no blanket `# type: ignore` or
  `# noqa`), or keeps the code modern and short (`UP`, `C4`, `SIM`, `RET`, `PERF`).
- **Deliberately not selected.** `ANN` (duplicates `mypy --strict`), `PTH` (would rewrite
  `os.replace` and `os.fsync`, which `unseal_to_path` needs as they are), `ERA` (flags the
  nonce-construction comments in `stream.py` as commented-out code), `PL` and `FBT` (noise
  without a matching project rule), `preview` rules (they change between `ruff` releases).
- **The banned-API list is a fast first line, not the proof.** The `sys.modules` test for
  `click` and the purity tests in [tests.md](tests.md) stay; `ruff` makes the same mistake
  fail in the editor instead of in CI.
- **Suppressions** carry the rule code and a reason: `# noqa: S311 — test-only shuffle`.
  `RUF100` fails on a `noqa` that no longer suppresses anything.

#### `mypy`

```toml
[tool.mypy]
files = ["src/aegis"]
strict = true
warn_unreachable = true
enable_error_code = ["ignore-without-code", "redundant-expr", "truthy-bool", "possibly-undefined"]
```

`truthy-bool` matters here: `if key:` on an object that is always truthy is exactly the kind
of check that silently passes on a missing KEK.

#### `pytest`

```toml
[tool.pytest.ini_options]
testpaths = ["tests"]
python_files = ["test_*.py", "*_test.py", "bench_*.py"]
addopts = ["--import-mode=importlib", "--strict-markers", "--strict-config", "-ra"]
xfail_strict = true
filterwarnings = ["error"]              # a deprecation in `cryptography` fails the suite, not a user
markers = [
  "slow: the 512 MB memory invariants (tests.md)",
  "req(*ids): acceptance criteria or requirements verified by this test",
]
```

#### `coverage`

```toml
[tool.coverage.run]
branch = true
source_pkgs = ["aegis"]                 # the package, wherever it is installed from
relative_files = true                   # data files from every matrix cell combine

[tool.coverage.paths]
source = ["src/aegis", "*/site-packages/aegis", "*\\site-packages\\aegis"]

[tool.coverage.report]
show_missing = true
skip_covered = true
exclude_also = ["if TYPE_CHECKING:", "^\\s*\\.\\.\\.$"]   # Protocol bodies
```

`coverage`'s `fail_under` is one number for the whole report, and `--include` with several
files averages them. The per-file gates of [tests.md § 8](tests.md#8-coverage) are therefore
applied by `tools/coverage_gates.py`: a stdlib-only script that reads `coverage json` and
checks each file against its threshold. CI runs it after the suite.

Coverage is measured on every matrix cell and combined before the gates run, because some
branches exist on one platform only: the `seek` + `write` fallback on Windows, the directory
`fsync` on POSIX. `relative_files` and `[tool.coverage.paths]` are what let the cells' data
files combine.

## 7. CI/CD

GitHub Actions, four workflows. Every job that runs Python starts with `astral-sh/setup-uv`
pinned to one `uv` version, then `uv sync --locked`, which fails if `uv.lock` is stale. The
floor job is the one exception: it installs the published floors without the lock ([ADR-0040](decisions.md#adr-0040-the-floor-job-installs-the-published-floors-not-the-lock)).

| Workflow | Trigger | Runs |
|---|---|---|
| `ci.yml` | every PR and push to `main` | `ruff check --output-format=github`, `ruff format --check`, `mypy`, `zizmor`, the full suite on the matrix, the floor job (`uv pip install --resolution lowest-direct`, [ADR-0040](decisions.md#adr-0040-the-floor-job-installs-the-published-floors-not-the-lock)), per-file coverage gates, a guard that fails if `tests/vectors/` changed |
| `nightly.yml` | daily, manual | high-`max_examples` Hypothesis, [mutation testing](tests.md#8-coverage) for context, format, envelope and stream, `pip-audit` on the locked tree |
| `bench.yml` | weekly, release tags, manual | [Seven measurements](testing/trace-check.md#m8-benchmarks) on both [reference runners](performance.md#4-reference-hardware). Each artifact pairs `bench.json` with the revision, lock ID, runtime and CPU details in `runner.txt`. |
| `release.yml` | `v*` tag | tag check (annotated, signature verified by GitHub, equal to `v` + the `pyproject.toml` version, on a commit of `main` whose own `ci-ok` passed) and `pip-audit` over the whole lock → `uv build`, and a check that the wheel holds only `aegis/` and its metadata → frozen vectors against the built wheel (from M4) → publish through trusted publishing, with attestations, behind the `pypi` environment's reviewer → `verify-published` on every cell of the matrix: the wheel on PyPI equals the built one byte by byte, installs with `pip` in an empty environment, replays the frozen vectors, and seals and opens a file |

- Matrix: [tests.md § 9](tests.md#9-ci).
- Third-party actions are pinned by **commit SHA**, not by tag. Dependabot moves the SHAs and
  `uv.lock`, each a week after a release (`cooldown`); security updates are not delayed.
- The `uv` version is an input of `setup-uv`, which Dependabot does not update. It is the same
  in every workflow and is bumped by hand, in one PR for all four.
- `ci-ok` depends on every other `ci.yml` job and fails unless all of them succeeded. It is the
  only status check the `main` ruleset requires, so the matrix can change without touching
  the ruleset.
- The `tests/vectors/` guard fails on any change there except an addition, renames included
  (`git diff --no-renames --diff-filter=a`). The guard covers the frozen
  references of versions 1 and 2 and their generators.
- No long-lived PyPI token exists. Publishing goes through `pypa/gh-action-pypi-publish` over
  OIDC, which also produces the PEP 740 attestations. It is kept rather than `uv publish`
  for that reason.

## 8. Deliberately not in the stack

| Not used | Why |
|---|---|
| `typer` | Three extra runtime packages for five commands (§ 4.1). |
| Poetry, PDM | `uv` covers environments, locking and Python installs on standard PEP 621 / PEP 735 metadata. |
| `uv_build` backend | Hatchling is independent of the workflow tool, so the build does not change if `uv` is ever replaced. |
| `tox` / `nox` | The matrix is a CI concern; `uv sync --python` covers local runs. |
| Rust, C, Cython extensions | Pure-Python promise; the hot path is already native inside OpenSSL. |
| PyNaCl, `pyrage`, Tink | [ADR-0001](decisions.md#adr-0001-build-the-cryptographic-core-on-cryptography-using-stream). |
| `anyio` / asyncio wrappers | [ADR-0007](decisions.md#adr-0007-no-async-api-in-10). |
| `pydantic`, `attrs` | `dataclasses` covers a handful of frozen records. |
| Django, `pytest-django` (in 1.0) | The adapter is V2 ([ADR-0034](decisions.md#adr-0034-the-django-adapter-moves-to-v2)). |
| `rich`, `colorama` | Plain CLI output; nothing to colour. |
| `black`, `isort`, `flake8`, `bandit`, `pyupgrade` | `ruff` implements all five (`ruff format`, `I`, `E`/`F`, `S`, `UP`) in one locked tool. |
| `pyright` | One type checker. Two would disagree on edge cases and double the suppressions. |

## 9. Open items

- **ADR-0021** (`click`), **ADR-0022** (Hatchling) and **ADR-0023** (Python):
  accepted on 2026-10-18. ADR-0090 replaced ADR-0023 on 2026-12-31.
- **Q8** and **Q9** (rotation on Windows, torn writes) are decided by
  [ADR-0035](decisions.md#adr-0035-rotation-write-path-torn-write-journal-public-calls-recursive-runs);
  **Q17** (`.hypothesis/` is ignored) and **Q18** (a `0.0.0` placeholder reserves the name) by
  [ADR-0037](decisions.md#adr-0037-smaller-resolutions). Nothing blocks M0.
- A documentation site (MkDocs, Sphinx) is not chosen. The docs stay Markdown in the
  repository until after 1.0.
