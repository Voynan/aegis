# Aegis 1.0 — TODO

Working checklist for shipping 1.0, compiled from [`docs/`](../README.md)
on 2026-09-14 and reconciled with the checkout on 2026-12-26. See the
[diagrams](../diagrams.md) and [development rules](../../.claude/rules/).

**Not normative.** When this file and a document disagree, the document wins and this file gets
fixed. It is committed, like [v2-django.md](v2-django.md) beside it; `docs/dev/notes.md`,
`docs/dev/diary/` and `docs/dev/superpowers/` (the milestone specs and plans, ADR-0039) are
git-ignored.

**Legend** — 🔒 must hold before the M4 format freeze · 👤 an action for a person, not code

---

## 1. Next actions

- [ ] 👤 Two senior engineers validate [1.0.0](https://pypi.org/project/aegis-voynan/1.0.0/). Corrections ship as 1.0.x. M0–M6, M8 and
  [M9](#m9--10) are complete. M7 belongs to V2.
- [x] The type checks in `tests/unit/test_package.py` and `tests/unit/test_keys.py` share `.mypy_cache` with `uv run mypy`, and mypy 2.4.1
  could stop with `database is locked` when both ran at once. mypy 2.5.0 uses another cache in that case
  ([PR #50](https://github.com/Voynan/aegis/pull/50)), so the tests stay as they are — 2026-12-31.

### Completed prerequisites

- [x] Commit the pending documentation work — `f3e682a`, 2026-09-14.
- [x] Commit the documentation work of 2026-09-21 and 22 — `be7ba4d`, `fdb2b9b`, `c582ee9`.
- [x] Commit the work of 2026-10-18, one concern per commit: the project's Claude setup
  (`git-commit` skill, rules, `diary` skill, superpowers), the design review (ADR-0026–0037), the
  diagrams, this checklist, and the spec-and-plan workflow in the documents.
- [x] 👤 **Q19 format outreach:** the maintainer reported that public posts had received no
      replies as of 2026-12-12. Further requests are deferred indefinitely.
      An independent AI agent reviewed the draft format at `fcf4f57`. [ADR-0044](../decisions.md#adr-0044-defer-further-public-format-review-requests)
- [x] 👤 **Q18 — reserve `aegis-voynan`:** `0.0.0` published by `release.yml` from the signed
      tag `v0.0.0`, with attestations — 2026-10-26 (run 40366801472).
- [x] Start M0 with its spec and plan — spec and plan M0-1 approved, 2026-10-19.
- [x] M0 closed — 2026-10-28: plans M0-1, M0-2 and M0-3 executed; CI green on every cell
      ([run 40772185921](https://github.com/Voynan/aegis/actions/runs/40772185921)).

## 2. Status

| Milestone | State | Blocked by |
|---|---|---|
| M0 — Scaffolding | **done** — 2026-10-28 | — |
| M1 — `errors`, `format`, `context` | **done** — 2026-12-11 | — |
| M2 — `envelope`, `stream` | **done** — 2026-12-24 | — |
| M3 — `keys`, `vault`, `readers`, `info` | **done** — 2026-12-24 | — |
| M4 — Freeze 🔒 | **done** — 2026-12-24 | — |
| M5 — `rotate` | **done** — 2026-12-20 | — |
| M6 — CLI | **done** — 2026-12-21 | — |
| M7 — Django adapter | **moved to V2** (ADR-0034, [v2-django.md](v2-django.md)) | — |
| M8 — Docs and public review | **done** 2026-12-31 | [Evidence](#m8--documentation-and-public-review) |
| M9 — 1.0 | **done** 2026-12-31 | [Evidence](#m9--10) |

## 3. Decisions

Every question Q1–Q46 is decided or moved to V2 ([architecture.md § 16](../architecture.md#16-open-questions)).
The ones that shape the code, in one place:

- **Format (🔒):** 105-byte core + custody record (ADR-0028, 73 bytes before
  [ADR-0074](../decisions.md#adr-0074-bind-each-file-to-its-context-in-the-header)); per-file salt,
  derived body key and nonce prefix, key commitment (ADR-0027); context tag (ADR-0074); library-drawn DEKs (ADR-0026); truncation
  classification and canonical final chunk (ADR-0030); exact context types (ADR-0033).
- **API:** `EnvKey` / `FileKey` / `BytesKey` with an entropy floor (ADR-0029); `KeySource`
  protocol over bytes (ADR-0026); `sealed` / `unsealed` readers, seekable when the source is
  (ADR-0032); `inspect` (ADR-0036); `rotate` / `rewrap` (ADR-0035); `KeyMismatch`; `seal_bytes`
  refused on `CallerHeld()` (Q46).
- **I/O:** full segments, full writes, non-blocking and text streams refused (ADR-0031).
- **Rotation:** `pwrite` or `seek` + `write`, then `fsync`; torn writes journaled (ADR-0035).
- **CLI.** Use public key methods, typed context, exclusive seal outputs,
  labelled size estimates, exit codes 0 and 2–7 and ordered recursive rotation.
  See [architecture § 12](../architecture.md#12-the-cli) and ADR-0035, 0036 and 0059–0066.
- **Workflow:** every milestone starts with an approved spec and plan(s) written with superpowers,
  and all code is written test-first
  ([milestone-specs-and-plans.md](../../.claude/rules/milestone-specs-and-plans.md),
  [tdd-and-testing.md](../../.claude/rules/tdd-and-testing.md)).
- **Review:** one maintainer, so no required approvals. Crypto PRs answer the six questions of
  contributing.md § 7 in writing. The maintainer, who is also the author, was the sole human
  reviewer for the M2 implementation (ADR-0067) and M4 vectors (ADR-0052), with three AI reviews
  for each.
- **Project:** Python 3.12–3.15 (ADR-0090), `click` (ADR-0021), Hatchling (ADR-0022),
  `.hypothesis/` ignored with failures pinned as `@example` (Q17). Milestone specs and
  plans live in `docs/dev/superpowers/`, git-ignored (ADR-0039); `diagrams.md` is kept in step with the documents (contributing.md § 6).

## 4. Milestones

Every milestone opens with the same first task, and its code is written test-first.

### M0 — Repository scaffolding

- [x] Spec and plan(s) in `docs/dev/superpowers/` (git-ignored, ADR-0039), written with superpowers and
  approved before any other task.

**Repository**

- [x] Replace `.gitignore` (still the Ruby template) with the list in
  [structure.md § 5](../structure.md#5-never-committed), `.hypothesis/` included. **Keep
  `docs/dev/notes.md` and `docs/dev/diary/`** — and only those: the plans in `docs/dev/` stay
  committed.
- [x] Create the paths [structure.md § 2](../structure.md#2-the-tree) marks M0.
- [x] `README.md` skeleton: title, the threat-model paragraph first, pre-1.0 status,
  `pip install aegis-voynan`.
- [x] `SECURITY.md` at the root, pointing at [security.md § 8](../security.md#8-reporting-a-vulnerability).
- [x] Turn on **private vulnerability reporting** in the repository settings.
- [x] Ruleset on `main`: required status checks, linear history, no force pushes.
- [x] `CODEOWNERS` for `src/aegis/stream.py`, `envelope.py`, `format.py`, `keys.py`,
  `readers.py`, `rotate.py`, `docs/file-format.md` and `tests/vectors/`. No required approvals
  while there is one maintainer (ADR-0038).
- [x] Protect `v*` tags and register the maintainers' signing keys.
- [x] Dependabot for `uv` and `github-actions`.

**Packaging**

- [x] `pyproject.toml` from [stack.md § 5](../stack.md#5-packaging): `requires-python = ">=3.11"`,
  the `[cli]` extra only, the `dev` group.
- [x] `src/aegis/__init__.py` with a lazy `__version__`, and `src/aegis/py.typed`.
- [x] Tool configuration from [stack.md § 6.3](../stack.md#63-tool-configuration): `TID251` bans
  `os.urandom`, `os.environ`, `os.getenv` and `click`, with per-file ignores for `keys.py`,
  `vault.py` and `cli/` only. A per-file ignore lifts the whole rule, so the AST purity test
  (tests.md § 6) is what narrows `os.urandom` to `vault.py` and the environment to `keys.py`.
- [x] `tools/coverage_gates.py`: 100 for `stream.py`, `envelope.py`, `format.py`; 95 for
  `context.py`, `keys.py`, `readers.py`, `rotate.py`; 90 for the rest.
- [x] `.pre-commit-config.yaml` with `repo: local` hooks (`uv run ruff check`,
  `uv run ruff format`, `uv lock --check`).
- [x] `uv lock`, and commit `uv.lock`.

**PyPI** 👤

- [x] Pending trusted publisher for `aegis-voynan`: repository `Voynan/aegis`, workflow
  `release.yml`, environment `pypi` — 2026-10-19.
- [x] The `pypi` environment in the repository settings, with a required reviewer.
- [x] Publish the `0.0.0` placeholder through it (Q18) — 2026-10-26.

**CI** — [stack.md § 7](../stack.md#7-cicd)

- [x] `ci.yml`: `setup-uv` pinned by SHA → `uv sync --locked` → ruff → mypy → zizmor → pytest
  on Python 3.11–3.14 × Linux/macOS/Windows → the `lowest-direct` floor job → coverage gates →
  a guard on changes to `tests/vectors/`.
- [x] `nightly.yml`: the Hypothesis `nightly` profile; `pip-audit` over the locked tree;
  `mutmut` once M2 lands.
- [x] `bench.yml`: weekly, on tags, manual; empty suite for now.
- [x] `release.yml`: signed `v*` tag → `pip-audit` → `uv build` → frozen vectors against the
  built wheel → `pypa/gh-action-pypi-publish` over OIDC, with attestations.

**DoD**

- [x] A green CI run on an empty package on every matrix cell, including `lowest-direct`.
- [x] `uv sync --all-extras` works on Linux, macOS and Windows.
- [x] The placeholder release exists on PyPI.

### M1 — The pure core: `errors`, `format`, `context`

- [x] Spec and plan(s) in `docs/dev/superpowers/` (git-ignored, ADR-0039), written with superpowers and
  approved before any other task.
- [x] `errors.py`: the hierarchy of [architecture.md § 9](../architecture.md#9-error-model),
  `KeyMismatch` and `TruncatedFile` under `UnsealFailed`; structured attributes
  (`UnknownKek.file_key_id`, `.file_custody`, `.available_key_ids`, `KeyMismatch.reason`, …).
- [x] `format.py`: the 73-byte core and the custody record ↔ dataclasses, exact header buffers
  ([ADR-0042](../decisions.md#adr-0042-parse-exactly-one-header)), validation in the order
  of [file-format.md § 6.2](../file-format.md#62-unsealing) — magic prefix, version, suite, then
  custody byte, `custody_len`, `payload_len`, padding, zero `key_id`; constants for offsets,
  `MAX_CUSTODY_LEN = 4096` and every label (`aegis-hdr-v1\x00`, `aegis-ctx-v1\x00`,
  `aegis-custody-v1\x00`, `aegis-kek-id\x00`, and the four HKDF labels).
- [x] `context.py`: exact types (ADR-0033), `bool` before `int`, every rejection; labelled hash.
- [x] Tests: offsets against literals; Hypothesis header round-trip in all three custody modes;
  `from_bytes` raises nothing outside `FormatError` up to 73 + 4 096 bytes; the context table
  including `IntEnum`, `StrEnum`, `bytearray`.
- [x] DoD: 100 % branch coverage on `format.py`; every rejection has a table-driven test.

**Local evidence (2026-12-11).** All 331 cases passed on macOS with CPython
3.11–3.14. The branch report on 3.14 showed zero missing lines and branches
in `format.py`. The [traceability matrix](../testing/trace-check.md#m1-pure-core)
covered 34/34 criteria, including 20 for M1. The public format review request
(Q19) was open when M1 closed. See ADR-0044 for the subsequent decision.

### M2 — `envelope.py` and `stream.py`

- [x] Spec and plan(s) in `docs/dev/superpowers/` (git-ignored, ADR-0039), written with superpowers and
  approved before any other task.
- [x] `envelope.py`: `schedule(dek, salt)` → body key, nonce prefix, commitment; `kek_id`;
  `wrap_local` / `unwrap_local` (HKDF info = wrap label ‖ custody AAD, zero nonce,
  GCM AAD = custody AAD ‖ `kek_id`). [ADR-0043](../decisions.md#adr-0043-bind-the-local-wrapping-key-to-the-header-core)
- [x] `stream.py`: per-chunk primitives with explicit index and `last`; encrypt/decrypt
  iterators; read-ahead; the truncation table of ADR-0030; the empty-final-chunk rule;
  `MAX_CHUNKS` as a parameter; `read_exactly` / `write_all` with the I/O contract of ADR-0031;
  forward-only, never seeking, never buffering more than one segment.
- [x] Tests: round-trip at `BOUNDARIES`; the short-read source and partial-write sink; the
  adversarial property for this layer; P6, P10.
- [x] `mutmut` over `stream.py` and `envelope.py` wired into `nightly.yml`.
- [x] Request review of `stream.py` and `envelope.py` (Q19). Both implementation PRs invite feedback on the code against the format.
- [x] Both modules have 100% branch coverage.
- [x] [Implementation review](m2-implementation-review.md) closed by Kaio Vinícios
  on 2026-12-23, supported by three external AI reviews.
  [ADR-0067](../decisions.md#adr-0067-accept-the-m2-implementation-review)
- [x] Both modules meet the [reviewability limits](../decisions.md#adr-0068-set-reviewability-limits-for-cryptographic-modules).

**Size and complexity (2026-12-24).** On `c3e0637`, the physical file counts,
Python AST function spans and Ruff C901 measurements were within the inclusive
limits. The longest function in `stream.py` is `iter_decrypt`. The modules
retain their original responsibilities for key derivation and local custody
(`envelope.py`) and authenticated body processing (`stream.py`).

| Module | File lines (≤ 200) | Longest function (≤ 40) | Maximum complexity (≤ 10) |
| --- | ---: | ---: | ---: |
| `envelope.py` | 70 | 7 | 2 |
| `stream.py` | 176 | 32 | 7 |

**Closed on 2026-12-24.** The [closing checks](milestone-validation.md#closure-on-2026-12-24)
confirmed full line and branch coverage for both modules, the import rules,
boundary and short-read properties and the adversarial tests.

**Verification (2026-12-12).** The reviewed code passed all 438 tests on macOS with
CPython 3.11 through 3.14. Coverage on 3.14 reported zero missing lines and branches
in both modules. The trace checker covered 46/46 criteria. All 38 M2 marker locations
were verified. The stream tests exercise P6, P10 and segment lifetime on short reads.
Mutation testing found 350 mutants across the two modules. The tests killed 310,
37 survived and three timed out. The [M8 review](m8-mutation-review.md#earlier-results)
accounts for those cases separately from its four-module run.

**Earlier code review.** Codex agent `format_reviewer` read both modules line by
line against v1 and independently reproduced the two local wrap vectors. It approved
envelope blob `43b0f84` and stream blob `4422e73` after checking the fixes for text
destinations and retention of an input segment during the next read. Its focused suite
passed 112 tests. The envelope is 70 physical lines and the stream is 176. The reviewer
found the stream auditable and flagged its size against the one-screen criterion.
The earlier October review, by another AI agent, covered the format.

On 2026-12-20 [PR #29](https://github.com/Voynan/aegis/pull/29) corrected
boolean write counts. The [review record](m2-implementation-review.md) identifies
the source at closure, including this correction.

### M3 — `keys.py`, `vault.py`, `readers.py`, `info.py`

- [x] Spec and plan(s) in `docs/dev/superpowers/` (git-ignored, ADR-0039), written with superpowers and
  approved before any other task.
- [x] `keys.py`: `EnvKey`, `FileKey` (one trailing `\n` / `\r\n` tolerated), `BytesKey`; strict
  base64; 32 bytes; entropy floor (all printable ASCII, or < 16 distinct values → reject);
  duplicates; `CallerHeld`; the `KeySource` protocol — `key_id`, `capacity`, `wrap`, `unwrap`,
  with `unwrap` raising `UnknownKek` for an unknown key and `KeyMismatch` for a payload that does
  not authenticate.
- [x] `vault.py`: `seal`, `unseal`, `seal_bytes`, `unseal_bytes`, `unseal_to_path`, `sealed`,
  `unsealed`; `os.urandom` here only, behind the pure seam the vectors call; context and custody
  arguments checked before any read (Q23, Q26); `seal_bytes` refused on `CallerHeld()` (Q46);
  `unseal_to_path` with mode `0600` and a directory `fsync` on POSIX (Q21).
- [x] `readers.py`: `SealedReader` (receipt after EOF), `UnsealedReader` (seekable path: final
  chunk authenticated at open, `size`, `seek` / `tell`); `chunks()` closes; no `name`; closing
  closes the source.
- [x] `info.py`: `inspect()` → `FileInfo`, sizes labelled as derived, `size_consistent`.
- [x] `Receipt.key_id` (Q7); redacted `__repr__` everywhere.
- [x] `aegis/__init__.py` exports exactly [architecture.md § 2.2](../architecture.md#22-the-public-api).
  Include the frozen `RotationResult(outcome, recovered)` record.
  [ADR-0046](../decisions.md#adr-0046-export-rotationresult-at-m3)
- [x] Tests: all three custody modes end to end (external through a fake KMS that imports only
  the public API); readers' equivalence and random-access properties; P3, P4, P12, P14; the
  secret-hygiene test; one `Vault` shared by threads; `unseal_to_path` cleans up temporary output
  on failure and `fsync`s before renaming.
- [x] Confirm replacement and cleanup on Windows in the test matrix.

**Local evidence (2026-12-13).** The suite passed 726 tests on each of CPython
3.11–3.14 on macOS. The 3.14 run used the locked test environment. Ruff,
formatting, strict mypy and per-file coverage passed. Line coverage reached
100% in `keys.py`, `info.py` and `vault.py`, and 97.6% in `readers.py`.
The trace checker covered 69/69 criteria. All 55 new test and benchmark functions
had their marker locations checked against the matrix. Across 18 streaming cases,
the maximum peak at 512 MiB was 396,450 bytes and the largest increase over
16 MiB was zero. The [P5 measurements](../performance.md#21-m3-checkout-2026-12-13)
are local. See [PRD-004](../prds/PRD-004-public-api.md) and the
[test map](../testing/trace-check.md#m3-public-api).

An independent agent reviewed the implementation and rechecked the fixes to
stream aliasing, reader lifetime and buffer release. No critical or important
finding remained. [ADR-0048](../decisions.md#adr-0048-keep-input-and-output-streams-independent)

**CI evidence (2026-12-13).** [PR #24](https://github.com/Voynan/aegis/pull/24)
passed [all twelve test jobs and `ci-ok`](https://github.com/Voynan/aegis/actions/runs/49164378509)
on Ubuntu, macOS and Windows with CPython 3.11–3.14. The
[Windows 3.11 job](https://github.com/Voynan/aegis/actions/runs/49164378509/job/151240381954)
passed 724 tests, including all ten applicable path-output cases. Only the
two POSIX directory sync cases were skipped.

**Closed on 2026-12-24** after M2. The [closing checks](milestone-validation.md#closure-on-2026-12-24)
confirmed the public API, readers, path output, secret hygiene and memory invariants.

### M4 — Freeze the format 🔒

**M4-1 · External custody (2026-12-15).** A2 is resolved in
[ADR-0049](../decisions.md#adr-0049-verify-the-wrapping-key-identified-by-the-external-record).
The public API regression opens a file under its previous wrapping key and seals a new
file under the current key. Selecting the current key when opening the old file made
the regression fail. With the file's key ID, all 25 external-custody cases passed.
The full suite passed 727 tests on macOS with CPython 3.14.7. Ruff, strict mypy and
the per-file coverage gates passed. The trace checker covered 69/69 criteria and
mapped the new regression to `US-011.AC3`.

**M4-2 through M4-5 (2026-12-19).** Both readers now agree on A3
([ADR-0050](../decisions.md#adr-0050-classify-a-short-tail-after-checking-the-preceding-block)).
The remaining review dispositions are in [ADR-0051](../decisions.md#adr-0051-retain-suite-01-for-the-v1-reference-vectors).
The GitHub open-issues query returned no issues on 2026-12-19. The
[review record](m4-vector-review.md) identifies the accepted reference and its reviewers.
An independent implementation reproduced all 18 containers. The inventory test now
checks the raw JSON digest on every CI platform.

- [x] Spec and plans in `docs/dev/superpowers/` (git-ignored, ADR-0039). The author
  approved the design and authorized execution of all remaining plans with one final validation.
- [x] Gate: `file-format.md` review feedback triaged; no open issue touching bytes.
- [x] `tests/vectors/generate.py`, run by hand: every positive case in all three custody modes
  (with derived values), every negative vector of [tests.md § 3](../tests.md#3-layer-1--frozen-vectors-kat),
  the deliberately non-canonical case.
- [x] Vector validation closed by Kaio Vinícios, the author, as the sole human reviewer, supported by
  three AI reviews. The [review record](m4-vector-review.md) gives the models, method and
  accepted digest. [ADR-0052](../decisions.md#adr-0052-accept-the-m4-vector-review)
- [x] KAT both directions; confirm the `tests/vectors/` guard rejects a modified vector.
- [x] The reference is committed with its `FROZEN` note in `7eed2ec`. The generator
  uses exclusive creation and the CI guard rejects changes to existing vectors.
- [x] Hosted M4 CI passed on Linux, macOS and Windows with CPython 3.11–3.14.
  All 17 jobs passed, including `ci-ok`. [PR #28 run](https://github.com/Voynan/aegis/actions/runs/50544984827)

**Closed on 2026-12-24** after M3. The [closing checks](milestone-validation.md#closure-on-2026-12-24)
confirmed the accepted reference digest, the vector tests and the absence of
open issues affecting the format. The v1 format is frozen under
[ADR-0013](../decisions.md#adr-0013-freeze-the-format-at-milestone-m4).

### M5 — `rotate.py`

**Design approved on 2026-12-19.** A successful `rewrap` emits a complete copy,
including both unchanged outcomes. The author also approved the recovery,
writer coordination and dependency rules. [ADR-0053](../decisions.md#adr-0053-always-emit-a-complete-copy-on-successful-rewrap),
[ADR-0054](../decisions.md#adr-0054-reconcile-interrupted-rotation-before-a-new-write)
and [ADR-0055](../decisions.md#adr-0055-place-rotation-below-the-vault).
The author approved all three plans on 2026-12-19.

- [x] Spec in `docs/dev/superpowers/` approved by the author (ADR-0039).
- [x] Author approval of M5-1 (streaming), M5-2 (in-place rotation) and M5-3
  (interruption and performance evidence) before executing each plan.
- [x] `vault.rotate(path)`: leftover-journal recovery first; DEK recovered and commitment checked
  before writing; journal written and synced (with its directory on POSIX); one write of the
  record at offset 73 (`os.pwrite`, or `seek` + `write`); `fsync`; journal deleted.
- [x] `vault.rewrap(src, dst)`: body copied byte for byte, never decrypted. Copy the
  entire input unchanged on `already_current` and `skipped_caller_held`.
- [x] Return the M3 `RotationResult` from both rotation operations.
- [x] Local and external body identity, idempotence and unchanged files on
  `UnknownKek` or `KeyMismatch`. [Tests](../../tests/unit/test_rotate.py)
- [x] A [killed writer](../../tests/invariants/test_rotation_process.py) before the
  write and after target sync, a [simulated tear and journal failures](../../tests/unit/test_rotation_recovery.py).
  [ADR-0056](../decisions.md#adr-0056-diagnose-an-unusable-rotation-journal)
- [x] [P7 exact I/O](../../tests/invariants/test_rotate_io.py) and
  [P8 local measurement](../performance.md#local-m5-measurement).
- [x] Verify body identity on Linux, macOS and Windows on the M5 revision.
- [x] Close M5 on its own evidence under [ADR-0057](../decisions.md#adr-0057-assess-m5-on-its-own-acceptance-criteria).

**Closed on 2026-12-20.** [PR #30](https://github.com/Voynan/aegis/pull/30)
passed [CI run 50661525877](https://github.com/Voynan/aegis/actions/runs/50661525877)
at `255b481`. All 12 combinations of Linux, macOS and Windows with CPython
3.11–3.14 passed the suite, including the byte-for-byte comparisons for
both operations. The coverage, dependency floor, lint and frozen-vector
checks passed, as did `ci-ok`. M2–M4 were still open at the time.

**Local verification (2026-12-20).** On macOS arm64, all 928 tests passed on
CPython 3.11–3.14. Trace-check covered 82/82 criteria. The 41 marker lines in
the M5 test and benchmark modules matched 44 links in the matrix, including NFR-003.
Ruff, mypy and the coverage gates passed. `rotate.py` reached 99.2% line coverage.
The [v1 reference](m4-vector-review.md)
retained its accepted SHA-256 digest. P7 measured 139 bytes read, 66 written
at offset 73 and 116 journaled locally, or 155, 82 and 132 with the test
provider. Both positional and seek-based writes ran on macOS.

**Independent review.** Three agents separately checked in-place rotation,
streaming and custody, and acceptance evidence. The follow-up rejects inconsistent
provider byte counts and verifies the serialized record size before output.
The stream fix landed in [PR #29](https://github.com/Voynan/aegis/pull/29).
The root README covers the two Python methods alongside the M6 CLI.

**[Six review questions](../contributing.md#7-reviewing) · M5 self-review**

1. Rotation issues no body nonces. A local retry with the same core and KEK
   repeats the same verified DEK and associated data under the
   [core-bound derivation](../decisions.md#adr-0043-bind-the-local-wrapping-key-to-the-header-core).
   Callers serialize changes to each file.
2. The vault still draws new DEKs only when sealing. Rotation checks the
   recovered key's commitment before reuse. Caller-held files have no record.
3. The core and ciphertext are byte-identical. The v1 record has fixed
   framing. A journal checksum detects incomplete writes, and restoration
   requires a successful unwrap and commitment check against this core.
4. Invalid headers fail unless a saved record verifies against an intact
   core. Truncated, reordered or transplanted bodies remain unverified during
   rotation. Open through EOF with the original context to check them.
5. The new calls expose only the outcome and recovery flag. No new key
   representations or logs were added. The journal contains wrapped custody.
6. Tests cover short and failed I/O, descriptor cleanup, sync ordering, a
   provider outage, unusable journals, interrupted writes and successful retries.
   The process test and benchmark use disposable fixtures and add no production hooks.

### M6 — CLI

**Started on 2026-12-20.** The maintainer authorized developing and assessing
M6 on its [own criteria](../roadmap.md#m6--cli) while M2–M4 were still open.
[ADR-0058](../decisions.md#adr-0058-develop-and-assess-m6-on-its-own-acceptance-criteria)
leaves the M8 dependency and release gates unchanged.

- [x] The author approved the M6 specification on 2026-12-20, including
  [key methods](../decisions.md#adr-0063-define-the-three-key-methods),
  [arguments](../decisions.md#adr-0064-interpret-cli-paths-and-context),
  [output failures](../decisions.md#adr-0065-protect-sealed-output-and-caller-keys)
  and [tree traversal](../decisions.md#adr-0066-traverse-rotation-trees-in-a-defined-order).
- [x] The author approved all five local plans on 2026-12-20 (ADR-0039).
  - [x] M6-1 — Public key operations
  - [x] M6-2 — Entry points, `keygen` and `inspect`
  - [x] M6-3 — Binary streams, local keys and typed context
  - [x] M6-4 — Named outputs and caller custody
  - [x] M6-5 — Single-file and recursive rotation
- [x] `keygen` (TTY unless `--force`), `seal`, `unseal`, `inspect`, `rotate` per
  [architecture.md § 12](../architecture.md#12-the-cli).
- [x] Add `Vault.generate_kek()`, `BytesKey.from_sources(...)` and `CallerHeld.read_key(path)`
  under [ADR-0059](../decisions.md#adr-0059-keep-cli-key-operations-on-public-classes).
- [x] Support `--key-env` (default `AEGIS_MASTER_KEY`), `--key-file` and mixed, repeatable
  `--previous-env` / `--previous-file`. Exchange exactly 32 raw bytes through
  `--caller-held --key-out PATH` (exclusive, `0600` on POSIX) and `--key-in PATH`.
- [x] Context flags include `--context`, `--context-int`, `--context-hex`, `--context-bool`, `--context-null`.
- [x] [Create named seal output exclusively](../decisions.md#adr-0061-create-sealed-output-exclusively)
  and unseal to named paths through `Vault.unseal_to_path`.
- [x] Verify [P9](../decisions.md#adr-0062-measure-seekable-inputs-through-the-public-inspection-api)
  through public inspection, including exact header reads and zero decryptions.
- [x] `rotate --recursive [--fail-fast]` reports skips for caller-held, non-Aegis
  and external-custody files. It continues by default, summarizes the processed
  entries and returns the first failure's code.
- [x] Run subprocess tests for each exit code from 0 through 6
  ([ADR-0060](../decisions.md#adr-0060-report-operational-io-failures-with-exit-code-6)),
  `inspect` with an unconfigured key and binary piping on macOS and Linux.
- [x] Verify public imports with the AST test over `aegis/cli`. Confirm that
  importing the core loads neither Click nor the CLI (P12).
- [x] Verify the [hosted matrix](../../.github/workflows/ci.yml) for this revision,
  including Windows binary piping on CPython 3.11–3.14.
- [x] Close M6 on its own evidence under [ADR-0058](../decisions.md#adr-0058-develop-and-assess-m6-on-its-own-acceptance-criteria).

**Closed on 2026-12-21.** [PR #31](https://github.com/Voynan/aegis/pull/31)
passed [CI run 50931891519](https://github.com/Voynan/aegis/actions/runs/50931891519)
at `1635fc6`. All 12 combinations of Linux, macOS and Windows with CPython
3.11–3.14 passed, including binary pipes, all seven exit codes, keyless
inspection and the public API import check. Lint, the dependency floor,
combined coverage, the frozen-vector guard and `ci-ok` also passed.
M2–M4 were still open when M6 closed.

**Local verification on 2026-12-21.** Before independent review, 1,162
tests passed on macOS and in Linux arm64 containers using CPython 3.11–3.14.
The containers used the installed wheel and test dependencies from `uv.lock`.
After review, all 1,231 tests and strict mypy passed in each environment below.

| Environment | CPython | Click / cryptography |
| --- | --- | --- |
| macOS arm64 | 3.11.17, 3.12.13, 3.13.12, 3.14.7 | 8.5.0 / 50.0.2 |
| macOS arm64, direct dependency floors | 3.11.17 | 8.1.0 / 44.0.0 |

The [test map](../testing/trace-check.md#m6-command-line-interface) covers
all 102 criteria across the project. The 149 links from markers to criteria
in the 12 changed test files matched their exact source lines. Ruff,
formatting, the lock check and per-file coverage gates passed. The frozen JSON matches
the [M4 digest](m4-vector-review.md). A core-only wheel installation kept
all 23 exports without Click. The installed CLI passed 422 isolated tests,
a terminal keygen check, a 16,777,220-byte binary pipeline, all seven process
exits and five invocations with closed descriptors.

**Independent review.** One agent checked the five slices against the M6
contracts. The fixes cover directory syntax on file arguments, collisions
with reports or diagnostics, missing standard streams, journal names on
case-insensitive volumes, repeated primary or caller-key options and invalid
write counts. The reviewer reran 45 cases with each of Click 8.1.0 and 8.5.0.

**Key changes reviewed against [contributing § 7](../contributing.md#7-reviewing).**

1. The added operations leave nonce derivation and per-file draws unchanged.
2. The vault still generates every DEK. Opening checks commitment before the body.
3. The new reader and writer agree on exactly 32 raw DEK bytes.
   KEK files contain strict base64. The v1 format is unchanged.
4. A short or long key file fails before opening. Body truncation, reordering
   and transplants still pass through the existing authenticated reader.
5. Local sources retain redacted representations. Only explicit `keygen`
   output encodes the KEK for transport.
6. Tests exercise entropy retry, system errors, duplicate keys, missing files,
   exact key lengths and snapshots that survive removal of their sources.
   CLI tests inject short writes, flush and close failures, output collisions,
   a torn custody record and failed directory traversal.

### M7 — moved to V2

See [v2-django.md](v2-django.md).

### M8 — Documentation and public review

- [x] The author approved the local specification and all eight implementation
  plans on 2026-12-26 under [ADR-0039](../decisions.md#adr-0039-milestone-specs-and-plans-are-local-working-files).
- [x] The [README](../../README.md) opens with the threat model and covers
  installation, pitfalls and “reviewed, not audited”. The [sixty-second example](../../README.md#sixty-seconds)
  recovered identical bytes across two Python processes on 2026-12-26.
- [x] Reconciled the documents, including the [diagrams](../diagrams.md),
  [onboarding guide](../guides/onboarding.md) and [testing index](../testing/README.md),
  against the implementation and workflows. Public paths are unchanged.
- [x] Get the three AI reviews of the release, each with the [same prompt](v1-review-prompt.md)
  ([ADR-0073](../decisions.md#adr-0073-release-10-on-three-ai-reviews-and-the-maintainers-own)), and a
  [second round](m8-public-review.md#second-round) after format version 2. The second review by GPT is partial
  ([ADR-0085](../decisions.md#adr-0085-count-the-partial-second-review-by-gpt)).
- [x] Bind each file to its context with format version 2
  ([ADR-0074](../decisions.md#adr-0074-bind-each-file-to-its-context-in-the-header)). The final review showed
  that a leaked data key could make files for other contexts.
- [x] Keep keys out of the local variables that error trackers record
  ([ADR-0075](../decisions.md#adr-0075-redact-keys-in-every-frame)), whatever way the tracker reads them
  ([ADR-0080](../decisions.md#adr-0080-keep-keys-in-objects-that-hold-no-readable-bytes)).
- [x] Open a new wrap before it replaces the old one, and let the key source name the key it used
  ([ADR-0076](../decisions.md#adr-0076-check-a-new-wrap-before-it-replaces-the-old-one)).
- [x] Keep a damaged journal until the record opens, resolve links, refuse directory spellings and
  sync to the medium on macOS ([ADR-0077](../decisions.md#adr-0077-keep-recovery-evidence-and-sync-to-the-medium)).
- [x] Save the caller's key before the container leaves
  ([ADR-0078](../decisions.md#adr-0078-save-the-callers-key-before-the-container)).
- [x] Name the cause and the option in each diagnostic, and settle the public contract
  ([ADR-0079](../decisions.md#adr-0079-settle-the-public-contract-of-10)).
- [x] Make every statement in the documents true, catch three defects that no test saw, and let
  `release.yml` refuse a commit that is not a tested commit of `main`.
- [x] Open the wrapped key of an external source before sealing
  ([ADR-0081](../decisions.md#adr-0081-open-the-wrapped-key-before-sealing)).
- [x] Delete only journals, and report reserved names
  ([ADR-0082](../decisions.md#adr-0082-delete-only-journals-and-report-reserved-names)).
- [x] Sync every file that the command creates
  ([ADR-0083](../decisions.md#adr-0083-sync-every-file-that-the-command-creates)).
- [x] Give damaged files the exit code 7 ([ADR-0084](../decisions.md#adr-0084-give-damaged-files-an-exit-code-of-their-own)).
- [x] Cover the limits of the external record and of the context values in the vectors, and let
  `release.yml` refuse a tag without the frozen file.
- [x] [Freeze the version 2 vectors](m8-vector-review.md) on 2026-12-30
  ([ADR-0086](../decisions.md#adr-0086-accept-and-freeze-the-version-2-vectors)).
- [x] Get a [third review](m8-public-review.md#third-round) of the corrections from a model outside the project, and
  correct its five points.
- [x] 👤 Review the code and the [reports](m8-public-review.md#the-maintainers-review). Every
  finding has a written answer, and no open finding, public or private, touches the format.
- [x] Check the algorithms against the post-quantum guidance of NIST
  ([ADR-0089](../decisions.md#adr-0089-keep-the-core-symmetric-and-leave-ml-kem-to-key-sources)).
- [x] [Mutation review](m8-mutation-review.md) of `stream.py`, `envelope.py`,
  `format.py` and `context.py` on 2026-12-26, repeated after ADR-0070, ADR-0072, ADR-0074,
  ADR-0075 and ADR-0080. Tests kill 852 of 863 mutants. All 11 survivors are explained. Five more
  modules, `vault.py`, `keys.py`, `readers.py`, `rotate.py` and `disk.py`, were added on 2026-12-30: tests detect 1,435 of 1,525, and the 90 survivors are explained.
- [x] Ran the [seven benchmarks](../testing/trace-check.md#m8-benchmarks)
  locally, including P5 on the current key schedule.
- [x] Meet P1, P2, P5, P8, P11 and P13 on `ubuntu-latest` and `macos-latest`.
  The [hosted run](../performance.md#hosted-evidence) of 2026-12-27 on `6216ac5` met all six on
  both, with P11 as [ADR-0071](../decisions.md#adr-0071-measure-p11-against-cryptography) defines
  it. P1 sealing passed by only 0.3 points on Ubuntu, so M9 checks the candidate again.
  With every correction in place, the run of 2026-12-30 met five on both and missed P13 on macOS, with 54.8 ms.
- [x] Load only the modules that an import needs
  ([ADR-0087](../decisions.md#adr-0087-load-only-the-modules-that-an-import-needs)), a third less time locally and 28 % less
  on Ubuntu, where P13 now takes 33.9 ms.
- [x] Count a benchmark run only on a host of normal speed
  ([ADR-0088](../decisions.md#adr-0088-count-a-benchmark-run-only-on-a-host-of-normal-speed)).
- [x] Re-verified GIL release at the `cryptography` floor on 2026-12-26. Raw
  AES-GCM did not run in parallel at 44.0.0, so
  [ADR-0069](../decisions.md#adr-0069-raise-the-cryptography-floor-to-500) raised
  the floor to 50.0. The [version check](../performance.md#m8-measurements)
  shows four workers using more than three cores from 50.0.0.

### M9 — 1.0

- [x] Spec and plan(s) in `docs/dev/superpowers/` (git-ignored, ADR-0039), written with superpowers and
  approved before any other task — 2026-12-31.
- [x] Every gate green on every matrix cell, slow invariants included — [CI of `073f1b0`](https://github.com/Voynan/aegis/actions/runs/53054525869), 2026-12-31.
- [x] The benchmarks meet every objective on both reference runners for the release candidate
  ([performance.md § 6](../performance.md#6-gates)), each on a host that counts (ADR-0088). The first candidate, `8141400`,
  met all six on macOS and [missed P1 and P5 on Ubuntu](../performance.md#hosted-evidence), so it was not released.
  The second, `073f1b0`, [met all six on both](https://github.com/Voynan/aegis/actions/runs/53054893256).
- [x] Extract once per file ([ADR-0092](../decisions.md#adr-0092-extract-once-per-file)), and measure P1 and P5 against
  `cryptography` on the same job ([ADR-0093](../decisions.md#adr-0093-measure-p1-and-p5-against-cryptography)).
- [x] The frozen vectors pass against the built wheel and the published one — `verify-published` on 12 cells, [release run](https://github.com/Voynan/aegis/actions/runs/53056239358).
- [x] `CHANGELOG.md` starting at 1.0.0; README says the library is not independently audited.
- [x] Change the classifier in `pyproject.toml` from `1 - Planning` to `5 - Production/Stable`.
- [x] Choose the key type of the release tag with the [dates of NIST](../security.md#42-quantum-computers) in mind:
  ECDSA P-384 ([ADR-0091](../decisions.md#adr-0091-sign-release-tags-with-an-ecdsa-p-384-key)).
- [x] 👤 Yanked `0.0.0` on PyPI on 2026-12-31, so that `pip` never picks the empty package
  ([ADR-0090](../decisions.md#adr-0090-support-the-four-newest-versions-of-python)).
- [x] A signed tag on a commit of `main` with its own passed `ci-ok` triggers `release.yml`;
  `pip install aegis-voynan` works on a clean machine on Python 3.12–3.15. The tag is `v1.0.0`, on `073f1b0`.
- [ ] 👤 After 1.0.0, two senior engineers validate the project. Corrections ship as 1.0.x.

## 5. Invariants to keep true all the way to 1.0

| Rule | Enforced by |
|---|---|
| No blanket `except Exception` | `ruff` `BLE001` |
| No non-cryptographic randomness | `ruff` `S311` |
| Randomness only in `vault.py`; the environment only in `keys.py` | `ruff` `TID251`; AST purity test |
| No key source ever generates a DEK | the protocol shape (`wrap` / `unwrap`); review |
| The commitment is checked before any chunk | KAT negative vectors; adversarial suite |
| `import aegis` never loads `click` | `ruff` `TID251`; the `sys.modules` test (P12) |
| Downward-only imports, no cycles | AST test |
| Adapters import only the public API | dogfood AST test |
| No secret in any string | secret-hygiene test |
| Constant memory, every streaming path | `tracemalloc` tests (P3, P4) |
| Vectors are read-only | CI change guard; generator never run in CI |
| Per-file coverage | `tools/coverage_gates.py` |
| `stream.py` and `envelope.py` stay within 200 lines per file, 40 lines per function and complexity 10 | [ADR-0068](../decisions.md#adr-0068-set-reviewability-limits-for-cryptographic-modules), review and Ruff C901 |
| Crypto-path PRs answer the six questions and cite the applicable M2 or M4 review record | PR description per [contributing § 7](../contributing.md#7-reviewing) |
| Third-party actions pinned by SHA | `zizmor` |
| No known-vulnerable dependency in the lock | `pip-audit` nightly and before every release |
| The diagrams never contradict the documents | review — [contributing.md § 6](../contributing.md#6-documentation-is-part-of-the-change) |
| Code is written test-first | [tdd-and-testing.md](../../.claude/rules/tdd-and-testing.md); the failing and passing outputs in every PR |
| Every milestone starts with an approved spec and plan | [milestone-specs-and-plans.md](../../.claude/rules/milestone-specs-and-plans.md); the first task of each milestone |

## 6. Not in 1.0

Everything in [roadmap.md § Post-1.0 backlog](../roadmap.md#post-10-backlog),
[product.md § 4](../product.md#4-what-aegis-deliberately-does-not-do), and the Django adapter
([v2-django.md](v2-django.md)).
