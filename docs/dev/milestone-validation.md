# Milestone validation — M0 to M4

## Closure on 2026-12-24

M2, M3 and M4 closed in that order against the code at `c3e0637`.
[CI run 51128890748](https://github.com/Voynan/aegis/actions/runs/51128890748)
passed on that commit. Its [workflow](../../.github/workflows/ci.yml) runs the
suite on Linux, macOS and Windows with CPython 3.11–3.14.

| Milestone | Evidence at closure |
| --- | --- |
| M2 | [Review accepted on 2026-12-23](m2-implementation-review.md). Both modules passed the [size and complexity checks](v1-todo.md#m2--envelopepy-and-streampy) under [ADR-0068](../decisions.md#adr-0068-set-reviewability-limits-for-cryptographic-modules). Neither had a missing line or branch. |
| M3 | The suite passed the three custody modes, reader equivalence and seeking, path output, secret hygiene and 512 MiB memory checks. The [M3 checklist](v1-todo.md#m3--keyspy-vaultpy-readerspy-infopy) links the Windows job. |
| M4 | The known-answer tests passed. The committed JSON still carries the `FROZEN` note and matches the [accepted SHA-256](m4-vector-review.md). The generator uses exclusive creation and CI guards the reference. The GitHub query for open issues returned an empty list on 2026-12-24. |

On macOS with CPython 3.14.7, pytest passed 1,231 tests. All per-file
coverage checks passed. Ruff reported no errors and 61 formatted files.
Strict mypy found no issues in 16 source files. Trace-check reported zero
errors and 102/102 criteria covered. The [current checklist](v1-todo.md#2-status)
lists M8 as ready to start.

## Historical validation on 2026-12-19

The rest of this report preserves the results and outstanding work at that date.

**Checkout:** `main` at `0297abe06a4fe03a442e423005f4552bba18c8d4`

**Working tree at validation:** clean

**Scope:** definition of done of each milestone already started, plus the v1 vector
hand-check. This record is not normative. The [roadmap](../roadmap.md) and the
[checklist](v1-todo.md) remain the status sources.

The commands below were run on macOS with CPython 3.14.7 unless a line says otherwise.
Hosted evidence is cited from GitHub Actions.

## Summary as of 2026-12-19

| Milestone | Roadmap DoD | This validation |
| --- | --- | --- |
| M0 — Scaffolding | met | Closed. Historical empty-package CI, `uv sync` and the PyPI placeholder still hold. |
| M1 — Pure core | met | Closed. `format.py` still has 100% branch coverage. |
| M2 — Envelope and stream | open | Implemented, 100% branch coverage, agent review recorded. Human line-by-line read and the one-screen criterion remain open. |
| M3 — Public API | demonstrated, not closed | Local DoD holds. Formal close waits on M2. Windows path-output evidence is hosted. |
| M4 — Format freeze | vector DoD met; milestone close waits on M3 | Reference committed, KAT green on the matrix, no rewrite path. Formal close waits on M3. |

M5 and later have not started. `src/aegis/rotate.py` is absent, as expected.

## Local gates on this checkout

```text
uv run pytest
837 passed in 14.68s

uv run ruff check .
All checks passed!

uv run ruff format --check .
41 files already formatted

uv run mypy
Success: no issues found in 10 source files

uv run python tools/coverage_gates.py
ok   src/aegis/envelope.py  0 missing lines, 0 missing branches
ok   src/aegis/format.py    0 missing lines, 0 missing branches
ok   src/aegis/stream.py    0 missing lines, 0 missing branches
ok   src/aegis/readers.py   97.7% lines  (needs 95%)
ok   remaining modules at or above their floors

uv run --script tools/trace-check/trace_check.py --docs docs --tests tests --matrix build/traceability.md
trace-check: 0 error(s); 73/73 criteria covered by tests
```

US-014 markers sit in `tests/unit/test_frozen_vectors.py` at lines 102, 128, 147 and 161.
The hosted matrix on this commit ran the same suite on CPython 3.11–3.14.

## M0 — Repository scaffolding

**DoD:** green CI on an empty package on every matrix cell, including `lowest-direct`;
`uv sync --all-extras` on Linux, macOS and Windows; placeholder release on PyPI.

| Criterion | Result | Evidence |
| --- | --- | --- |
| Packaging and tooling files | pass | `pyproject.toml` names `aegis-voynan`, Hatchling, `requires-python = ">=3.11"`. `uv.lock`, `py.typed`, `SECURITY.md`, workflows and `tools/coverage_gates.py` are present. |
| Empty-package CI | pass | [Run 40772185921](https://github.com/Voynan/aegis/actions/runs/40772185921) succeeded on every matrix cell and the floor job. |
| Cross-platform `uv sync` | pass on hosted CI | Current `main` CI installs with `uv sync --locked --all-extras` on Ubuntu, macOS and Windows. |
| PyPI placeholder | pass | `https://pypi.org/pypi/aegis-voynan/json` reports only `0.0.0`. |
| Private vulnerability reporting | pass | GitHub API: `enabled: true`. |
| `main` ruleset | pass | Active ruleset `26079166` requires a PR, `ci-ok`, linear history, and blocks deletion and non-fast-forward updates. |

M0 remains closed.

## M1 — `errors`, `format`, `context`

**DoD:** 100% branch coverage on `format.py`; offset table against literals; Hypothesis
header round-trip in every custody mode; table-driven context tests; `from_bytes` raises
nothing outside `FormatError` up to 73 + 4 096 bytes.

| Criterion | Result | Evidence |
| --- | --- | --- |
| Error hierarchy | pass | `errors.py` matches [architecture § 9](../architecture.md#9-error-model), including `KeyMismatch` and `TruncatedFile`. |
| Offsets and labels | pass | `tests/unit/test_format.py` asserts the layout constants. |
| Header properties | pass | Round-trip and parser-outcome properties live in `tests/property/test_format.py`. |
| Context tables | pass | `tests/unit/test_context.py` covers accepted types and rejections, including `IntEnum`, `StrEnum` and `bytearray`. |
| Branch coverage | pass | Coverage gates: `format.py` 0 missing lines, 0 missing branches. |

M1 remains closed.

## M2 — `envelope.py` and `stream.py`

**DoD:** each module fits on one screen; 100% branch coverage on both; property round-trip
at every boundary size and under the short-read source; adversarial suite for this layer;
a second person has read both line by line against [file-format.md](../file-format.md).

| Criterion | Result | Evidence |
| --- | --- | --- |
| Implementation and tests | pass | Envelope and stream suites, boundary properties, short-read I/O and the adversarial body-mutation property are in the 837-test run. |
| Branch coverage | pass | `envelope.py` 34/34 statements and 2/2 branches. `stream.py` 87/87 statements and 34/34 branches. |
| Module size | open | `envelope.py` is 70 physical lines. `stream.py` is 176 physical lines. The independent agent review already flagged the stream against the one-screen criterion. |
| Second-person read | open | [ADR-0038](../decisions.md#adr-0038-one-maintainer-crypto-review-is-written-not-enforced-at-merge) still requires a human reader other than the author. The recorded M2 review is Codex agent `format_reviewer`. |

M2 stays open. ADR-0052 closed the M4 vector review; it does not close the M2 read.

## M3 — `keys.py`, `vault.py`, `readers.py`, `info.py`

**DoD:** end-to-end round-trip in all three custody modes, external custody through a fake
KMS that imports only the public API; reader equivalence and random access;
`unseal_to_path` cleanup, destination preservation and `fsync` before rename, including
Windows; secret hygiene; constant memory at 512 MiB on every streaming path.

| Criterion | Result | Evidence |
| --- | --- | --- |
| Public exports | pass | `aegis.__all__` matches the 23 names in [architecture § 2.2](../architecture.md#22-the-public-api). |
| Three custody modes | pass | Public vault properties cover caller-held, local KEK and external custody. |
| Readers | pass | Equivalence, random access and the A3 short-tail agreement are in the suite. |
| Path output on macOS | pass | Local invariants cover cleanup, destination preservation and POSIX directory sync. |
| Path output on Windows | hosted | [Main CI run 50545643407](https://github.com/Voynan/aegis/actions/runs/50545643407) passed the Windows cells. This machine cannot re-run Windows. |
| Secret hygiene and memory | pass | The public hygiene test and the 512 MiB `tracemalloc` cases are in the 837-test run. |
| Coverage | pass | `keys.py` 100%, `readers.py` 97.7%, `vault.py` 100%, `info.py` 100%. |

M3 DoD is demonstrated. The checklist still blocks formal close on M2.

## M4 — Freeze the format

**DoD:** the vector file is committed with its `FROZEN` note; CI runs it on every matrix
cell; no code path rewrites it. The hand-check of the generated bytes is recorded in
[m4-vector-review.md](m4-vector-review.md) and [ADR-0052](../decisions.md#adr-0052-accept-the-m4-vector-review).

| Criterion | Result | Evidence |
| --- | --- | --- |
| Reference committed | pass | `tests/vectors/v1.json` landed in `1c18831`. The note starts with `FROZEN.` |
| Digest | pass | `git show HEAD:tests/vectors/v1.json \| shasum -a 256` prints `d3d0c116cdda7f3c6f65f73c517de42ed607285b7a1c6cabb09ac5c6608edde4`. Size 4,616,360 bytes, LF. |
| Inventory | pass | 18 positive cases: three custody modes × sizes 0, 1, 65 535, 65 536, 65 537, 131 072. 26 rejection cases. |
| KAT both directions | pass | `tests/unit/test_frozen_vectors.py` is collected by the full suite. Hosted CI ran it on all 12 OS/Python cells. |
| Hosted matrix | pass | [PR #28](https://github.com/Voynan/aegis/pull/28) [run 50544984827](https://github.com/Voynan/aegis/actions/runs/50544984827) and post-merge [run 50545643407](https://github.com/Voynan/aegis/actions/runs/50545643407): 17/17 jobs, including `ci-ok`. |
| Read-only vectors | pass | `generate.py` exits 1 with `v1.json already exists`. Workflows do not invoke the generator. The CI guard allows only additions under `tests/vectors/`. |
| Open issues touching bytes | pass | `gh issue list --state open` returned none. |

The vector DoD is met. Formal M4 close remains blocked by M3, which is blocked by M2.

## Offset-by-offset vector check

This check decoded `expected_container_hex` and compared every field with
[file-format.md](../file-format.md) and the offsets in
[m4-vector-review.md](m4-vector-review.md). It recomputed HKDF-SHA256, the local wrap,
the external fixture token, chunk nonces and AAD with hashlib, hmac and AES-GCM. It did
not import Aegis or `tests/vectors/generate.py`.

SHA-256 validated: `d3d0c116cdda7f3c6f65f73c517de42ed607285b7a1c6cabb09ac5c6608edde4`.

Offsets are zero-based. Common header on every positive case:

- bytes 0–3 = `41 45 47 00`
- bytes 4 and 5 = `01`
- bytes 7–38 = `salt_hex`
- bytes 39–70 = independently derived commitment
- bytes 71–72 = big-endian `custody_len`

| Mode | Byte 6 | Bytes 71–72 | Record | First body byte |
| --- | --- | --- | --- | ---: |
| Caller-held | `00` | `00 00` | empty | 73 |
| Local KEK | `01` | `00 42` | KEK ID at 73–88, `00 30` at 89–90, wrap at 91–138 | 139 |
| External fixture | `02` | `00 3a` | source ID at 73–88, `00 20` at 89–90, token at 91–122, zeros at 123–130 | 131 |

| Case | Bytes | Last index | Header | Chunks | Body bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| caller-held/0 | 89 | 88 | 73 | 1 | 16 |
| caller-held/1 | 90 | 89 | 73 | 1 | 17 |
| caller-held/65535 | 65 624 | 65 623 | 73 | 1 | 65 551 |
| caller-held/65536 | 65 625 | 65 624 | 73 | 1 | 65 552 |
| caller-held/65537 | 65 642 | 65 641 | 73 | 2 | 65 569 |
| caller-held/131072 | 131 177 | 131 176 | 73 | 2 | 131 104 |
| local-kek/0 | 155 | 154 | 139 | 1 | 16 |
| local-kek/1 | 156 | 155 | 139 | 1 | 17 |
| local-kek/65535 | 65 690 | 65 689 | 139 | 1 | 65 551 |
| local-kek/65536 | 65 691 | 65 690 | 139 | 1 | 65 552 |
| local-kek/65537 | 65 708 | 65 707 | 139 | 2 | 65 569 |
| local-kek/131072 | 131 243 | 131 242 | 139 | 2 | 131 104 |
| external/0 | 147 | 146 | 131 | 1 | 16 |
| external/1 | 148 | 147 | 131 | 1 | 17 |
| external/65535 | 65 682 | 65 681 | 131 | 1 | 65 551 |
| external/65536 | 65 683 | 65 682 | 131 | 1 | 65 552 |
| external/65537 | 65 700 | 65 699 | 131 | 2 | 65 569 |
| external/131072 | 131 235 | 131 234 | 131 | 2 | 131 104 |

All 18 positive cases passed. Each chunk authenticated at its index and final flag and
recovered the published plaintext. Exact multiples ended with a full final chunk. The 18
containers total 985 485 bytes and 24 chunks.

All 26 negative cases passed. Each mutation matched its name, and an independent reader
following format § 6.2 returned the documented exception. The A3 pair stayed distinct:
a short tail after an authenticated non-final block is `TruncatedFile`; a short tail after
a full final block or an invalid preceding block is `UnsealFailed`.

Typed context: U+FF5E encodes as UTF-8 `ef bd 9e` and sorts before U+1F600 (`f0 9f 98 80`).
UTF-16 code-unit order reverses that pair. The typed cases authenticate only with the
UTF-8 order.

Sample headers for a visual check:

- `caller-held/0` salt `06f6554e992c9538b35f44e22ac0f9e1f3aa4b110762607d6b7d6641b8d6c825`, commitment `410a8f5b9fab9a64eb0df9ee2ebccc627c028b2350f750402e5e7ffc59505d34`
- `local-kek/0` `key_id` `4549db77a1ceed843789c8086728c376`
- `external/0` source ID `Aegis KAT source`, padding eight zero bytes

## Reviewers

[ADR-0052](../decisions.md#adr-0052-accept-the-m4-vector-review) records the maintainer's
acceptance: Kaio Vinícios as sole human reviewer, supported by three AI reviews he
reported as Grok 4.7, GPT Astra 6.3 and Opus 5.5.

This validation independently rechecked the committed JSON, the digest and the offsets.
It did not re-execute the GPT Astra 6.3 or Opus 5.5 sessions. Those two reviews stand as
the maintainer recorded them.

The Grok 4.7 session that produced this report used two independent technical checkers,
one in Python and one in Node.js. Both validated the same SHA-256 and reported 18/18 and
26/26. One Node write-up printed U+FF5E as `ef bd be`; the correct UTF-8 is `ef bd 9e`.
The Node checker itself compared UTF-8 buffers, and the typed cases still authenticated.

## Remaining work as of 2026-12-19

1. Independent human read of `envelope.py` and `stream.py` against `file-format.md`.
2. Resolve the one-screen criterion for `stream.py` at 176 lines.
3. After M2 closes, record the formal close of M3 and M4, then start M5.
