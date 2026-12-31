# Trace a pytest test to a requirement

Use `trace-check` to answer “which test claims to verify this criterion?” Run
pytest to see whether the assertion passes. Run the per-file coverage gate to
check the measured lines and branches. Each command answers a different question.

## Run it on a checkout

From the directory containing `pyproject.toml`, with `uv` available:

```sh
uv run --script tools/trace-check/trace_check.py --docs docs --tests tests benchmarks --matrix build/traceability.md
uv run pytest -m req
uv run pytest benchmarks --benchmark-only --benchmark-json=build/bench.json
```

The first run uses the script's isolated dependencies, PyYAML and jsonschema.
Open `build/traceability.md` and follow the file and line number in the
**Verification** column. The matrix is regenerated on each run and `build/` is
git-ignored. Omit `--matrix build/traceability.md` to run just the check.
The second command runs marked tests in `tests/`. The third measures performance separately.
Use `uv run pytest` for the full suite, including any tests without that marker.

## Worked example from M0

1. [PRD-001](../prds/PRD-001-project-scaffolding.md) identifies the package and
   tooling work. The [installed-package story](../stories/US-001-installed-package.md)
   links to it through `prd: PRD-001`.
2. In that story, `US-001.AC1` requires the module version to match the installed
   distribution. The [package test](../../tests/unit/test_package.py) marks the
   assertion it already makes:

   ```python
   @pytest.mark.req("US-001.AC1")
   def test_version_matches_the_installed_distribution():
       assert getattr(aegis, "__version__", None) == metadata.version("aegis-voynan")
   ```

3. In the generated matrix, find the row for `US-001.AC1`. It identifies `US-001`,
   `PRD-001` and the marker in `tests/unit/test_package.py`. To rerun just that
   assertion, use its pytest node ID:

   ```sh
   uv run pytest tests/unit/test_package.py::test_version_matches_the_installed_distribution
   ```

| Existing suite | Story | What the assertions cover |
| --- | --- | --- |
| [Installed package](../../tests/unit/test_package.py) | [US-001](../stories/US-001-installed-package.md) | Version, import cost, attribute lookup and typing |
| [Hypothesis profiles](../../tests/unit/test_hypothesis_profiles.py) | [US-002](../stories/US-002-hypothesis-profiles.md) | CI/nightly settings, defaults, selection and invalid names |
| [Coverage tool](../../tests/unit/test_coverage_gates.py) | [US-003](../stories/US-003-coverage-gates.md) | Per-file thresholds, incomplete data and unusable reports |

The M0 baseline has 14 automatic criteria across these three stories. Pytest collects
24 cases for M0 because `test_rule` exercises one criterion with 11 parameter sets.
Its marker covers the parametrized function once in the matrix. The coverage tests
use synthetic reports to exercise the gate itself. The cryptographic vectors and
invariants for later milestones are described in the [testing strategy](../tests.md).

## M1 pure core

[PRD-002](../prds/PRD-002-pure-core.md) adds 20 criteria. Each story includes
the corresponding import check from [test_purity.py](../../tests/invariants/test_purity.py).

| Contract | Where to look |
| --- | --- |
| [US-004 — Structured errors](../stories/US-004-structured-errors.md) | [Error families, metadata, rendering and worker round-trips](../../tests/unit/test_errors.py) |
| [US-005 — Exact headers](../stories/US-005-exact-headers.md) | [Literal layouts and rejection order](../../tests/unit/test_format.py), [header properties](../../tests/property/test_format.py) |
| [US-006 — Canonical context](../stories/US-006-canonical-context.md) | [Encoding and rejection tables](../../tests/unit/test_context.py), [typed round-trip and digest](../../tests/property/test_context.py) |

## M2 cryptographic primitives

[PRD-003](../prds/PRD-003-crypto-primitives.md) adds twelve criteria. The
[envelope tests](../../tests/unit/test_envelope.py) pin independently calculated local payloads.
The [stream unit tests](../../tests/unit/test_stream.py) pin indexed bytes and the exact EOF
classes. The [properties](../../tests/property/test_stream.py), [mutation cases](../../tests/adversarial/test_stream.py)
and [I/O invariants](../../tests/invariants/test_stream_io.py) exercise the sequential entry points.
M8 added US-008.AC8, which the [final-flag suite](../../tests/adversarial/test_final_flag.py) verifies.

## M3 public API

[PRD-004](../prds/PRD-004-public-api.md) adds 23 criteria. Include both roots in
the checker command above to verify the [NFR-002 measurement](../../benchmarks/bench_small.py).
The benchmark records one call per sample and writes percentiles to `extra_info`.

| Story | Where to start |
| --- | --- |
| [US-009](../stories/US-009-key-configuration.md) | [Key configuration and protocol](../../tests/unit/test_keys.py) |
| [US-010](../stories/US-010-inspect-container.md) | [Size rules](../../tests/unit/test_info.py) and [inspection I/O](../../tests/invariants/test_inspect_io.py) |
| [US-011](../stories/US-011-vault.md) | [Order and custody](../../tests/unit/test_vault.py), [round trips](../../tests/property/test_vault.py), [streaming](../../tests/invariants/test_vault_io.py) and [path replacement](../../tests/invariants/test_path_output.py) |
| [US-012](../stories/US-012-public-readers.md) | [Lifetime](../../tests/unit/test_readers.py), [equivalence](../../tests/property/test_readers.py) and [random access cost](../../tests/invariants/test_reader_io.py) |
| [US-013](../stories/US-013-public-contract.md) | [Exports](../../tests/unit/test_package.py), [sharing and redaction](../../tests/invariants/test_public_vault.py), [layers](../../tests/invariants/test_purity.py) and [memory](../../tests/invariants/test_memory.py) |

## M4 format compatibility

[US-014](../stories/US-014-frozen-vectors.md) covers the inventory, byte-for-byte
writer, two public reading paths and exact negative diagnoses. Its four markers
live in the [wheel-compatible test module](../../tests/unit/test_frozen_vectors.py).
The short-tail regression also verifies the existing `US-012.AC3` reader contract.

## M5 rotation

[US-015](../stories/US-015-streaming-rewrap.md) links [custody selection](../../tests/unit/test_rewrap.py)
and [stream handling](../../tests/invariants/test_rewrap_io.py).
The [memory checks](../../tests/invariants/test_memory.py) cover all three custody modes under US-013.AC5.

[US-016](../stories/US-016-in-place-rotation.md) covers [in-place rotation](../../tests/unit/test_rotate.py),
[recovery](../../tests/unit/test_rotation_recovery.py), [write ordering and exact I/O](../../tests/invariants/test_rotate_io.py)
and [process interruption](../../tests/invariants/test_rotation_process.py).
The [P8 benchmark](../../benchmarks/bench_rotate.py) traces to
[NFR-003](../requirements/non-functional.md#nfr-003--measure-rotation-cpu-cost).

## M8 benchmarks

The [quality requirements](../requirements/non-functional.md) map to seven
measurements across five files. Read `benchmarks[].extra_info` in the JSON
using the [measurement guide](../performance.md#5-how-it-is-measured).

| Requirement | Benchmark | Measurements |
| --- | --- | --- |
| NFR-002 | [Small payloads](../../benchmarks/bench_small.py) | P5 seal and open, relative to `cryptography` on the same container |
| NFR-003 | [Rotation](../../benchmarks/bench_rotate.py) | P8 header change |
| NFR-004 | [Throughput](../../benchmarks/bench_throughput.py) | P1 and P2 seal and open, relative to `cryptography` on the same job |
| NFR-005 | [Parallel sealing](../../benchmarks/bench_parallel.py) | P11 four whole seals relative to `cryptography` on the same job |
| NFR-006 | [Fresh imports](../../benchmarks/bench_import.py) | P13 median import time, with `cryptography` alone as a reference |

P12 runs on every PR. [`test_public_surface_imports`](../../tests/unit/test_package.py)
checks whether importing the package loads Click or the CLI. P13 times only
the import inside each new interpreter.

## Add a criterion or extend a test

1. Find the normative section that specifies the behaviour. Add a criterion to the
   appropriate [story](../stories/README.md), or use the
   [template](../_templates/story.md) for a new one. Keep the filename and YAML
   `id` in agreement and link the story to an existing PRD. Write each criterion on
   its own line in the form `- **US-NNN.AC1** — observable result`.
2. Run the checker. A new automatic criterion should report `has no test`.
3. Write or identify the assertion that demonstrates that result. Place a literal
   marker above its test function, with the call and quoted IDs on **one line**.
   A test may also verify a cross-cutting requirement. For example,
   `@pytest.mark.req("US-003.AC1", "NFR-001")` links the coverage gate to its
   [per-file policy](../requirements/non-functional.md). Use the specific AC ID
   when claiming coverage of a criterion. For a behaviour change, follow the
   [test-first workflow](../contributing.md#4-tests-a-pr-must-carry).
4. Run both commands above. Check the matrix location against the assertion.
   The checker scans source text. It can see marker-shaped text in comments and
   cannot confirm that an assertion executes, passes or proves the claim.
   An unmarked test adds nothing to the matrix. NFRs can appear with an empty
   test column without failing the check.

## Read a failure

| Diagnostic or symptom | What to check |
| --- | --- |
| `has no test` | Confirm the full AC ID, a one-line decorator, and that the file is under the supplied `--tests` path. |
| `unknown requirement ID` | Check the definition, spelling and `--docs` path. Define NFRs as headings in a Markdown file under `docs/requirements/`. |
| Duplicate ID, filename or front matter error | Check the filename, the YAML block and the [schemas](../../tools/trace-check/schemas/). Give a new contract an unused ID. |
| `folder has no README.md` | Add the folder's purpose and navigation. The checker skips `docs/dev/` and `docs/_templates/`. |
| `0/0 criteria` | Confirm the working directory and input roots. A scan can exit successfully with no recognized stories. |
| A missing ADR in the matrix | Follow the [decision log](../decisions.md). Its consolidated records are cited with Markdown links. |

A checker error returns exit code 1. A genuinely manual criterion uses
`- **US-NNN.AC1** [manual] — observable result`. Record its verification evidence
in the review. The current M0 criteria all have executable tests.

## M6 command-line interface

[PRD-007](../prds/PRD-007-cli.md) covers the public key operations and CLI.
[US-017](../stories/US-017-cli-key-methods.md) links [KEK generation](../../tests/unit/test_vault.py),
[local source composition and caller files](../../tests/unit/test_keys.py).
The [consumer probe](../../tests/unit/test_package.py) checks all three signatures.

[US-018](../stories/US-018-cli-entry.md) covers [entry points and KEK generation](../../tests/integration/test_cli_entry.py),
[inspection and exit codes](../../tests/integration/test_cli_inspect.py),
[exact inspection I/O including buffered redirection](../../tests/invariants/test_inspect_io.py) and
[public adapter imports](../../tests/invariants/test_purity.py).

[US-019](../stories/US-019-cli-streams.md) exercises [binary pipes, mixed key sources,
typed context and output failures](../../tests/integration/test_cli_streams.py).

[US-020](../stories/US-020-cli-files.md) covers [exclusive ciphertext, authenticated
replacement, path aliases and raw caller keys](../../tests/integration/test_cli_files.py).
[Output invariants](../../tests/invariants/test_cli_output.py) exercise reservation,
write, flush and close failures, including replacement of a pending file.

[US-021](../stories/US-021-cli-rotation.md) links [rotation from the shell](../../tests/integration/test_cli_rotation.py)
to M5 record preservation, recovery before classification, ordered tree visits,
skip reports, traversal errors, early stop and the first failure's exit code.
