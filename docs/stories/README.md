# Acceptance criteria

Each file describes observable behaviour for a library user or contributor. The
`prd` field identifies the milestone brief. A criterion's stable ID connects its
wording to the pytest functions that exercise it.

| Contract | Who relies on it |
| --- | --- |
| [US-001 — Inspect the installed Python package](US-001-installed-package.md) | Python developers and type checkers |
| [US-002 — Select a Hypothesis profile](US-002-hypothesis-profiles.md) | Contributors running the suite locally or in CI |
| [US-003 — Check coverage evidence](US-003-coverage-gates.md) | Maintainers reviewing a change |
| [US-004 — Structured exceptions](US-004-structured-errors.md) | Library callers and key source authors |
| [US-005 — Exact headers](US-005-exact-headers.md) | Readers and writers of the v2 format |
| [US-006 — Canonical context](US-006-canonical-context.md) | Callers reproducing context for an existing file |
| [US-007 — Local envelope](US-007-local-envelope.md) | Key custody and rotation callers |
| [US-008 — Authenticated stream](US-008-authenticated-stream.md) | Forward-only consumers and indexed readers |
| [US-009 — Configure key custody](US-009-key-configuration.md) | Python library users and maintainers |
| [US-010 — Inspect an untrusted container](US-010-inspect-container.md) | Python library users and maintainers |
| [US-011 — Seal and open files with a shared vault](US-011-vault.md) | Python library users and maintainers |
| [US-012 — Read sealed containers and authenticated plaintext](US-012-public-readers.md) | Python library users and maintainers |
| [US-013 — Use the typed public API across threads](US-013-public-contract.md) | Python library users and maintainers |
| [US-014 — Reproduce and open the reference containers](US-014-frozen-vectors.md) | Independent implementers and release maintainers |
| [US-015 — Stream a replacement container](US-015-streaming-rewrap.md) | Object storage callers |
| [US-016 — Rotate a file in place](US-016-in-place-rotation.md) | Filesystem callers |
| [US-017 — Prepare keys through the public API](US-017-cli-key-methods.md) | Python and CLI callers |
| [US-018 — Invoke Aegis, generate keys and inspect files](US-018-cli-entry.md) | CLI users and maintainers |
| [US-019 — Seal and open binary streams](US-019-cli-streams.md) | Shell and Python callers |
| [US-020 — Protect named data and caller key files](US-020-cli-files.md) | CLI callers using paths |
| [US-021 — Rotate local files and trees from the CLI](US-021-cli-rotation.md) | Operators changing the active local KEK |

Use the [story template](../_templates/story.md) for a new contract and the
[trace-check guide](../testing/trace-check.md) to link it to a test.
