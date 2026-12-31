# Contributing

Aegis is a cryptography library, so the bar is different from an ordinary Python package:
a merged mistake is not a bug report, it is a CVE. The rules below exist to make that bar
explicit rather than intimidating.

Everything here applies to maintainers too.

---

## 1. Setup

```bash
git clone https://github.com/voynan/aegis && cd aegis
uv sync --locked --all-extras        # create .venv with every extra and the dev group
uv run pre-commit install

uv run pytest                        # the full suite
uv run pytest -m "not slow"          # skip the 512 MB memory invariants
uv run ruff check . && uv run ruff format --check .
uv run mypy                          # strict, on src/aegis (stack.md § 6.3)
uv run pytest --cov --cov-branch --cov-report=term-missing --cov-report=json
uv run python tools/coverage_gates.py
```

Run [the benchmark suite](testing/trace-check.md#m8-benchmarks) separately
when comparing performance. Include both `tests` and `benchmarks` in the
[traceability matrix](testing/trace-check.md#run-it-on-a-checkout).

Without `uv`: `python -m venv .venv`, then `pip install -e ".[cli]" --group dev`
(pip 25.1+). That gives you the latest compatible tools rather than the locked ones, so when
results differ, CI is the reference. Details: [stack.md § 6](stack.md#6-development-tooling).

If you add or upgrade a dependency, commit the updated `uv.lock` in the same PR.

See the [CI matrix](tests.md#9-ci) for the checks that run on each platform.
If a test passes locally on Linux and fails on Windows, check `os.replace`,
directory `fsync`, the availability of `os.pwrite` and binary file modes.

## 2. Before you open a pull request

- **Discuss format-touching changes first.** Anything that changes a byte on disk is a new
  format version, not a patch. Open an issue and expect it to become an
  [ADR](decisions.md).
- **Start a milestone with a spec and a plan.** Each milestone gets an approved spec and one or
  more approved plans, in the git-ignored `docs/dev/superpowers/`, before any code is written
  ([.claude/rules/milestone-specs-and-plans.md](../.claude/rules/milestone-specs-and-plans.md),
  [ADR-0039](decisions.md#adr-0039-milestone-specs-and-plans-are-local-working-files)).
  The rules in `.claude/rules/` bind people and agents alike.
- **One concern per PR.** A refactor and a behaviour change in the same diff cannot be
  reviewed for security.
- **No new dependency in the core.** The core has exactly one: `cryptography`. A PR adding
  a second needs to justify it as an ADR.

## 3. The rules that are not negotiable

1. **Do not invent cryptography.** Every primitive comes from `cryptography`. Every
   construction is published and cited. If a change requires a novel argument for why it is
   secure, it does not belong here.
2. **`tests/vectors/*.json` is read-only.** If your change makes a vector fail, your change
   is wrong. There is no `--update-vectors` flag and there will not be one
   ([file-format.md § 8](file-format.md#8-changing-this-format)).
3. **No blanket `except Exception`.** Catch what you can name.
4. **No secret in any string.** Not in a `repr`, a log record, an exception message, or a
   test failure message. There is a test for this; do not weaken it.
5. **Keep `stream.py` and `envelope.py` reviewable.** After formatting, check the
   [ADR-0068 limits](decisions.md#adr-0068-set-reviewability-limits-for-cryptographic-modules).
   Count all physical lines per file (≤ 200). For every function and method,
   including nested definitions, use Python's AST span `end_lineno - lineno + 1`
   (≤ 40). Ruff C901 checks complexity (≤ 10). Explain any new responsibility
   against the [module map](architecture.md#2-module-map) in the PR.
6. **Randomness stays in `vault.py`.** `format.py`, `context.py`, `envelope.py` and
   `stream.py` never call `os.urandom` and never touch the environment, and no key source ever
   generates a data key
   ([architecture.md § 4](architecture.md#4-the-purity-boundary-randomness-lives-at-the-edges)).
7. **The adapters import only the public API.** If `aegis.cli` — or, from V2,
   `aegis.contrib.django` — needs a private name, the public API is incomplete — fix that
   instead.

## 4. Tests a PR must carry

- A test that fails before your change and passes after it, written first: code here is built
  test-first ([.claude/rules/tdd-and-testing.md](../.claude/rules/tdd-and-testing.md)). Paste
  both outputs in the PR description.
- For anything touching `stream.py`, `envelope.py`, `format.py` or `context.py`: a
  **property** or a **negative vector**, not only an example. Examples cover the case you
  thought of; properties cover the ones you did not.
- Coverage gates still met **per file**: 100 % branch on `stream.py`, `envelope.py` and
  `format.py`, 95 % on `context.py` / `keys.py` / `readers.py` / `rotate.py`, 90 % elsewhere.
- Assert the specific exception class. `pytest.raises(AegisError)` is not a test.
- Never assert on a message string; errors carry structured attributes for that.

For a test that verifies a documented criterion, add the criterion's one-line
`pytest.mark.req` marker, run the checker and inspect the matching matrix row.
The [trace-check guide](testing/trace-check.md) walks through an existing M0 test.
The [testing strategy](tests.md) defines the required evidence for each layer.

## 5. Code style

- `ruff` decides formatting and lint. There is no style debate. The rule set, and which rule
  enforces which item of § 3, is in [stack.md § 6.3](stack.md#63-tool-configuration).
- A `# noqa` or `# type: ignore` names its code and gives a reason. A bare one fails lint.
- `mypy --strict` on `src/aegis/`. Public API fully annotated; `Protocol` for extension points.
- Names come from the domain: `seal`/`unseal`, `dek`, `kek`, `salt`, `commitment`,
  `body_key`, `nonce_prefix`, `custody`, `key_id`, `wrapped_dek`, `context`. Do not introduce a synonym for a term that already exists in
  [file-format.md](file-format.md).
- Comments explain **why**, not what. In `stream.py`, a comment explaining why a nonce is
  safe is worth more than the line it sits above.
- Docstrings on everything public, with the exception the caller should expect.

## 6. Documentation is part of the change

If your PR changes behaviour, it changes documentation in the same PR:

| You changed | Update |
|---|---|
| Anything on disk | [file-format.md](file-format.md) — and it needs a version byte |
| The public API | [usage.md](usage.md), the README, docstrings |
| Module boundaries | [architecture.md](architecture.md) |
| A directory, or where a kind of file lives | [structure.md](structure.md) |
| A security property, or an assumption | [security.md](security.md) |
| A dependency, a tool or a version floor | [stack.md](stack.md) |
| The hot path, buffering, or anything a benchmark measures | [performance.md](performance.md) |
| A load-bearing choice | a new ADR in [decisions.md](decisions.md) |
| A flow, a module boundary or the key hierarchy | also [diagrams.md](diagrams.md), so the pictures never contradict the text |
| A milestone task, or what blocks one | [dev/v1-todo.md](dev/v1-todo.md) |

## 7. Reviewing

A reviewer of a crypto-touching PR is expected to answer, in writing:

1. Can a nonce repeat under any interleaving of these changes?
2. Is every data key still drawn by `vault.py`, and is the key commitment still checked before
   the body?
3. Is every byte written to disk either authenticated, or pinned by an exact rule?
4. What does this do on a truncated, reordered or transplanted input?
5. Can key material reach a string?
6. Is the failure path as well tested as the success path?

While Aegis has one maintainer
([ADR-0038](decisions.md#adr-0038-one-maintainer-crypto-review-is-written-not-enforced-at-merge)),
no approval is required to merge. Instead, a pull request that touches `stream.py`,
`envelope.py`, `format.py`, `keys.py`, `readers.py`, `rotate.py` or the format answers these
six questions in its description. For M2, cite the [implementation review](dev/m2-implementation-review.md)
accepted under [ADR-0067](decisions.md#adr-0067-accept-the-m2-implementation-review).
For M4, cite the [vector validation record](dev/m4-vector-review.md) accepted under
[ADR-0052](decisions.md#adr-0052-accept-the-m4-vector-review). Each record identifies
the sole human reviewer and the three AI reviews for that milestone.
Once a second person has write access, those
paths will need two approvals, one of them from a maintainer, enforced through `CODEOWNERS` and
the `main` ruleset.

## 8. Commits and PRs

### Prepare an atomic commit

Write [Conventional Commits](https://www.conventionalcommits.org) in English.
Choose a type such as `feat`, `fix`, `docs`, `test`, `refactor`, `chore` or `build`.
Use an imperative subject of at most 72 characters, including the type and optional
scope. Explain why the change is needed in the body and reference its issue or ADR.
Mark a public API break with `!` or a `BREAKING CHANGE:` footer.
Rebase on `main` and keep history linear.

```text
feat(format): validate and serialize exact headers

Keep the caller in control of stream reads. Reject trailing bytes so
an accidental read into the body is visible immediately (ADR-0042).
```

Stage the paths or hunks for one responsibility. Check `git diff --cached` for
unrelated changes and missing tests or docs. The [local hooks](../.pre-commit-config.yaml)
check and format Python files and check the lock when its inputs change. If a hook
reformats a file, review the diff and stage the intended changes again.
Keep [local working files](decisions.md#adr-0039-milestone-specs-and-plans-are-local-working-files)
out of the commit.

### What reviewers check

- Keep each PR independently testable. Include the applicable [documentation updates](#6-documentation-is-part-of-the-change)
  and the reason for the change. Give each of `format.py`, `envelope.py` and `stream.py`
  its own [plan and PR](../.claude/rules/milestone-specs-and-plans.md).
- For code changes, paste the actual failing and passing test output in the PR.
  Check the [property or negative vector requirements](#4-tests-a-pr-must-carry).
  Run [trace-check](testing/trace-check.md) and verify each new test's file and
  marker line under the correct ID in the generated matrix.
- For the paths in [§ 7](#7-reviewing), answer all six questions in the PR
  description. Cite the M2 implementation review or the M4 vector validation
  record as applicable.
- For a Python dependency update, include the updated `uv.lock`. We recommend
  running the [Nightly audit](../.github/workflows/nightly.yml) on the full lock
  before merging. The [release workflow](../.github/workflows/release.yml)
  requires this audit to pass before building the package.

### What GitHub enforces on main

The [active ruleset](https://github.com/Voynan/aegis/rules/26079166) applies to the
default branch. These settings were checked on 2026-12-11. To verify the effective
rules again, run `gh api repos/Voynan/aegis/rules/branches/main`.

| Condition | GitHub setting |
| --- | --- |
| Integration | A PR targeting `main` is required. No bypass actors are configured. |
| Checks | GitHub Actions must report success for `ci-ok`. The ruleset allows a branch behind the base. |
| Review | Zero approvals while there is one maintainer ([ADR-0038](decisions.md#adr-0038-one-maintainer-crypto-review-is-written-not-enforced-at-merge)). Neither a code owner approval nor resolution of every thread is required by GitHub. |
| History | Linear history only. Rebase and squash are allowed. Merge commits, force pushes and deletion of `main` are blocked. |
| Commit metadata | The ruleset does not check the subject or require signed commits. [Release tags](#9-releasing) require signatures. |

The [CI workflow](../.github/workflows/ci.yml) runs on PRs and pushes to `main`.
`ci-ok` combines Ruff, mypy, zizmor, the [test matrix](tests.md#9-ci), dependency
floor tests, per-file coverage and the frozen-vector guard. Reviewers check the
written evidence and traceability separately. The nightly audit runs independently.

### Recommended sequence for dependent PRs

1. Rebase on the current `main` before publishing. Start with the prerequisite
   change. Keep unrelated repairs in a separate PR.
2. Check the PR's base, changed files and latest commit. Wait for CI to finish
   and confirm that `ci-ok` passed on that commit. If the head changes, review
   the new diff and wait for fresh results.
3. Prefer **Rebase and merge** to preserve atomic commits. **Squash and merge**
   also fits when the PR should become one commit. Check the resulting commit
   on `main` and its push workflow.
4. Start the next branch from the updated `main`. If the work already exists
   locally, cherry-pick only the next commit. Test that branch on its own.
   Record milestone completion with the last change that meets the definition of done.

M1 followed this order. The [lock repair](https://github.com/Voynan/aegis/pull/17)
landed first, followed by [errors](https://github.com/Voynan/aegis/pull/18),
[headers and their written review](https://github.com/Voynan/aegis/pull/19)
and [context and milestone evidence](https://github.com/Voynan/aegis/pull/20).

## 9. Releasing

1. Every gate green on every matrix cell, including the slow invariants.
2. Frozen vectors pass **against the built wheel**, not only the source tree.
3. The benchmarks meet every objective on both reference runners for the candidate
   ([performance.md § 6](performance.md#6-gates)). Start a runner again when `valid_host` is false in its `bench.json`. `release.yml` does not wait for that run, so
   read it before approving the `pypi` environment.
4. CHANGELOG updated; version bumped per SemVer.
5. Tag on a commit of `main`, signed by the maintainer with the release key ([ADR-0091](decisions.md#adr-0091-sign-release-tags-with-an-ecdsa-p-384-key)). Before the push, `git tag -v`
   must name the release key, ECDSA with the fingerprint
   `SHA256:L/EZXvaXAkt0VBPMrWPJXOdLSDES8eKX1crS3km72zQ`; CI publishes via PyPI trusted publishing (OIDC). No human holds
   a token. `release.yml` refuses a commit that is not on `main` or whose own `ci-ok` did not pass.
   A run on the pull request does not count, because a rebase merge makes a new commit. Only the last
   commit of a merge gets a run. The check catches mistakes: a tag runs the `release.yml` of its own
   commit, which could lack it. Confirm the commit yourself before you approve the `pypi` environment.
6. `verify-published` passes on every cell. It installs `aegis-voynan==<version>` from PyPI with `pip` in an empty
   environment, checks that the wheel is the tested one, and re-runs the vectors. Run a cell again when the cause is
   outside Aegis, such as a missing runner. If the release is at fault, yank it on PyPI and correct it in the next
   patch release: PyPI never accepts the same version twice. After a yank, `pip` offers the release before it.
   Only one release runs at a time, and a cell can wait long for a runner. If a security release has to start, cancel
   the older run first. That is harmless once its `publish` job has finished.

Before 1.0, three AI reviews and the maintainer's own review of `stream.py`, `envelope.py` and the
format are a release blocker ([ADR-0073](decisions.md#adr-0073-release-10-on-three-ai-reviews-and-the-maintainers-own)).

## 10. Security issues

**Do not open a public issue.** Use GitHub's private advisory flow — see
[security.md § 8](security.md#8-reporting-a-vulnerability). Acknowledgement within 72 hours,
assessment within 7 days, coordinated disclosure within 90.

## 11. Conduct and licensing

Be direct about code and generous about people. Technical disagreement is expected; it gets
resolved with an argument or an ADR, not by seniority.

By contributing you agree that your contribution is licensed under the MIT license
([`LICENSE`](../LICENSE), [ADR-0009](decisions.md#adr-0009-mit-license)).
