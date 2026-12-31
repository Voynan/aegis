# Aegis documentation

The design documents below are normative unless a section says otherwise. Each
topic index points to the document that owns the contract. The original
design, working plans and diagrams are identified separately below.

## Find a document

| What are you here to do? | Start here |
| --- | --- |
| Understand the Python API, key custody or the bytes on disk | [API and format](api/README.md) |
| Review a design, dependency or performance target | [Architecture](architecture/README.md) |
| Check a security guarantee or report a vulnerability | [Security](security/README.md) |
| Find the rationale or alternatives behind a decision | [Decision register](decisions/README.md) |
| Set up a checkout or prepare a change | [Contributor guides](guides/README.md) |
| Find the tested contract for a milestone | [Milestone briefs](prds/README.md), [acceptance criteria](stories/README.md) and [quality requirements](requirements/README.md) |
| Run the tests or trace a requirement to an assertion | [Testing](testing/README.md) |
| Find current milestone work | [Development records](dev/README.md) |

## Reading order

| # | Document | Answers |
|---|---|---|
| 1 | [product.md](product.md) | What Aegis is, who it is for, what it promises and refuses |
| 2 | [diagrams.md](diagrams.md) | How it works, in pictures — the mechanism before the details; not normative |
| 3 | [architecture.md](architecture.md) | How the code is organised and why it is organised that way |
| 4 | [structure.md](structure.md) | Where every file and directory lives, and where a new one goes |
| 5 | [stack.md](stack.md) | Dependencies, tools and version policy, and why each was chosen |
| 6 | [file-format.md](file-format.md) | The byte-level format — the one artifact that cannot change |
| 7 | [security.md](security.md) | Threat model, guarantees, non-guarantees, disclosure |
| 8 | [usage.md](usage.md) | How a developer actually uses the library |
| 9 | [tests.md](tests.md) | The testing strategy — which is the argument for trusting the code |
| 10 | [performance.md](performance.md) | Performance objectives, how they are measured, what blocks a release |
| 11 | [decisions.md](decisions.md) | The decision log (ADRs), including rejected alternatives |
| 12 | [roadmap.md](roadmap.md) | Implementation milestones and what blocks 1.0 |
| 13 | [contributing.md](contributing.md) | How to work on this repository |

[initial-spec.md](initial-spec.md) is the original approved design spec (2026-09-07). It is
kept as a historical record and is **not** updated. Where these documents differ from it, they
say so explicitly and the reason is recorded in [decisions.md](decisions.md).

## Plans

Working plans live in [dev/](dev/). They are committed but **not normative**: when a plan and a
document above disagree, the document wins and the plan gets fixed.

| Plan | Answers |
|---|---|
| [dev/v1-todo.md](dev/v1-todo.md) | The working checklist for shipping 1.0, milestone by milestone |
| [dev/v2-django.md](dev/v2-django.md) | The plan for the Django adapter, after 1.0 |

Each milestone's approved spec and plans are written with the superpowers skills before any
code ([../.claude/rules/](../.claude/rules/)), in `dev/superpowers/`. They are local working
files and stay out of git, like the personal `dev/notes.md` and `dev/diary/`
([ADR-0039](decisions.md#adr-0039-milestone-specs-and-plans-are-local-working-files)).

## Status

Aegis is at version 1.0. The [changelog](../CHANGELOG.md) lists what each release contains.

It was built in milestones: the M0 tooling, [M1 pure core](prds/PRD-002-pure-core.md),
[M2 envelope and stream primitives](prds/PRD-003-crypto-primitives.md),
[M3 public API](prds/PRD-004-public-api.md) and the committed M4 v1 reference.
The [M4 review record](dev/m4-vector-review.md) identifies the reviewers, the accepted
artifact and its byte comparison results. The maintainer closed the
[M2 implementation review](dev/m2-implementation-review.md) on 2026-12-23.
[M2, M3 and M4 closed on 2026-12-24](dev/milestone-validation.md#closure-on-2026-12-24)
after both cryptographic modules met the [reviewability limits](decisions.md#adr-0068-set-reviewability-limits-for-cryptographic-modules).

Then came
[M5 rotation](architecture.md#55-rotation-m5) for [files and streams](usage.md#8-rotating-your-master-key).
[M5 closed on 2026-12-20](dev/v1-todo.md#m5--rotatepy) after the three-platform
checks passed under
[ADR-0057](decisions.md#adr-0057-assess-m5-on-its-own-acceptance-criteria).
It includes the [five M6 commands](usage.md#9-cli).
The [M6 CLI milestone](dev/v1-todo.md#m6--cli) closed on 2026-12-21 under
[ADR-0058](decisions.md#adr-0058-develop-and-assess-m6-on-its-own-acceptance-criteria).
[M8 documentation and public review](dev/v1-todo.md#m8--documentation-and-public-review)
closed on 2026-12-31, with the [mutation review](dev/m8-mutation-review.md) and the
[final review](dev/m8-public-review.md). The [performance checks](performance.md#hosted-evidence) are recorded, with two
objectives missed on a slow macOS host. The candidate of 1.0.0 is measured again before its release in
[M9](dev/v1-todo.md#m9--10). See the [v1 checklist](dev/v1-todo.md)
for status and the [traceability guide](testing/trace-check.md) for test evidence.

The design review of 2026-10-18 revised the format before the freeze
([ADR-0026](decisions.md#adr-0026-the-library-draws-every-data-key-key-sources-only-wrap-and-unwrap)
to [ADR-0033](decisions.md#adr-0033-context-values-must-have-an-exactly-accepted-type)):
- library-drawn data keys;
- a per-file salt with key commitment;
- a typed custody record that holds KMS wraps;
- provable truncation errors.

It also added pull-style and seekable readers, and moved the Django adapter to V2. Version 1 of the
format was frozen under [ADR-0013](decisions.md#adr-0013-freeze-the-format-at-milestone-m4) and never
released. Version 2 replaces it. Its [vectors](file-format.md#9-reference-vectors) are frozen since
2026-12-30.

## Open questions

Every question in [architecture.md § 16](architecture.md#16-open-questions) — Q1 to Q46 — is
decided or moved to the V2 plan. Q27–Q46 were raised by the review of 2026-10-18.

| Group | Questions | Where decided |
|---|---|---|
| Format (settled before the M4 freeze) | Q1, Q3, Q5, Q6, Q25, Q27, Q29–Q32, Q45 | ADR-0014, 0018, 0019, 0020, 0026–0030, 0033 |
| Public API and behaviour | Q7, Q10, Q12, Q20–Q23, Q26, Q36, Q38, Q40, Q46 | ADR-0026, 0031, 0032, 0036, 0037 |
| Keys and custody | Q2, Q28, Q33, Q37 | ADR-0015, 0029 |
| Rotation | Q8, Q9, Q11, Q15, Q43 | ADR-0035, 0053–0055 |
| CLI | Q13, Q14, Q24 | ADR-0036, 0059–0066 |
| Project and process | Q17, Q18, Q19, Q44 | ADR-0037, 0023, 0090 |
| Claims corrected | Q34, Q35 | security.md §§ 1, 3, 5.2 |
| Moved to V2 | Q4, Q16, Q39, Q41, Q42 | ADR-0034, [dev/v2-django.md](dev/v2-django.md) |

The maintainer tracks the early requests and the final review separately.

| Action | Due | Why |
|---|---|---|
| Publish the `0.0.0` placeholder that reserves `aegis-voynan` (Q18) | completed at M0 | [release evidence](dev/v1-todo.md#1-next-actions) |
| Early review of [file-format.md](file-format.md) (Q19) | No replies. Further early requests deferred indefinitely. | M2 used the agent’s format review under [ADR-0044](decisions.md#adr-0044-defer-further-public-format-review-requests). |
| [Final review](dev/m8-public-review.md) | completed at M8, 2026-12-31 | Three AI reviews and the maintainer's own, under [ADR-0073](decisions.md#adr-0073-release-10-on-three-ai-reviews-and-the-maintainers-own). |

Questions for the Django adapter (V2-Q1 to V2-Q7) live in [dev/v2-django.md](dev/v2-django.md).
