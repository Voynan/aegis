# Development records

The [v1 checklist](v1-todo.md) records milestone status and evidence. The
[Django adapter plan](v2-django.md) covers V2. These are working documents.
The [design documents](../README.md) govern the library's behaviour.

Milestone specs and implementation plans under `superpowers/`, personal notes
and the developer diary stay local under [ADR-0039](../decisions.md#adr-0039-milestone-specs-and-plans-are-local-working-files).
Use the [roadmap](../roadmap.md) for the definition of done.
The [M2 implementation review](m2-implementation-review.md) identifies the
reviewers and the source at closure. The
[M3 test map](../testing/trace-check.md#m3-public-api) links the public contracts
to their tests and benchmark. The [M4 review record](m4-vector-review.md)
identifies the accepted reference, its commit and digest, the reviewers and the checked offsets.
The [milestone validation](milestone-validation.md) records the 2026-12-24 closure
of M2–M4 and the earlier M0–M4 checks.
The [M8 mutation review](m8-mutation-review.md) accounts for all four modules of the format and for five more.
The [benchmark results](../performance.md#hosted-evidence) met every objective on 2026-12-27.
Three later runs missed the import time on slow macOS hosts. The
[final review record](m8-public-review.md) has the verdicts, the answer to every finding and the maintainer's own review.
All reports are here. The three AI reviewers of the first two rounds got the same prompt, and a
[third round](m8-public-review.md#third-round) covered the last corrections.
