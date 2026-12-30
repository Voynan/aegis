# M8 final review

**Pending on 2026-12-27.** Three AI reviews and the maintainer's own replace the public
review that this file first planned ([ADR-0073](../decisions.md#adr-0073-release-10-on-three-ai-reviews-and-the-maintainers-own)).
No invitation was sent. One outside comment covers an earlier `stream.py`
([partial feedback](#partial-feedback)).

| Reviewer | Tool | Effort | Status |
| --- | --- | --- | --- |
| Claude Opus 5.6 | Claude Code | max | report received 2026-12-27 |
| GPT 6.3 Astra | Codex | high, by token limit | report received 2026-12-27 |
| Grok 4.7 | Grok | not recorded | report received 2026-12-27 |
| Kaio Vinícios, maintainer | — | — | pending |

Each model got the [same prompt](v1-review-prompt.md) and no access to the other reports. The
GPT report could not confirm its own model name or effort, so both come from the maintainer. The
findings are being answered. The reports stay out of Git until every finding that may be a
vulnerability is fixed.

## Scope

The snapshot is [`ac511a1e7107a7ff7a2930dc85ecf61c0e183ee4`](https://github.com/Voynan/aegis/commit/ac511a1e7107a7ff7a2930dc85ecf61c0e183ee4),
the tip of `main` on 2026-12-27. The three files match the Git objects below.

| Artifact | Git blob |
| --- | --- |
| [Stream](https://github.com/Voynan/aegis/blob/ac511a1e7107a7ff7a2930dc85ecf61c0e183ee4/src/aegis/stream.py) | `c39f024e336721d68b75f230cd7aa05e856b86fa` |
| [Envelope](https://github.com/Voynan/aegis/blob/ac511a1e7107a7ff7a2930dc85ecf61c0e183ee4/src/aegis/envelope.py) | `43b0f8425f215f225789801dc75f93cddb6c1813` |
| [File format](https://github.com/Voynan/aegis/blob/ac511a1e7107a7ff7a2930dc85ecf61c0e183ee4/docs/file-format.md) | `c12c3b6fd7e439f9674f854cf975b9f08d2e2b20` |

It replaces `ac8e65d8be8f82c17e6fd2fde2092880794664d5`. Since then:

- `stream.py` reads one block ahead
  ([ADR-0070](../decisions.md#adr-0070-read-one-block-ahead)) and handles each block with
  less work ([ADR-0072](../decisions.md#adr-0072-make-each-block-cheaper-without-moving-a-check)).
- `file-format.md` changed in two places, § 6.1 on reading ahead and § 7.1 on memory.
  Neither changes the v1 bytes, and the frozen vectors are the same.
- `envelope.py` did not change.

The [M2 implementation review](m2-implementation-review.md) covers this `envelope.py`, but an
earlier `stream.py` and `file-format.md`.
The earlier [draft format feedback](../decisions.md#adr-0044-defer-further-public-format-review-requests),
M2 approval and [M4 vector review](m4-vector-review.md) have their own scope.
The [final review](../security.md#41-the-accepted-risk) is a release requirement. The project has had [no independent audit](../security.md#10-audit-status).

## Partial feedback

| Source | What was read | Finding | Format impact | Status |
| --- | --- | --- | --- | --- |
| [Pull request 39](https://github.com/Voynan/aegis/pull/39), account `cschanhniem`, 2026-12-26 | The diff, and `stream.py` at blob `7be5907e`, without running it | ADR-0070 did not say that sealing also waits for the next block | None | Confirmed on a pipe and documented before the merge ([reply](https://github.com/Voynan/aegis/pull/39#issuecomment-8107301522)) |

This comment does not cover the whole scope. It does not report reading `envelope.py` or the
whole of `file-format.md`, and `stream.py` changed again with ADR-0072.

## Second round

**Pending on 2026-12-30.** The first round led to format version 2 and to the decisions in
[ADR-0074](../decisions.md#adr-0074-bind-each-file-to-its-context-in-the-header) to
[ADR-0079](../decisions.md#adr-0079-settle-the-public-contract-of-10). Three AI reviews of the corrected code
come before the version 2 vectors are frozen. Each model gets the [second prompt](v1-review-2-prompt.md)
and no report of either round.

| Reviewer | Tool | Effort | Status |
| --- | --- | --- | --- |
| Claude | Claude Code | — | pending |
| GPT | Codex | — | pending |
| Grok | Grok | — | pending |
| Kaio Vinícios, maintainer | — | — | pending |

The snapshot is [`1719581690a274d97a30f4e41d60d41f236bea41`](https://github.com/Voynan/aegis/commit/1719581690a274d97a30f4e41d60d41f236bea41).

| Artifact | Git blob |
| --- | --- |
| [Stream](https://github.com/Voynan/aegis/blob/1719581690a274d97a30f4e41d60d41f236bea41/src/aegis/stream.py) | `c39f024e336721d68b75f230cd7aa05e856b86fa` |
| [Envelope](https://github.com/Voynan/aegis/blob/1719581690a274d97a30f4e41d60d41f236bea41/src/aegis/envelope.py) | `f203e9eb29bad36442b87092fa204ea3c626ba3b` |
| [File format](https://github.com/Voynan/aegis/blob/1719581690a274d97a30f4e41d60d41f236bea41/docs/file-format.md) | `a1e611b1f194575a688f144e18be4009725aed83` |
| [Candidate vectors](https://github.com/Voynan/aegis/blob/1719581690a274d97a30f4e41d60d41f236bea41/tests/candidate/generate_v2.py) | `ee55e37bf5b6c4892a929b03a47a4d5c407134b5` |

`stream.py` is the same file as in the first round. The candidate vectors are written by the script and
are not frozen.

## Evidence still needed

Record the model, tool, effort, date, revision and coverage of each report. Check all
three Git objects against
the release candidate and account for intervening changes. For each finding
record the affected artifact, format impact, safe reference, verified fix or
written response, and status. Keep sensitive details in the
[private reporting channel](../security.md#8-reporting-a-vulnerability).

The public issue list showed no open issues on 2026-12-27. Private status
remains unconfirmed. The maintainer still needs to confirm that no open
finding affects the format before M8 can close.
