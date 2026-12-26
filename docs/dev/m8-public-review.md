# M8 public review

**Pending on 2026-12-26.** The request is prepared locally. No invitation
has been sent for this pass. No venue, public response or independent
review of all three artifacts has been recorded. The maintainer owns
outreach in a [venue read by cryptographers](../roadmap.md#m8--documentation-and-public-review).

## Scope

**Superseded on 2026-12-26.** [ADR-0070](../decisions.md#adr-0070-read-one-block-ahead)
changed `stream.py` and two sentences of `file-format.md`, without changing the
v1 bytes. A new snapshot replaces the one below once the change is on `main`.
Send no invitation for the old one.

The superseded snapshot is [`ac8e65d8be8f82c17e6fd2fde2092880794664d5`](https://github.com/Voynan/aegis/commit/ac8e65d8be8f82c17e6fd2fde2092880794664d5).
The three files matched the Git objects below.

| Artifact at the superseded revision | Git blob |
| --- | --- |
| [Stream](https://github.com/Voynan/aegis/blob/ac8e65d8be8f82c17e6fd2fde2092880794664d5/src/aegis/stream.py) | `17f4f484b6554bfd2bdb59f425fafc4934bdc07e` |
| [Envelope](https://github.com/Voynan/aegis/blob/ac8e65d8be8f82c17e6fd2fde2092880794664d5/src/aegis/envelope.py) | `43b0f8425f215f225789801dc75f93cddb6c1813` |
| [File format](https://github.com/Voynan/aegis/blob/ac8e65d8be8f82c17e6fd2fde2092880794664d5/docs/file-format.md) | `a1bedaa920646b8dbcaf2969e7d94502ec77eb16` |

These blobs also appear in the [M2 implementation review](m2-implementation-review.md).
The earlier [draft format feedback](../decisions.md#adr-0044-defer-further-public-format-review-requests),
M2 approval and [M4 vector review](m4-vector-review.md) have their own scope.
The [independent public pass](../security.md#41-the-accepted-risk) remains
a release requirement. The project has had [no independent audit](../security.md#10-audit-status).

## Evidence still needed

Record the venue, public reference, date, reviewer attribution where available,
revision and explicit scope of each response. Check all three Git objects against
the release candidate and account for intervening changes. For each finding
record the affected artifact, format impact, safe reference, verified fix or
written response, and status. Keep sensitive details in the
[private reporting channel](../security.md#8-reporting-a-vulnerability).

The public issue list showed no open issues on 2026-12-26. Private status
remains unconfirmed. The maintainer still needs to confirm that no open
finding affects the format before M8 can close.
