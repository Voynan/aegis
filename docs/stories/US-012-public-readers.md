---
id: US-012
title: Read sealed containers and authenticated plaintext
prd: PRD-004
---

# US-012 — Read sealed containers and authenticated plaintext

- **US-012.AC1** — The lazy sealed reader agrees with push output for the same inputs. Its read-only receipt is None until EOF, including after early close.
- **US-012.AC2** — Opening a pipe validates the header and key immediately. Reads authenticate before returning plaintext, with no seeking, position or advertised size. A retry after a failed read cannot report successful EOF.
- **US-012.AC3** — Seekable open validates the last chunk and derives a read-only authenticated size using the exact EOF rules of format §6.3. For a short tail and an otherwise valid prefix, it raises the same exact error at open as a sequential reader raises on read. Reject an excessive chunk count before checking the tail. A source that shrinks after the open raises `TruncatedFile` when the missing part is read.
- **US-012.AC4** — Reads match plaintext slices at arbitrary positions. A relative seek stops at zero, and an offset must be an integer. Valid seekable open decrypts one chunk, and bounded reads meet P14.
- **US-012.AC5** — Both readers own the source after successful open. Bounded chunk iteration closes on exhaustion, failure or abandonment, including before the first read. A chunk may have any size from one byte. A closed reader refuses every use with `ValueError`.
- **US-012.AC6** — In caller custody, the sealed reader gives the data key once the first byte was read. Before that, and in the other custody modes, it is None.
