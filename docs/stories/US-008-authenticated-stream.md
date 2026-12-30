---
id: US-008
title: Authenticate a forward-only v2 body
prd: PRD-003
---

# US-008 — Authenticate a forward-only v2 body

Use the [chunk format](../file-format.md#4-chunks) and [sequential algorithm](../file-format.md#62-unsealing).

- **US-008.AC1** — Bounded reads accumulate across fragments and every write drains the supplied bytes. Invalid binary streams, over-reads, boolean write results and impossible byte counts raise `UsageError`.
- **US-008.AC2** — Indexed chunk authentication binds the prefix, big-endian counter, final flag and body AAD. Indices outside the limit raise `UsageError` on write or `UnsealFailed` on read.
- **US-008.AC3** — Lazy encryption yields canonical 64 KiB framing, one final tag on empty input, and a full final chunk at an exact multiple. A lowered counter limit is enforced.
- **US-008.AC4** — Sequential decryption authenticates before yielding and implements the complete EOF table, including the non-final retry and the empty-final rejection.
- **US-008.AC5** — Push operations round-trip across boundary sizes and short I/O. Body mutations fail with only an authenticated prefix delivered.
- **US-008.AC6** — P6 overhead is exact. P10 allows at most one further full block beyond the first in each direction. Hold at most two input blocks, and release the processed one before handing over its output. If the source fails during the look-ahead, the current block is withheld. Encryption allows writing the header before any plaintext read.
- **US-008.AC7** — The stream module draws no randomness and depends only on errors within Aegis.
- **US-008.AC8** — For every input length and read pattern, exactly one chunk carries the final flag, and it is the last. Any other combination of flags, every proper prefix, data after the final chunk and the output of an interrupted seal fail to open. The failure has the exact class of the EOF table, and only the authenticated prefix is delivered.
