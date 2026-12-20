---
id: US-015
title: Stream a replacement container
prd: PRD-006
---

# US-015 — Stream a replacement container

Follow the [streaming output contract](../decisions.md#adr-0053-always-emit-a-complete-copy-on-successful-rewrap).

- **US-015.AC1** — With a previous local key, return `rotated` without recovery, change only the record and allow opening with the primary alone.
- **US-015.AC2** — Verify the stored key ID, payload and commitment before output. Reject incompatible capacity, invalid new wraps and unavailable keys. Preserve provider failures.
- **US-015.AC3** — Copy current and caller-held containers in full without wrapping again. Verify the current record and skip provider calls for caller-held input.
- **US-015.AC4** — Use bounded forward-only binary I/O, drain partial writes and leave both streams open. Copy damaged body bytes without decrypting. Reject aliasing and invalid I/O and propagate operational errors.
