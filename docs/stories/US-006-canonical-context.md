---
id: US-006
title: Reproduce canonical context bytes
prd: PRD-002
---

# US-006 — Reproduce canonical context bytes

Callers need the same [canonical bytes](../file-format.md#5-canonical-serialization-of-context)
for sealing and unsealing. The [accepted types](../decisions.md#adr-0033-context-values-must-have-an-exactly-accepted-type)
keep conversion explicit and distinguish values that compare equal in Python.

- **US-006.AC1** — Length prefixes count encoded bytes, permit 0 through 2³² − 1 and reject overflow for either field with `UsageError`.
- **US-006.AC2** — All five value types have the exact tagged encoding in format § 5. Empty context encodes to empty bytes. Out-of-range integers raise `UsageError`.
- **US-006.AC3** — A non-mapping, invalid key or value, subclass or lone surrogate raises `UsageError` with a field, reason and appropriate type advice. Rejections do not render caller data.
- **US-006.AC4** — Entries sort by UTF-8 key bytes without mutating the mapping. Distinct tags, key boundaries and Unicode sequences produce distinct encodings.
- **US-006.AC5** — `context_hash` returns the 32-byte SHA-256 of the NUL-terminated context label followed by the canonical bytes, even for empty input.
- **US-006.AC6** — An independent decoder recovers every key and its exact value type and bytes. Reversing insertion order leaves the encoding unchanged.
- **US-006.AC7** — Within Aegis, `context.py` may import only `errors` and `format`. It uses `hashlib.sha256` and imports none of `os`, `random`, `secrets` or the external `cryptography` package.
