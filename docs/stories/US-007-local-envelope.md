---
id: US-007
title: Derive and wrap per-file keys
prd: PRD-003
---

# US-007 — Derive and wrap per-file keys

The [v2 key hierarchy](../file-format.md#3-key-hierarchy) governs these operations.

- **US-007.AC1** — The schedule reproduces the four v2 outputs in order and redacts derived keys in ordinary rendering. A caller that needs only the commitment gets it without the other keys.
- **US-007.AC2** — Commitment comparison uses constant time and a mismatch raises `KeyMismatch(reason="commitment")`.
- **US-007.AC3** — The KEK ID and complete local payload match the A1 derivation for each committed DEK, including a shared KEK and salt. Rewrapping identical inputs reproduces the record.
- **US-007.AC4** — Local unwrap recovers the exact DEK and rejects an invalid or transplanted payload with `KeyMismatch(reason="unwrap")`.
- **US-007.AC5** — Envelope imports only format and errors within Aegis and draws no randomness.
- **US-007.AC6** — The context tag is HKDF-SHA256 over the DEK, with the salt, and `aegis-context-v2` followed by the context hash. It matches values computed without Aegis.
- **US-007.AC7** — The comparison of the context tag uses constant time, and a mismatch raises `ContextMismatch`.
- **US-007.AC8** — Keys inside Aegis render as redacted and behave as the same bytes.
