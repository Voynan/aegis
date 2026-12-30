---
id: US-004
title: Diagnose failures using structured exceptions
prd: PRD-002
---

# US-004 — Diagnose failures using structured exceptions

Callers can branch on the [error hierarchy](../architecture.md#9-error-model)
and fields without parsing text. [Key sources](../architecture.md#6-the-custody-seam)
use the same exceptions. [Secret hygiene](../security.md#7-secret-hygiene-in-the-library)
applies to all diagnostics.

- **US-004.AC1** — Each documented exception has the exact parent in architecture § 9. `KeyMismatch`, `ContextMismatch` and `TruncatedFile` are caught by `UnsealFailed`.
- **US-004.AC2** — Format failures expose `reason`, the failing field for a malformed header and the version and optional suite for an unsupported format, including suite zero. The message advises an upgrade only for a version or suite that this library may be too old to know.
- **US-004.AC3** — `UnknownKek` retains file ID, available IDs and optional custody. Body errors distinguish authentication, a context mismatch, truncation and only the two `KeyMismatch` reasons `unwrap` and `commitment`.
- **US-004.AC4** — Configuration and usage errors identify field and reason. Type errors supply applicable conversion hints. Rendered exceptions never echo rejected data or untrusted reason codes.
- **US-004.AC5** — `errors.py` imports no Aegis sibling and stays free of environment, randomness and cryptography dependencies. The import check rejects wildcard imports even from allowed siblings.
- **US-004.AC6** — A failure crossing the [process boundary](../architecture.md#8-concurrency) retains its exact exception class, constructor diagnostics and structured attributes.
