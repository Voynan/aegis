---
id: US-014
title: Reproduce and open the reference containers
prd: PRD-005
---

# US-014 — Reproduce and open the reference containers

Version 1 was never released and has no reader. Its frozen file only proves that Aegis refuses it.
The version 2 corpus is frozen since 2026-12-30. Aegis writes and opens it.

- **US-014.AC1** — The v1 JSON has the reviewed SHA-256 on every platform, and every container in it that names version 1 is refused with `UnsupportedVersion`.
- **US-014.AC2** — The frozen version 2 corpus has the pinned SHA-256 on every platform, equals the output of its generator and shares no key with version 1. It covers every required size, custody mode, typed and empty context, both limits of an external record, the limits of the context values, and rejection in the [inventory](../tests.md#3-layer-1--frozen-vectors-kat). Fixed inputs reproduce the exact derived body key, nonce prefix, commitment, context tag and whole container.
- **US-014.AC3** — Public readers recover the reference plaintext in all three custody modes on sequential and seekable sources.
- **US-014.AC4** — Both reader paths reject the published negative inputs with the exact documented exception class.
- **US-014.AC5** — A case of 300 chunks fails for a decoder whose counter stops at 1 or wraps at 256. Aegis writes and opens it.
