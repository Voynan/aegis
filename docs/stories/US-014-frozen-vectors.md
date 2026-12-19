---
id: US-014
title: Reproduce and open v1 reference containers
prd: PRD-005
---

# US-014 — Reproduce and open v1 reference containers

- **US-014.AC1** — The v1 JSON has the reviewed SHA-256 on every platform. The corpus identifies its version and freeze policy and covers every required size, custody mode, typed and empty context, and rejection in the [inventory](../tests.md#3-layer-1--frozen-vectors-kat).
- **US-014.AC2** — Fixed inputs reproduce the exact derived body key, nonce prefix, commitment and whole container.
- **US-014.AC3** — Public readers recover the reference plaintext in all three custody modes on sequential and seekable sources.
- **US-014.AC4** — Both reader paths reject the published negative inputs with the exact documented exception class.
