---
id: US-009
title: Configure key custody
prd: PRD-004
---

# US-009 — Configure key custody

- **US-009.AC1** — Every local KEK is exactly 32 bytes, passes the documented entropy floor and is unique in the ring.
- **US-009.AC2** — Base64 input is strict. Only a file accepts one final LF or CRLF. Configuration failures have safe diagnostics and key-generation guidance.
- **US-009.AC3** — Construction snapshots all keys. Lookup by file ID selects the matching key or reports the configured IDs. Local source rendering redacts material.
- **US-009.AC4** — Applications can import all custody types and implement the external provider as a structural protocol.
