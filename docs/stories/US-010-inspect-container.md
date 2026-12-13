---
id: US-010
title: Inspect an untrusted container
prd: PRD-004
---

# US-010 — Inspect an untrusted container

- **US-010.AC1** — Read and validate the v1 prefix, core and declared record in stages. Leave the stream at the body.
- **US-010.AC2** — FileInfo is frozen. Size-derived estimates use the canonical v1 geometry. Impossible lengths retain container_size and set both counts to None and size_consistent to false.
- **US-010.AC3** — Inspection reads only header bytes on seekable inputs and counts blocking forward-only sources to EOF without closing them.
