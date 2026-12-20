---
id: PRD-006
title: M5 wrapping key rotation
status: approved
owner: Aegis maintainers
---

# PRD-006 — Rotate the wrapping key of a v1 file

Applications with the prior key can move a file to the primary key while
preserving its immutable core and encrypted body. [M5](../roadmap.md#m5--rotatepy)
and [format § 6.4](../file-format.md#64-rotation) define the boundary.
