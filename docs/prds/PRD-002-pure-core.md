---
id: PRD-002
title: M1 pure core
status: approved
owner: Aegis maintainers
---

# PRD-002 — M1 pure core

The [M1 milestone](../roadmap.md#m1--the-pure-core-errors-format-context) gives
the later readers and writers three deterministic operations. Developers can
classify failures using the [error model](../architecture.md#9-error-model).
A reader can validate an exact [v1 header](../file-format.md#2-header) before
key selection. A writer can reproduce the same [context bytes](../file-format.md#5-canonical-serialization-of-context)
across calls. These operations require no stream, key source or random input.
