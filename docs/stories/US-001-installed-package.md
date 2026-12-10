---
id: US-001
title: Inspect the installed Python package
prd: PRD-001
---

# US-001 — Inspect the installed Python package

A developer installing `aegis-voynan` needs version information and accurate type
information under the import name `aegis`. The [M0 checklist](../dev/v1-todo.md)
records the lazy version attribute and the typing marker.

- **US-001.AC1** — Reading `aegis.__version__` returns the installed distribution version.
- **US-001.AC2** — Importing `aegis` in a fresh interpreter leaves `importlib.metadata` unloaded.
- **US-001.AC3** — Accessing an unknown module attribute raises `AttributeError`.
- **US-001.AC4** — The installed package contains the `py.typed` marker.
- **US-001.AC5** — In strict mode mypy accepts the version as a string and reports an unknown module attribute as `attr-defined`.
