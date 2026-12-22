---
id: PRD-007
title: M6 command-line interface
status: approved
owner: Aegis maintainers
---

# PRD-007 — Operate on v1 files from the shell

Developers and operators can generate a local key, seal and open binary
streams, inspect a file without keys and rotate a local file or tree.
The adapter uses only the public Python API. Scripts can rely on the
[exit codes and command contract](../architecture.md#12-the-cli).
[M6](../roadmap.md#m6--cli) defines the evidence required for completion
under [ADR-0058](../decisions.md#adr-0058-develop-and-assess-m6-on-its-own-acceptance-criteria).
