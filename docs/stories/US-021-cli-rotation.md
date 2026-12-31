---
id: US-021
title: Rotate local files and trees from the CLI
prd: PRD-007
---

# US-021 — Rotate local files and trees from the CLI

Follow [the command contract](../architecture.md#12-the-cli), [journal recovery](../decisions.md#adr-0054-reconcile-interrupted-rotation-before-a-new-write) and [the traversal policy](../decisions.md#adr-0066-traverse-rotation-trees-in-a-defined-order).

- **US-021.AC1** — Rotate one file using the local primary and optional older keys. Keep the core and body intact, report the outcome and recovery flag and verify current records. Skip caller and external custody. Distinguish a bad wrap (7), invalid arguments or data/key collisions (2), format errors (3), unknown local KEKs (4), configuration errors (5) and operational failures (6). Require a file name for single-file rotation. Protect the target, journal and key paths from conflicting redirections. Given a link, protect the journal beside the real file.
- **US-021.AC2** — Delegate a torn record to `Vault.rotate` before parsing it. Report successful recovery, preserve the body and leave both files intact on a checksummed journal of the wrong length (exit 2).
- **US-021.AC3** — Visit regular files in name-sorted depth-first order with one configured vault. Report each outcome or skip once, including non-Aegis files, caller-held or external custody, links, junctions, special entries and each reserved journal name that remains after its target. Identify reserved journal names before recovery, including case variants that name the same file. Protect data and journal paths from key aliases, check redirected reports and diagnostics before rotation, escape paths and summarize the processed entries.
- **US-021.AC4** — Report file and traversal failures on stderr with their exit codes. Keep processing in order and return the first failure. With `--fail-fast`, stop at that failure. Both modes summarize the entries actually processed, including failed ones.
- **US-021.AC5** — Sync the file of `--key-file` and its directory before the first target changes. Go on where the system does not permit it, or where the key does not come from a regular file. An I/O error returns 6, names `--key-file` and changes nothing. `EROFS` counts as an I/O error except on macOS.
