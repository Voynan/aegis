---
id: US-020
title: Protect named data and caller key files
prd: PRD-007
---

# US-020 — Protect named data and caller key files

[ADR-0061](../decisions.md#adr-0061-create-sealed-output-exclusively) and [ADR-0065](../decisions.md#adr-0065-protect-sealed-output-and-caller-keys) cover exclusive output and cleanup.

- **US-020.AC1** — Mix named data files and binary standard streams. `seal` creates its destination exclusively, returning 2 before any plaintext read on collision. Named `unseal` authenticates before replacement and preserves the result after a failed directory sync.
- **US-020.AC2** — Reject known input/output and data/key aliases with exit 2 before reading. Compare normalized names, existing file identities (including links) and redirected regular streams. Include previous and caller key paths, reports and diagnostics. Refuse directory syntax for output or key files before path normalization.
- **US-020.AC3** — Use `--caller-held --key-out PATH` and `--key-in PATH` without ambient local keys. Reserve a new key file (POSIX `0600`) and write the exact 32 receipt bytes. Refuse invalid options, existing key destinations and wrong lengths (2), distinguish a wrong DEK (7) from a read error (6), and never print the key.
- **US-020.AC4** — Reserve both named outputs before reading plaintext. On failure, close descriptors and remove only unfinished outputs still owned by the invocation, preserving existing and replaced files. The key file is complete, synced and closed before the first byte of the container leaves. If it cannot be saved, nothing is delivered and no output remains. After that, a failure keeps the key when the container goes to standard output, and removes both named files while the container is incomplete. Return 6 on operational failures.
- **US-020.AC5** — `seal` refuses an output or a key file whose name ends in `.aegis-rotate`, in any letter case, with code 2 and without creating a file.
- **US-020.AC6** — A finished container is synced when it is a regular file, and so is the directory of a named one. A failed sync of the container removes it and returns 6. If the system does not permit a sync of the directory, the command succeeds.
