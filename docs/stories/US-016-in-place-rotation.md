---
id: US-016
title: Rotate a file in place
prd: PRD-006
---

# US-016 — Rotate a file in place

Follow [format § 6.4](../file-format.md#64-rotation) and the
[recovery rules](../decisions.md#adr-0054-reconcile-interrupted-rotation-before-a-new-write).

- **US-016.AC1** — Verify a wrapped record even when its ID is current. Skip caller-held files. A no-op or failed validation without a journal leaves the file untouched and creates no journal.
- **US-016.AC2** — Preserve the core and body, replace only the verified record and make the next call a no-op. Exclusively create and sync the private journal, sync its directory on POSIX and sync the target before removal. Sync the directory again after each removal, so that a journal cannot come back.
- **US-016.AC3** — Reconcile a valid journal before rotating. Prefer verified disk bytes, otherwise restore only verified saved bytes. Preserve evidence on failures and propagate operational errors. An incomplete journal or one with a bad checksum is never applied, and is deleted only after the record on disk opens.
- **US-016.AC4** — For record length `n`, read exactly `105 + n` target bytes. A fresh rotation issues one `n`-byte write at offset 105 and a separate `50 + n`-byte journal. A current file needs neither write.
- **US-016.AC5** — Killing a writer immediately before the target write or after its sync leaves a readable file. Retrying resolves the journal and leaves the primary key usable by itself.
- **US-016.AC6** — On macOS, durability uses `F_FULLFSYNC`, and `fsync` only where the volume does not support it. A real I/O error is never hidden.
- **US-016.AC7** — Before writing, `rotate` and `rewrap` open the new record and check that it holds the same data key under another key ID. If not, they raise `UsageError`. `check_wraps=False` does not change this. After any recovery, the file, the journal and the destination stay as they were.
- **US-016.AC8** — Through a symbolic link, the journal is beside the real file, so any path to the file recovers it.
- **US-016.AC9** — A journal that a crash cut or filled with zeros is recognized by its label. Any other content under the reserved name raises `UsageError` with the reason `journal`, and both files stay as they were. No journal can belong to a caller-held file, so it is skipped whatever is beside it.
