---
id: US-011
title: Seal and open files with a shared vault
prd: PRD-004
---

# US-011 — Seal and open files with a shared vault

- **US-011.AC1** — Every seal draws a 32-byte DEK and salt, emits the v2 header and authenticates the body with the core and context. The frozen receipt identifies custody and plaintext size.
- **US-011.AC2** — Reject invalid call arguments before reading. Seal and unseal reject the same input and output object before drawing keys or performing I/O. Diagnose incompatible custody and key recovery before reading the body.
- **US-011.AC3** — External custody preserves opaque payloads and associated data. Pass the file's key ID to the provider on open, including when it advertises a newer primary. New seals use the key ID that `wrap()` returned. A result that is not a pair of a valid ID and a payload that fits raises `UsageError`, and nothing is written. Validate configuration and DEK length, check commitment and propagate provider operational failures.
- **US-011.AC4** — Round-trip all three custody modes across segment boundaries. Bytes helpers preserve authentication, and caller-held sealing requires a receipt.
- **US-011.AC5** — Forward-only I/O satisfies P10 under short reads. Only authenticated prefixes can precede a failure.
- **US-011.AC6** — Sync private temporary output before atomic replacement, then sync the directory on POSIX. Pre-publication failures, an interrupt included, remove temporary data and preserve any earlier destination. The temporary file is named `.aegis-<random>.tmp`.
- **US-011.AC7** — A wrong context is refused after the key is verified and before any chunk is read. Holding a file's DEK is not enough to make a file that opens under another context, in any custody mode whose wrap authenticates the core.
- **US-011.AC8** — `unseal_to_path` and `rotate` refuse a path that names a directory by its spelling, before reading.
- **US-011.AC9** — With an external key source, `seal`, `sealed` and `seal_bytes` open the new record and check the commitment before they read the plaintext or write a byte. A record that does not open raises `UsageError` with the reason `invalid_wrap` and a text that names the key source. An operational error of the source propagates unchanged. `check_wraps=False` seals without the permission to unwrap. Local and caller-held seals make no such check.
