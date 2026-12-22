---
id: US-017
title: Prepare keys through the public API
prd: PRD-007
---

# US-017 — Prepare keys through the public API

[ADR-0063](../decisions.md#adr-0063-define-the-three-key-methods) defines the key methods.

- **US-017.AC1** — `Vault.generate_kek()` draws a fresh 32-byte local KEK, retries an entropy rejection and propagates an operating system failure.
- **US-017.AC2** — `BytesKey.from_sources` combines loaded local rings in order, keeps the first primary and every previous key, redacts material and rejects duplicates across rings.
- **US-017.AC3** — `CallerHeld.read_key` accepts exactly 32 raw bytes unchanged, including final newlines. It raises `UsageError` for any other length and propagates file access failures.
