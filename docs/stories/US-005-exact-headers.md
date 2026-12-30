---
id: US-005
title: Parse and emit exact v2 headers
prd: PRD-002
---

# US-005 — Parse and emit exact v2 headers

A reader can isolate the [header](../file-format.md#2-header) without interpreting
the body. [ADR-0042](../decisions.md#adr-0042-parse-exactly-one-header) defines
the buffer boundary. [Unsealing](../file-format.md#62-unsealing) defines which
error wins when several checks could fail.

- **US-005.AC1** — The module defines the offsets, widths, hash labels and derivation strings prescribed by v2, including the exact NUL delimiters.
- **US-005.AC2** — Prefix checks distinguish empty or mismatching input from a truncated match and report an unsupported version or suite as soon as its byte is available.
- **US-005.AC3** — The immutable 105-byte core preserves its three 32-byte fields and big-endian lengths. It rejects invalid widths, modes and capacities before processing the record.
- **US-005.AC4** — Only an exact core plus its declared record succeeds. A short or overlong header fails after prefix and core checks. Valid records retain payload zeros and re-encode byte for byte.
- **US-005.AC5** — Invalid records fail in order of presence, payload size, padding and key ID on both paths where applicable. Writers reject inconsistent records without truncation or repair.
- **US-005.AC6** — Every mode round-trips. Arbitrary buffers up to 4,201 bytes either re-encode exactly or raise one of the three specific format exceptions.
- **US-005.AC7** — The format module imports only errors within Aegis, without environment, randomness or cryptographic library imports.
