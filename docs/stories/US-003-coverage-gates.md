---
id: US-003
title: Check coverage evidence
prd: PRD-001
requirements: [NFR-001]
---

# US-003 — Check coverage evidence

A maintainer runs the coverage tool on a branch-aware JSON report. The
[coverage table](../tests.md#8-coverage) defines the thresholds per module.

- **US-003.AC1** — The gate applies the threshold for each file and reports any failing path. It checks branch evidence for full-coverage modules, accepts the stated line thresholds at their boundary, and flags package files missing from the report.
- **US-003.AC2** — A missing report produces a failing exit status and identifies the report.
- **US-003.AC3** — Malformed JSON produces a failing exit status and identifies the report.
- **US-003.AC4** — A report with no measured Aegis files produces a failing exit status and identifies the report.
