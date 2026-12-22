---
id: US-019
title: Seal and open binary streams
prd: PRD-007
---

# US-019 — Seal and open binary streams

[CLI options](../architecture.md#12-the-cli) and the [streaming boundary](../security.md#6-the-streaming-trust-boundary) apply to both commands.

- **US-019.AC1** — `seal` and `unseal` process binary stdin and stdout when paths are omitted or `-`. They preserve all bytes across chunk boundaries and interoperate with Python using the default local key and an explicit empty context.
- **US-019.AC2** — Choose one primary from the environment or a file. A second selection of the same primary option exits 2. Opening accepts repeatable, mixed previous sources. Reject conflicting options with 2, unknown keys with 4 and invalid or duplicate configuration with 5. Redact secrets in diagnostics.
- **US-019.AC3** — The five context options preserve exact Python types and split assignments on the first equals sign. Reject malformed values and duplicate names before data reads. A different valid context fails authentication.
- **US-019.AC4** — Only an authenticated prefix can precede a failed open on stdout. Failed writes and flushes, including broken pipes and invalid write counts, return 6 without exposing data or being masked at shutdown.
