---
id: US-018
title: Invoke Aegis, generate keys and inspect files
prd: PRD-007
---

# US-018 — Invoke Aegis, generate keys and inspect files

Follow [architecture § 12](../architecture.md#12-the-cli) and [the entry point contract](../stack.md#41-cli--click).

- **US-018.AC1** — The installed `aegis` command and `python -m aegis.cli` provide the same commands and help, including exit codes and each command’s I/O rules. Invalid arguments return 2 without disclosing their contents.
- **US-018.AC2** — All CLI modules use only public Aegis imports. They delegate cryptography, randomness and key-source reads to the library. Importing the core stays independent of the adapter and Click.
- **US-018.AC3** — `keygen` writes one padded base64 line containing a fresh usable local KEK. Refuse non-terminal stdout before generation with code 2 unless `--force` is set.
- **US-018.AC4** — `inspect` reports the validated header and labels size-derived counts as unauthenticated without configuring a key or decrypting. Seekable inputs read exactly the header and seek to the end. Pipes are counted to EOF. Impossible lengths leave both counts unavailable. One file may take both the report and the diagnostics, and only the input is refused as an output.
- **US-018.AC5** — The CLI distinguishes success, authentication, usage, format, unknown KEK, configuration and operational I/O by codes 0, 7, 2, 3, 4, 5 and 6 respectively. Code 1 is left to Python, for a crash. A missing required stream returns 6. Diagnostics go to stderr when available, omit secrets and preserve the original code on failure. Each diagnostic gives the cause, and the option where one is at fault, but never the value of an option or an unexpected argument. An I/O failure gives the system’s text. `seal`, `unseal` and `inspect` also name the data path as given, or the standard stream. A report that cannot be written names standard output.
- **US-018.AC6** — Without the `cli` extra, the command explains how to install it and exits with 2, without a traceback.
- **US-018.AC7** — `keygen` syncs its output before it succeeds when that is a regular file.
