---
id: US-013
title: Use the typed public API across threads
prd: PRD-004
---

# US-013 — Use the typed public API across threads

- **US-013.AC1** — All documented top-level names, including frozen RotationResult, import and type-check. Vaults, key rings and receipts are frozen too. The names, kinds and defaults of all public parameters are fixed. Import keeps the CLI and metadata lookup lazy, and loads neither `logging` nor `tempfile`. The public methods accept any object with the `read` or `write` that Aegis uses, so an unsealed reader can be sealed again under `mypy --strict`. Result classes accept keyword arguments only.
- **US-013.AC2** — Independent operations may share a vault when its source is thread-safe.
- **US-013.AC3** — Aegis rendering and exceptions protect key material and plaintext. The package writes no log records and leaves host logging configuration to the application.
- **US-013.AC4** — Aegis module dependencies follow the architecture. Randomness and environment reads stay at their designated edges, and the test provider uses only public Aegis imports.
- **US-013.AC5** — Every streaming path and custody mode keeps the 512 MiB peak within 1 MiB and growth over 16 MiB within 64 KiB.
- **US-013.AC6** — When a call fails, no local variable of an Aegis frame shows a key, including the frames of chained exceptions. A key counts as shown when its bytes can be read from the `repr()`, the `str()`, the content of bytes or text, an item of a container or an attribute of an Aegis object. This holds for a key passed in place of a key source, a variable name or a key file's path, also inside a list, a tuple or a dictionary. An exception that a signal handler raises in the middle of a call is outside this criterion ([security.md § 7](../security.md#7-secret-hygiene-in-the-library)).
- **US-013.AC7** — The `field` and `reason` of a refused configuration or call are fixed, and so are the attributes of `UnknownKek`. A caller can compare them without reading the message.
