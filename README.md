# Aegis

A simple, secure and streaming-friendly file encryption library built on modern cryptography.

## Threat model

Aegis protects files at rest against someone who obtains the storage they live in: a bucket, a
disk, a backup, a database dump. From sealed files they learn sizes, the number of files, and
each file's custody mode and key id. They learn nothing about the content. With write access,
they still cannot alter, reorder or truncate a file without opening it raising an error. A file
bound to one user's context does not open under another's. Aegis draws a fresh data key and a
fresh 256-bit salt for every file, and every file commits to exactly one key, so a ciphertext
crafted to open under two keys is rejected. Aegis does not defend against deleted files, a blob
swapped for another genuine blob sealed under an equal context, or a host already running
attacker code: see [what it does not defend against](https://github.com/Voynan/aegis/blob/main/docs/security.md#3-what-aegis-does-not-defend-against).

## Status

**Pre-1.0.** This checkout includes the Python API for sealing, opening, inspecting
and rotating files. The published `0.0.0` reserves the name on PyPI. The
[v1 reference vectors](https://github.com/Voynan/aegis/blob/main/docs/dev/m4-vector-review.md)
have been validated against the [file format](https://github.com/Voynan/aegis/blob/main/docs/file-format.md).
Further public requests for format feedback are deferred indefinitely under [ADR-0044](https://github.com/Voynan/aegis/blob/main/docs/decisions.md#adr-0044-defer-further-public-format-review-requests).
Aegis is [not audited](https://github.com/Voynan/aegis/blob/main/docs/security.md#10-audit-status).

## Try the checkout

Run `uv sync --locked --all-extras` in the repository, then `uv run python`.
This example uses a temporary key that disappears when the process exits.

```python
from aegis import BytesKey, Vault

vault = Vault(key=BytesKey(Vault.generate_kek()))
context = {"file_id": 7}
blob = vault.seal_bytes(b"hello", context=context)
assert vault.unseal_bytes(blob, context=context) == b"hello"
```

The [usage guide](https://github.com/Voynan/aegis/blob/main/docs/usage.md)
covers persistent keys, streaming and authenticated output. To change a wrapping key,
use `vault.rotate(path)` for a file or `vault.rewrap(src, dst)` for independent
binary streams. Both preserve the encrypted body. Open the file through EOF to
verify its contents. Use `BytesKey.from_sources(...)` to combine configured
local sources and `CallerHeld.read_key(path)` for a raw caller-held key.

Run `uv run aegis --help` to see the five [CLI commands](https://github.com/Voynan/aegis/blob/main/docs/usage.md#9-cli).
Generate a key with `keygen`, stream binary data with `seal` and `unseal`,
read a header without a key with `inspect`, or run `rotate` on one file
or a directory tree. For authenticated replacement, pass a destination
path to `unseal`. A pipe can receive an authenticated prefix before a later error.

## Documentation

The design documents start at [docs/README.md](https://github.com/Voynan/aegis/blob/main/docs/README.md).

## License

[MIT](https://github.com/Voynan/aegis/blob/main/LICENSE).
