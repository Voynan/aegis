# Aegis

> Aegis protects against a database dump and a storage bucket leak. It does **not** protect
> against a server compromised at runtime — in that scenario the KEK is in process memory.
> For that threat you need client-side end-to-end encryption, which Aegis does not do.

Aegis is a Python library for encrypting files at rest. Stream a file with bounded
memory, open a range of it, or rotate its wrapping key without re-encrypting the body.

## Threat model

Keep the master key separate from storage. With an external key service, a
compromised server can still ask that service to open files. A storage leak
reveals the exact size of each file, the file count, custody modes and key IDs. Aegis detects
changes to the contents when you open the complete file. It cannot prevent
deletion or substitution of another genuine file sealed under the same
context. See the [limits of protection](https://github.com/Voynan/aegis/blob/main/docs/security.md#3-what-aegis-does-not-defend-against).

## Status

**1.0 · reviewed in depth, not independently audited.** Kaio Vinícios, the author and a professional
developer, took part in every stage: approved each specification and plan, made each
[recorded decision](https://github.com/Voynan/aegis/blob/main/docs/decisions.md) and closed each review. The project has more than 2,300 automated tests,
full branch coverage of its cryptographic modules, simulations of crashes and attacks, and rounds of review by three
AI models. Every finding has a [written answer](https://github.com/Voynan/aegis/blob/main/docs/dev/m8-public-review.md#answers).

Claude, an AI model, helped to write the code, and AI models can share blind spots. No person outside the
project has reviewed it in full yet, and Aegis has had [no independent audit](https://github.com/Voynan/aegis/blob/main/docs/security.md#10-audit-status).
Outside reviews and reports from real use are welcome.

## Install

```sh
pip install aegis-voynan              # the library, imported as `aegis`
pip install "aegis-voynan[cli]"       # the library and the `aegis` command
```

Aegis runs on Python 3.12–3.15. Keep the unrelated `aegis` distribution in a separate environment to avoid a
package name collision. Intel Macs and 32-bit Windows need a
[source build](https://github.com/Voynan/aegis/blob/main/docs/stack.md#32-cryptography) of `cryptography`, which no
longer supports them. The [changelog](https://github.com/Voynan/aegis/blob/main/CHANGELOG.md) lists each release.

### Try the checkout

To run the code of the repository instead, use uv from its root, and put `uv run` in front of the commands below.

```sh
uv sync --locked --all-extras
uv run aegis --help
```

### Sixty seconds

Run this example in a POSIX shell, with the `[cli]` extra installed. It uses a disposable file and keeps one
temporary key in the subshell across two Python processes. The key disappears
when the subshell exits. Use a persistent [key source](https://github.com/Voynan/aegis/blob/main/docs/usage.md#5-key-custody-the-only-knob)
for files you want to keep.

```sh
(
  set -eu
  AEGIS_DEMO_DIR=$(mktemp -d)
  AEGIS_DEMO_KEY=$(aegis keygen --force)
  export AEGIS_DEMO_DIR AEGIS_DEMO_KEY

  python - <<'PY'
import os
from pathlib import Path
from aegis import EnvKey, Vault

folder = Path(os.environ["AEGIS_DEMO_DIR"])
vault = Vault(key=EnvKey("AEGIS_DEMO_KEY"))
original = folder / "contract.pdf"
original.write_bytes(b"Example binary content\x00\xff")
with original.open("rb") as src, (folder / "contract.aegis").open("xb") as dst:
    vault.seal(src, dst, context={"file_id": 7, "revision": 1})
PY

  python - <<'PY'
import os
from pathlib import Path
from aegis import EnvKey, Vault

folder = Path(os.environ["AEGIS_DEMO_DIR"])
vault = Vault(key=EnvKey("AEGIS_DEMO_KEY"))
with (folder / "contract.aegis").open("rb") as src:
    vault.unseal_to_path(src, folder / "out.pdf", context={"file_id": 7, "revision": 1})
PY

  cd "$AEGIS_DEMO_DIR"
  cmp contract.pdf out.pdf
  echo "Recovered the original bytes in $AEGIS_DEMO_DIR"
)
```

### Pitfalls

- Keep keys outside the database or bucket holding the ciphertext. Losing
  the only key makes the file unrecoverable.
- Reproduce the same [context](https://github.com/Voynan/aegis/blob/main/docs/usage.md#4-context-the-one-thing-to-get-right)
  and value types. The integer `7` differs from the string `"7"`. Bind both the file
  and its revision to distinguish uploads by the same owner.
- Use separate binary streams. A forward-only destination can receive an
  authenticated prefix before a later error. Wait for successful completion
  before acting on it. Use `unseal_to_path` for authenticated replacement.
  See the [streaming guarantees](https://github.com/Voynan/aegis/blob/main/docs/usage.md#7-the-streaming-trust-boundary--read-this-one)
  and [pitfalls checklist](https://github.com/Voynan/aegis/blob/main/docs/usage.md#11-pitfalls-checklist).

## Documentation

The [CLI](https://github.com/Voynan/aegis/blob/main/docs/usage.md#9-cli) provides
`keygen`, `seal`, `unseal`, `inspect` and `rotate`. Inspection reads the header
without a key. To [rotate a master key](https://github.com/Voynan/aegis/blob/main/docs/usage.md#8-rotating-your-master-key),
use `vault.rotate(path)` in place or `vault.rewrap(src, dst)` for a complete
streaming copy. Both preserve the encrypted body. Unseal through EOF with
the original context to verify it.

Start with the [documentation index](https://github.com/Voynan/aegis/blob/main/docs/README.md)
for the Python API, design decisions, test evidence and contributor guides.

## License

[MIT](https://github.com/Voynan/aegis/blob/main/LICENSE).
