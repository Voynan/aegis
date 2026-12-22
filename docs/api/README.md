# Python API and file format

Start with the contract you need to review. Aegis is pre-1.0. The published
`0.0.0` package reserves the distribution name. Run the [sealing examples](../usage.md#2-sixty-seconds)
from the checkout. [Rotate a wrapping key](../usage.md#8-rotating-your-master-key)
in place with `Vault.rotate` or stream a copy with `Vault.rewrap`.
The [CLI](../usage.md#9-cli) provides `keygen`, `seal`, `unseal`, `inspect`
and `rotate`. It accepts local and caller-held keys. Use the Python API
for external providers.

| If you need to… | Read |
| --- | --- |
| Choose a key source, bind a file to context or handle an error | [Usage guide](../usage.md) |
| Understand the Python entry points and custody interfaces | [Architecture and public API](../architecture.md#22-the-public-api) |
| Read or review the bytes on disk | [Normative v1 format specification](../file-format.md) |
| Understand what is safe to do with partially read data | [Streaming trust boundary](../security.md#6-the-streaming-trust-boundary) |

The [v1 checklist](../dev/v1-todo.md) records implementation status. The
[Django adapter](../dev/v2-django.md) has its own post-1.0 plan.
