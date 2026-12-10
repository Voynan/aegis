# Voynan trace-check

The checker and its schemas are copied verbatim from the
[Voynan docs-scaffold revision used by Aegis](https://github.com/Voynan/docs-scaffold/tree/6babbb2f45077bdb891734f1f60485a738d70157/tools/trace-check).
The [MIT license](../../LICENSE) covers both projects.

From the Aegis root, run `uv run --script tools/trace-check/trace_check.py --docs docs --tests tests`.
The script declares its own dependencies. Use the [Aegis guide](../../docs/testing/trace-check.md)
for markers, matrix generation and diagnostics. When updating the tool, take the script and
schemas from the same upstream revision and repeat the documented checks.
