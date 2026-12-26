# Testing

| Question | Read or run |
| --- | --- |
| Which vectors, properties, adversarial cases and memory invariants does the design require? | [Testing strategy](../tests.md) |
| What regression cases run today? | `uv run pytest --collect-only -q` |
| Which tests verify a documented criterion? | [Run trace-check and read the matrix](trace-check.md) |
| Which coverage thresholds does the project enforce? | [Per-file coverage](../tests.md#8-coverage) |
| What survived the four-module mutation run? | [M8 results and explanations](../dev/m8-mutation-review.md) |
| Which performance targets block a release? | [Performance objectives](../performance.md) |

Traceability covers [the package, tooling, pure core, custody, streams, public API, frozen vectors, rotation and CLI](../stories/README.md).
Include `benchmarks` in the [trace check](trace-check.md#run-it-on-a-checkout) to locate the
seven [benchmark results](trace-check.md#m8-benchmarks). See [M5 rotation](trace-check.md#m5-rotation) for the
interruption tests and exact I/O counts.
The [M6 CLI map](trace-check.md#m6-command-line-interface) links process
exit tests, typed context, inspection budgets, output failure tests and tree rotation.
The [v1 checklist](../dev/v1-todo.md) tracks the implementation of later test layers.
