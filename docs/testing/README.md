# Testing

| Question | Read or run |
| --- | --- |
| Which vectors, properties, adversarial cases and memory invariants does the design require? | [Testing strategy](../tests.md) |
| What regression cases run today? | `uv run pytest --collect-only -q` |
| Which tests verify a documented criterion? | [Run trace-check and read the matrix](trace-check.md) |
| Which coverage thresholds does the project enforce? | [Per-file coverage](../tests.md#8-coverage) |
| Which performance targets block a release? | [Performance objectives](../performance.md) |

Traceability covers [the package, tooling, pure core, custody, streams and public API](../stories/README.md).
Include `benchmarks` in the [M3 trace check](trace-check.md#m3-public-api) to locate the P5 measurement.
The [v1 checklist](../dev/v1-todo.md) tracks the implementation of later test layers.
