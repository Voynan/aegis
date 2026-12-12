# Testing

| Question | Read or run |
| --- | --- |
| Which vectors, properties, adversarial cases and memory invariants does the design require? | [Testing strategy](../tests.md) |
| What regression cases run today? | `uv run pytest --collect-only -q` |
| Which tests verify a documented criterion? | [Run trace-check and read the matrix](trace-check.md) |
| Which coverage thresholds does the project enforce? | [Per-file coverage](../tests.md#8-coverage) |
| Which performance targets block a release? | [Performance objectives](../performance.md) |

Traceability covers [package, tooling, structured errors, headers, context, key custody and stream contracts](../stories/README.md).
The [v1 checklist](../dev/v1-todo.md) tracks the implementation of later test layers.
