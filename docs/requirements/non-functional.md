# Quality requirements

### NFR-001 — Apply coverage thresholds per file

For each measured package file, the coverage gate must apply the threshold assigned
to that module in the [testing strategy](../tests.md#8-coverage). A file that is
absent from the report must fail the gate. A full-coverage module also requires branch
data. The [coverage-gate contract](../stories/US-003-coverage-gates.md) specifies
how the maintainer sees a failure. Run the gate on a fresh coverage report to evaluate
the current package against the thresholds.

### NFR-002 — Measure small-payload latency

Measure local-key sealing and opening of a 1 KiB payload separately after warm-up,
with at least 20,000 samples per operation. Report p50 and p99 in microseconds
with the runtime and machine details. The [P5 benchmark](../performance.md#3-objectives)
targets 50 µs and 200 µs respectively on the reference runners.
