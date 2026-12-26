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

### NFR-003 — Measure rotation CPU cost

Use the same old local-key header for at least 20,000 samples after warm-up.
Measure header parsing, custody verification and replacement, serialization
and journal encoding. Exclude file I/O, body copying and fixture creation.
Report p50 and p99 in microseconds with the runtime and machine details.
The [P8 target](../performance.md#3-objectives) is at most 1 ms per file.

### NFR-004 — Measure streaming throughput

For each direction, warm up on 16 MiB, then process 512 MiB of plaintext
with raw AES-GCM on 64 KiB segments and immediately with the matching
local-key operation in the same process. Verify counts and framing. Report
plaintext GiB/s and the ratio to raw throughput for [P1 and P2](../performance.md#3-objectives).

### NFR-005 — Measure parallel sealing

Compare aggregate plaintext throughput of four concurrent whole seals with
one seal using an immutable local vault, separate streams and 512 MiB per
worker after a 16 MiB warm-up. Report wall time, process CPU time and the
speedup. [P11](../performance.md#3-objectives) requires at least four physical
cores. Repeat raw and public calls at the dependency floor to check concurrency.

### NFR-006 — Measure import latency

Measure the elapsed time of `import aegis` including `cryptography` in at
least ten fresh interpreters. Exclude process startup and report the median
in milliseconds for [P13](../performance.md#3-objectives).
