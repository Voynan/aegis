# Quality requirements

### NFR-001 — Apply coverage thresholds per file

For each measured package file, the coverage gate must apply the threshold assigned
to that module in the [testing strategy](../tests.md#8-coverage). A file that is
absent from the report must fail the gate. A full-coverage module also requires branch
data. The [coverage-gate contract](../stories/US-003-coverage-gates.md) specifies
how the maintainer sees a failure. Run the gate on a fresh coverage report to evaluate
the current package against the thresholds.

### NFR-002 — Measure small-payload latency

Measure local-key sealing and opening of a 1 KiB payload separately after warm-up.
Next to each call, time `cryptography` alone on the same job: writing or opening a
real container of one chunk, with the same derivations, the same wrap and the same two
comparisons. Swap which of the two runs first on every other pair, and take at least
20,000 pairs per operation. Report the median of the per-pair ratios, the p99 of the
reference divided by the p99 of Aegis, and p50 and p99 of both in microseconds, with the
runtime and machine details. [P5](../performance.md#3-objectives) sets a target for both
ratios and a limit for the p50 of Aegis.

### NFR-003 — Measure rotation CPU cost

Use the same old local-key header for at least 20,000 samples after warm-up.
Measure header parsing, custody verification and replacement, serialization
and journal encoding. Exclude file I/O, body copying and fixture creation.
Report p50 and p99 in microseconds with the runtime and machine details.
The [P8 target](../performance.md#3-objectives) is at most 1 ms per file.

### NFR-004 — Measure streaming throughput

For each direction, warm up on 16 MiB, then process 512 MiB of plaintext in one
process with the matching local-key operation and with `cryptography` alone on the
same job: read each segment, encrypt or decrypt it, write the result. Swap which of
the two runs first on every other round, and time raw AES-GCM on the same segments
last. Repeat at least 21 times and keep every sample. Verify counts and framing. For
[P1](../performance.md#3-objectives) report the median of the per-round ratios of
throughput to `cryptography` alone. Report the ratio to raw AES-GCM without a target.
For P2 report plaintext GiB/s from the median public time.

### NFR-005 — Measure parallel sealing

Compare aggregate plaintext throughput of four concurrent whole seals with
one seal using an immutable local vault, separate streams and 512 MiB per
worker after a 16 MiB warm-up. In the same round, time `cryptography` alone on the
same job: read, encrypt and write the same bytes with the same workers. Swap which
of the two runs first on every other round. Also time raw AES-GCM on one reused
segment, as a reference for how far the cipher itself scales. Repeat at least twelve
rounds and keep every wall and process CPU time. For [P11](../performance.md#3-objectives)
report the median of the per-round ratios of four-worker throughput, whole seals to
the same job. Report the median speedup of all three and the CPU topology beside
it. Repeat raw and public calls at the dependency floor to check concurrency.

### NFR-006 — Measure import latency

Measure the elapsed time of `import aegis` including `cryptography` in at
least twenty fresh interpreters. Alternate them with as many that import only the
parts of `cryptography` that Aegis uses. Exclude process startup. Report the median of
`import aegis` in milliseconds for [P13](../performance.md#3-objectives), and the other
median beside it as a reference. Report whether that reference is at most 15 ms, because the run counts only then
([ADR-0088](../decisions.md#adr-0088-count-a-benchmark-run-only-on-a-host-of-normal-speed)).

### NFR-007 — Avoid repeated per-chunk work

Build one AEAD cipher per body in each direction and per reader. Use a complete
`bytes` read without copying it. Convert a `bytes` subclass to `bytes` before it
reaches the cipher. Hand a complete output to the destination as the `bytes` it is.
[P1](../performance.md#3-objectives) measures the effect.
