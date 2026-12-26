# Cross-cutting requirements

Use a stable `NFR` ID for a measurable quality constraint that applies across
changes. Keep the thresholds in the document that owns them. A story can cite
the ID in its `requirements` field, and tests can reference it in the same
marker as a specific acceptance criterion.

[Quality requirements](non-functional.md) trace per-file coverage, small-payload
latency (P5) and the in-memory cost of rotation (P8).
The benchmark suite also measures [streaming throughput](non-functional.md#nfr-004--measure-streaming-throughput),
[parallel sealing](non-functional.md#nfr-005--measure-parallel-sealing) and
[import latency](non-functional.md#nfr-006--measure-import-latency).
[NFR-007](non-functional.md#nfr-007--avoid-repeated-per-chunk-work) keeps repeated work out of the stream loop.
