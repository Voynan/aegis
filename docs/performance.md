# Performance objectives

What "fast enough" means for Aegis, how it is measured, and which numbers block a release.
The memory model is described in [architecture.md § 7](architecture.md#7-memory-and-performance-model);
this document turns it into targets.

---

## 1. Principles

1. **Aegis owns its overhead, not AES.** How fast AES-GCM runs belongs to OpenSSL and the
   CPU. What Aegis promises is not to waste it. Throughput objectives are therefore ratios
   against raw AES-GCM measured in the same run, plus a conservative absolute floor. P11 is
   the exception: its reference also reads and writes, because threads contend there.
2. **Deterministic properties are tests, not benchmarks.** A memory ceiling or a count of
   bytes read does not depend on a noisy runner, so it is a blocking test on every PR.
3. **Noisy properties are benchmarks.** They never gate a PR
   ([tests.md § 9](tests.md#9-ci)), but they gate a release.
4. **Security beats speed.** No objective justifies a native extension, a nonce shortcut, or
   growing `stream.py` past what a reviewer can audit in one sitting. If an objective
   conflicts with a rule in [contributing.md § 3](contributing.md#3-the-rules-that-are-not-negotiable),
   the objective is revised.

## 2. Baseline (2026-09-14)

At the time of this baseline no Aegis code existed. It measured a **model of the planned hot path**, built
from the same primitives: read one segment ahead, build the nonce, `AESGCM.encrypt`, write to
a discarding sink. The small-payload model runs the full per-file cost of the key schedule as
it stood on that date (three `os.urandom` calls, HKDF, the DEK wrap, both labelled SHA-256
hashes, one chunk).

> **M3 remeasurement.** See [the checkout results](#21-m3-checkout-2026-12-13). The key schedule of 2026-10-18
> ([ADR-0027](decisions.md#adr-0027-a-per-file-salt-drives-the-key-schedule-and-the-header-commits-to-the-key))
> draws two random values instead of three, and adds three HKDF derivations and one
> constant-time comparison per file. Nothing changes per chunk, so P1, P2 and P11 are
> unaffected by construction. The P5 measurement below includes the per-file changes.

| Environment | |
|---|---|
| CPU | Apple M1 (4 performance + 4 efficiency cores), ARMv8 crypto extensions |
| OS | macOS, Darwin 25.6 |
| Python | CPython 3.14.7 |
| `cryptography` | 50.0.1 |

| Measurement | Result |
|---|---|
| Raw AES-256-GCM encrypt, 64 KiB chunks | 5 949 MiB/s |
| Raw AES-256-GCM decrypt, 64 KiB chunks | 6 078 MiB/s |
| Streaming loop model, `BytesIO` → null sink | 4 996 MiB/s (**84 %** of raw) |
| `seal_bytes` model, 1 KiB, KEK custody | p50 **11.4 µs**, p99 **16.7 µs** |
| Threads running whole seals: 1 / 2 / 4 | 5 600 / 10 291 / 14 814 MiB/s (**2.6×** at 4) |
| `tracemalloc` peak, streaming loop over 256 MiB | **192 KiB** |
| Importing the `cryptography` AEAD and HKDF modules | ≈ 9 ms |

What the baseline shows:

- The Python loop costs about 16 % against raw AES-GCM. That is the budget Aegis works in.
- The fixed per-file cost is in the tens of microseconds. Small payloads are dominated by
  the call overhead, not by cryptography.
- The model showed concurrent execution with `cryptography` 50.0.1.
  The [M8 measurements](#m8-measurements) distinguish raw AES-GCM from
  whole calls and check the [dependency floor](stack.md#32-cryptography).
- The per-chunk buffers fit in a few hundred KiB.

### 2.1 M3 checkout (2026-12-13)

[The P5 benchmark](../benchmarks/bench_small.py) exercises the public bytes
helpers and the v1 schedule with a local KEK and 1 KiB of input. Each operation
ran 100 warm-up calls and 20,000 measured calls on an Apple M1, Darwin 27 arm64,
CPython 3.14.7 and cryptography 50.0.2.

| Operation | p50 | p99 |
| --- | ---: | ---: |
| `seal_bytes` | 25.50 µs | 36.17 µs |
| `unseal_bytes` | 24.83 µs | 35.17 µs |

Both fell within the 50 µs and 200 µs targets locally. Release evidence still
requires the [reference runners](#4-reference-hardware). Reproduce with
`uv run pytest benchmarks --benchmark-only --benchmark-json=build/bench.json`.
The JSON records latency percentiles in each benchmark's `extra_info`.

## 3. Objectives

| ID | Objective | Target | Baseline | Kind |
|---|---|---|---|---|
| **P1** | Streaming efficiency: `seal` and `unseal` throughput relative to `cryptography` alone on the same job, same machine, same run ([ADR-0093](decisions.md#adr-0093-measure-p1-and-p5-against-cryptography)) | **≥ 80 %** each | — | benchmark |
| **P2** | Absolute throughput: single `seal` / `unseal` call, in-memory source → null sink | **≥ 1 GiB/s** on the reference runners | 4.9 GiB/s | benchmark |
| **P3** | Constant memory: `tracemalloc` peak for `seal`, `unseal`, `unseal_to_path`, `sealed` and `unsealed` (forward-only and seekable) of 512 MiB, every custody mode | **≤ 1 MiB** | 192 KiB | blocking test |
| **P4** | Size independence: peak at 512 MiB versus peak at 16 MiB | **≤ +64 KiB** | — | blocking test |
| **P5** | Small payloads: `seal_bytes` and `unseal_bytes` of 1 KiB, local-KEK custody, relative to `cryptography` alone on the same job ([ADR-0093](decisions.md#adr-0093-measure-p1-and-p5-against-cryptography)) | **≥ 40 %** each, **≥ 30 %** at the p99, and **p50 ≤ 100 µs** | — | benchmark |
| **P6** | Size overhead | **exactly** `105 + custody_len + 16 × max(1, ⌈n / 65536⌉)` bytes — `171 + …` for a local KEK, `105 + …` caller-held | — | property test |
| **P7** | Rotation I/O on the target file: read exactly `105 + custody_len` bytes and write exactly `custody_len` bytes at offset 105; the body is never read. The journal is one extra file of `50 + custody_len` bytes | **exact** | — | blocking test |
| **P8** | Rotation CPU per file, excluding I/O | **≤ 1 ms** | — | benchmark |
| **P9** | `aegis inspect` on a seekable input reads exactly `105 + custody_len` bytes for a valid header, measures length by seeking to the end and never decrypts ([ADR-0062](decisions.md#adr-0062-measure-seekable-inputs-through-the-public-inspection-api)) | **exact** | — | blocking test |
| **P10** | Time to first byte: `unseal` emits the first plaintext after consuming at most the header `+ 2 × 65552` bytes ([ADR-0070](decisions.md#adr-0070-read-one-block-ahead)); `seal` writes the header before reading any plaintext, and the first ciphertext block after consuming at most `2 × 65536` bytes | **exact** | — | blocking test |
| **P11** | Parallel sealing: aggregate throughput of 4 whole `seal` calls in `ThreadPoolExecutor(4)` relative to `cryptography` alone on the same job, same machine, same run ([ADR-0071](decisions.md#adr-0071-measure-p11-against-cryptography)) | **≥ 75 %** | — | benchmark |
| **P12** | Import isolation: `import aegis` loads neither `click` nor `aegis.cli` | **exact** | — | blocking test |
| **P13** | Import time: `import aegis`, including `cryptography` | **≤ 50 ms** on the reference runners | ≈ 9 ms for `cryptography` | benchmark |
| **P14** | Random access: opening a seekable `unsealed` reader on a valid file decrypts exactly one chunk (the last); a read of *k* bytes at any offset decrypts at most `⌈k / 65536⌉ + 1` chunks | **exact** | — | blocking test |

Notes:

- **Ratios and times together.** P1, P5 and P11 divide by `cryptography` on the same job, so they show what Aegis adds
  and hardly depend on the host. The limit on the p50 of P5 catches a small call that is too slow for a user, whatever the
  ratio says.
- **P1 and P2 together.** P1 catches overhead Aegis adds. P2 catches a runner or a
  `cryptography` build without hardware acceleration, which P1 alone would hide.
- **P3 and P4 together.** P3 bounds the peak. P4 catches slow accumulation, such as a growing
  list or a `b"".join`, that a generous ceiling could absorb. This makes concrete the
  ceiling [tests.md § 5](tests.md#5-layer-4--constant-memory-as-a-tested-invariant) asks for.
- `tracemalloc` sees only Python allocations. Memory allocated inside OpenSSL is not counted.
  Process RSS is too noisy to gate on.
- **P7, P9, P10 and P14** are counted with a stream wrapper that records every `read`,
  `write` and `seek`, and a counter around chunk decryption.
- **P9** also counts [physical reads below the stdin buffer](../tests/invariants/test_inspect_io.py)
  on a redirected regular file. Reading ahead into the body breaks the budget.
- **P7** measures a fresh in-place change. Measure recovery separately.
  An unchanged in-place record needs no new write. Streaming `rewrap` copies
  the entire container even for unchanged custody, with bounded memory.
  [Streaming outcomes](decisions.md#adr-0053-always-emit-a-complete-copy-on-successful-rewrap)
- P6 is already implied by [file-format.md § 4.1](file-format.md#41-framing); listing it here
  makes size accounting a named promise.
- **Rotation is bound by syncs, not by CPU.** P8 bounds the CPU; the wall-clock cost of
  rotating a tree is dominated by a few syncs per file (the journal of
  [ADR-0035](decisions.md#adr-0035-rotation-write-path-torn-write-journal-public-calls-recursive-runs)),
  so it scales with the number of files, never with their size. That is deliberately not a
  throughput objective: it measures the disk.

## 4. Reference hardware

| Runner | CPU class | Role |
|---|---|---|
| GitHub Actions `ubuntu-latest` | x86-64 with AES-NI and PCLMULQDQ | absolute targets (P2, P5, P8, P13) |
| GitHub Actions `macos-latest` | Apple Silicon, ARMv8 crypto extensions | absolute targets (P2, P5, P8, P13) |
| GitHub Actions `windows-latest` | x86-64 | correctness only; not benchmarked |

**CPUs without AES hardware acceleration** are outside the objectives. OpenSSL falls back to
constant-time software AES, which is far slower. The answer there is the post-1.0
XChaCha20-Poly1305 suite ([roadmap.md § Post-1.0](roadmap.md#post-10-backlog)), not tuning
the AES path.

## 5. How it is measured

```
benchmarks/
├── conftest.py              # in-memory sources, the P1 reference and a counting null sink
├── bench_throughput.py      # P1, P2 — next to `cryptography` on the same job, then raw AES-GCM
├── bench_small.py           # P5 — next to `cryptography` on the same container
├── bench_rotate.py          # P8
├── bench_parallel.py        # P11
└── bench_import.py          # P13 — fresh interpreter per sample
```

- **Same-job references.** P1, P5 and P11 time `cryptography` alone next to Aegis, in the same
  process, and swap which side runs first on every other round or pair. The target applies to the
  ratio, which cancels most of the difference between hosts.
  - *P1 and P11* read 64 KiB segments from a source, encrypt or decrypt them and write to the same
    kind of sink, without a header, AAD, read-ahead or final flag.
  - *P5* writes or opens a real container of one chunk: five derivations, the wrap of the data key, the
    body and both comparisons. A test proves that Aegis opens its container, and that it opens one of
    Aegis. It has no argument checks, header validation, typed errors or protection of keys in error
    reports, so a ratio of 100 % is not the aim.
- **One interpreter.** Both reference runners use CPython 3.14, pinned in
  [bench.yml](../.github/workflows/bench.yml).
- **Repeated rounds.** One pair can mislead: the first opening pair of the run below gave
  93.0 % while the median was 48.4 %. P1 and P2 use 22 rounds, P5 20,000 pairs, P11 twelve rounds, and the
  verdict is the median. For a ratio it is the median of the per-round ratios, not the ratio of
  two medians. The artifact keeps every sample of P1 and P11.
- **The first run on a normal host decides.** A run counts only when importing `cryptography` alone takes at most
  15 ms, the median of 20 ([ADR-0088](decisions.md#adr-0088-count-a-benchmark-run-only-on-a-host-of-normal-speed)).
  `valid_host` in the P13 entry says so. The first such run of a commit counts for its runner, pass or miss. A runner that
  got a slower host, or no host, is started again. A missed objective never is.
- **The references allocate.** Each output is a new object, as in Aegis. A loop that reuses one
  buffer with `encrypt_into` can be faster: in P11 Aegis gave 74 %
  to 92 % of it in local sessions. Aegis does not use that call
  ([stack.md § 3.2](stack.md#32-cryptography)).
- **Raw AES-GCM in P1.** It encrypts the same segments without reading or writing, last in each round.
  `raw_ratio` reports it, as P1 was defined until 1.0.0, and it decides nothing.
- **Raw parallel reference.** Raw AES-GCM runs last among the one-worker timings of a round
  and last among the four-worker ones. All workers encrypt one shared segment. It leaves
  out reading and writing, so it shows how far the cipher itself scales and whether the GIL is
  released.
- **Checked arithmetic.** A [unit test](../tests/unit/test_benchmark_statistics.py) computes the
  P1, P2, P5, P11 and P13 verdicts from fixed samples on every pull request, and checks that the
  references of P1, P5 and P11 do the whole job.
- **Sizes:** a 16 MiB warm-up, then 512 MiB. Sources are pre-allocated or generator-backed,
  and the sink discards, so disk speed never enters the result.
- **Latency:** at least 20,000 calls after warm-up with `perf_counter_ns`, reporting
  p50 and p99. Never the mean alone.
- **Import time:** 20 fresh interpreters, taking the median. As many others import only the
  parts of `cryptography` that Aegis uses, and the two alternate. That reference shows how much
  of P13 is `cryptography`. The rest is Aegis and the standard library. The reference decides whether the host
  counts, and never the verdict of P13.
- **Output:** `pytest-benchmark` JSON, uploaded as a workflow artifact on every run, with
  a trend kept across releases.
- The blocking tests run in `tests/`. In particular,
  [P12](../tests/unit/test_package.py) checks import isolation on every PR.
  P13 times imports in the separate benchmark suite.

Run `uv run pytest benchmarks --benchmark-only --benchmark-json=bench.json`
after the locked setup. The [measurement map](testing/trace-check.md#m8-benchmarks)
identifies the seven rows. Read `benchmarks[].extra_info` for the individual
intervals. The plugin's outer time can include an entire pair or batch.

| Objective | Calculation |
| --- | --- |
| P1 | Divide each `same_job_ns` by the `public_ns` at the same position and take the median. It equals `ratio`. With `raw_ns` it equals `raw_ratio`. Every path processes `bytes_per_sample` in 64 KiB segments. Inputs for opening are encrypted before timing. |
| P2 | Divide `bytes_per_sample` in GiB by the median of `public_ns` in seconds. It equals `gib_s`. |
| P5 | `ratio` is the median over 20,000 pairs of the time of the reference divided by the time of Aegis, after 100 warm-up pairs. `p50_us` and `p99_us` are the times of Aegis, and `reference_p50_us` and `reference_p99_us` those of the reference. `p99_ratio` is `reference_p99_us` divided by `p99_us`. |
| P8 | Read `p50_us` and `p99_us` from 20,000 calls after 100 warm-up calls. |
| P11 | Each row of `samples` holds `order` and, for `seal`, `same_job` and `raw`, the results of one and of four workers as bytes, wall ns and CPU ns. Divide the four-worker wall time of `same_job` by that of `seal` and take the median over the rows. It equals `ratio`. Four times the wall time of one worker, divided by that of four, gives a speedup. The medians are `speedup`, `same_job_speedup` and `raw_speedup`, and none of them decides P11. |
| P13 | Each row of `samples_ns` holds `aegis` and `cryptography`, each timed in its own interpreter. Divide the median of `aegis` by 1,000,000. It equals `median_ms`, and the median of `cryptography` equals `reference_ms`. `valid_host` is true when that is at most 15. Each child times only the import, and `aegis` includes `cryptography`. |

### Local M5 measurement

On 2026-12-20, [P8](../benchmarks/bench_rotate.py) measured **24.88 µs p50**
and **31.25 µs p99** on macOS 27.2.1 arm64, CPython 3.14.7 and
`cryptography` 50.0.2. Both percentiles were below 1,000 µs. After 100 warm-ups,
each of 20,000 samples parsed the same old local header, verified and replaced
its record, and encoded the new header and journal. The timed section excludes
fixture creation, body copying, filesystem operations and provider calls.
Release checks still require both reference runners.

### Cost of a full sync on macOS

macOS keeps data in the drive's cache after `fsync`, so `rotate` and `unseal_to_path` use
`F_FULLFSYNC` there ([ADR-0077](decisions.md#adr-0077-keep-recovery-evidence-and-sync-to-the-medium)).
On 2026-12-29, on an Apple M1 with its internal drive, macOS 27.2.1 and CPython 3.11.17, two rounds of
60 files of 1 KB each gave these medians per file:

| Call | `fsync` | `F_FULLFSYNC` |
| --- | --- | --- |
| `rotate`, local KEK | 0.42 and 0.70 ms | 10.8 and 12.4 ms |
| `unseal_to_path` | 0.31 and 0.38 ms | 8.9 and 9.0 ms |

The host was not idle. Other systems use `fsync` as before. On 2026-12-30 rotation got one more sync,
of the directory after it deletes the journal
([ADR-0083](decisions.md#adr-0083-sync-every-file-that-the-command-creates)). On the same machine the
median of `rotate` went from 8.6 and 8.7 ms to 11.2 and 11.7 ms per file.

### M8 measurements

**Before the read-ahead change, 2026-12-26.** Apple M1, eight physical cores,
AES and PMULL, macOS 27.2.1 arm64, `pytest-benchmark` 5.3.1. `src/` is identical
to `ac8e65d8be8f82c17e6fd2fde2092880794664d5` and the `uv.lock` blob is
`6b00d9cee3cb340c522867784e2cda3091d3739a`. The locked environment has CPython
3.14.7 and `cryptography` 51.0.1. The [floor environment](decisions.md#adr-0040-the-floor-job-installs-the-published-floors-not-the-lock)
has CPython 3.11.17 and `cryptography` 50.0.0. The range of the samples follows
each median. The host was not idle (load average 2.2). No comparable v1 release
exists for the regression rule.

| Objective | Locked | Floor | Target |
| --- | --- | --- | --- |
| P1 seal | **55.0 %** (52.1–58.7), below target | **52.7 %** (52.1–56.0), below target | ≥ 75 % |
| P1 unseal | **48.4 %** (47.5–93.0), below target | **51.7 %** (50.2–66.2), below target | ≥ 75 % |
| P2 seal | 3.07 GiB/s (2.56–3.14) | 2.94 GiB/s (2.90–2.97) | ≥ 1 GiB/s |
| P2 unseal | 2.72 GiB/s (1.90–2.77) | 2.86 GiB/s (2.20–2.90) | ≥ 1 GiB/s |
| P5 seal, p50 / p99 | 23.71 / 26.12 µs | not measured | ≤ 50 / 200 µs |
| P5 unseal, p50 / p99 | 23.79 / 25.88 µs | not measured | ≤ 50 / 200 µs |
| P8 rotation, p50 / p99 | 22.87 / 24.25 µs | not measured | ≤ 1,000 µs |
| P11 whole seals | **0.87×** (0.81–1.14), below target | **0.92×** (0.84–1.01), below target | ≥ 2× on ≥ 4 physical cores |
| Raw AES-GCM in the P11 rounds | 2.90× (2.56–3.36) | 2.53× (2.26–2.90) | reference |
| P13 import | 40.57 ms (40.10–61.92) | not measured | ≤ 50 ms |

P1 misses its target in both directions. P11 misses it while raw AES-GCM scales
on the same host. Four whole seals kept only 1.2 cores busy (CPU / wall), so
most of their time goes to Python work that holds the GIL.

**After the read-ahead change, 2026-12-26.** [ADR-0070](decisions.md#adr-0070-read-one-block-ahead)
changed the stream loop. To cancel the load of the host, the old and new `src/`
trees (`8299e09f` and `cd7413f6`) ran alternately in one session, twice each, on
the same machine and in the same two environments as above. Each value is the
median of 14 pairs for P1 and P2 and of 10 rounds for P11, with the range in
parentheses. The load average was between 4.3 and 7.5, which widens the ranges.

| Objective | Locked, before | Locked, after | Floor, before | Floor, after | Target |
| --- | --- | --- | --- | --- | --- |
| P1 seal | 55.4 % (45.0–69.1) | **81.4 %** (76.5–91.5) | 52.2 % (49.5–56.1) | **80.0 %** (73.0–85.9) | ≥ 75 % |
| P1 unseal | 60.4 % (52.4–79.6) | **82.1 %** (65.4–120.1) | 52.8 % (47.0–80.3) | **84.8 %** (57.3–120.9) | ≥ 75 % |
| P2 seal, GiB/s | 2.83 (1.90–3.00) | 4.45 (4.07–4.61) | 2.57 (2.44–2.80) | 4.32 (3.96–4.51) | ≥ 1 |
| P2 unseal, GiB/s | 2.57 (1.25–3.01) | 3.90 (1.79–4.55) | 2.69 (1.37–2.86) | 4.08 (1.40–4.47) | ≥ 1 |
| P11 whole seals | 0.98× (0.91–1.34) | **1.48×** (1.22–2.22), below target | 1.05× (0.93–1.22) | **1.43×** (1.30–2.05), below target | ≥ 2× |
| Raw AES-GCM in the P11 rounds | 2.41× (1.56–3.01) | 2.47× (1.44–3.33) | 2.54× (2.00–2.92) | 2.49× (1.92–3.07) | reference |

An earlier session the same day, at a load average of 3.5 to 6.1, measured the
loop before its last review fix. It gave 80.4 % and 84.0 % for P1 and 1.59× for
P11 in the locked environment.

The objectives that the change does not target stayed within their limits. Two
runs of each tree, alternated in the locked environment, gave these results.
The percentiles are p50 / p99.

| Objective | Before | After | Target |
| --- | --- | --- | --- |
| P5 seal, µs | 27.54 / 45.92 and 23.71 / 28.42 | 23.96 / 31.50 and 24.88 / 28.42 | ≤ 50 / ≤ 200 |
| P5 unseal, µs | 29.12 / 48.16 and 23.83 / 31.00 | 23.92 / 32.92 and 27.08 / 30.08 | ≤ 50 / ≤ 200 |
| P8 rotation, µs | 26.21 / 32.42 and 23.08 / 28.33 | 22.96 / 32.58 and 24.79 / 28.67 | ≤ 1,000 |
| P13 import, ms | 41.96 and 39.22 | 40.69 and 45.46 | ≤ 50 |

P1 is met locally in both directions, and P11 missed the target it had then.

**Cheaper blocks, 2026-12-27.** A [hosted run](https://github.com/Voynan/aegis/actions/runs/52135459608)
with the `src/` of the table above missed P1. It gave 74.1 % in both directions on `ubuntu-latest`,
and 73.9 % (60.8–84.8) sealing and 87.4 % (71.7–131.1) opening on `macos-latest`.
[ADR-0072](decisions.md#adr-0072-make-each-block-cheaper-without-moving-a-check) then removed Python
work around the cipher. Before and after ran alternated on the same Apple M1, in ten fresh processes
each. Every process took the median of five pairs of 256 MiB. Each value is the median of the ten,
with the range in parentheses.

| P1, target ≥ 75 % | Locked, before | Locked, after | Floor, before | Floor, after |
| --- | --- | --- | --- | --- |
| Seal | 80.3 % (80.2–80.8) | 82.6 % (82.4–83.6) | 79.9 % (79.6–80.4) | 82.4 % (82.2–82.6) |
| Unseal | 80.8 % (77.5–81.0) | 83.3 % (82.9–83.6) | 80.6 % (80.3–80.8) | 83.3 % (82.9–85.6) |

The [hosted evidence](#hosted-evidence) below measures this change on both reference runners.

**What limits P11.** These figures predate the cheaper blocks. The raw reference
above only calls the cipher. To compare equal work, a minimal loop with `cryptography` alone read, encrypted and wrote
the same 512 MiB per worker, without a header, AAD or final flag. Medians of
nine alternated rounds in the locked environment:

| Four threads against one | 1 thread, GiB/s | 2 threads | 4 threads | Speedup of four | Cores busy |
| --- | ---: | ---: | ---: | ---: | ---: |
| Cipher only, one reused segment | 5.85 | 11.19 | 16.17 | 2.79× (1.78–3.35) | 3.3 |
| `cryptography`, same job | 4.65 | 8.68 | 7.71 | 1.67× (1.54–1.85) | 2.2 |
| Aegis `Vault.seal` | 4.59 | 6.21 | 6.85 | 1.60× (1.40–2.05) | 2.0 |

`cryptography` alone also stays below 2× on this job. Each chunk returns to
Python to read and write, and four threads then wait for the GIL. Processes do
not share it, and they scaled better than threads in every session for Aegis.

The speedups depend on the other load of the host. Over every session between the
change and the runs of the next table, the medians of Aegis went from 0.80× to 1.72× with four threads
and from 1.42× to 3.24× with four processes. Those of `cryptography` on the same
job went from 0.39× to 1.79× and from 1.28× to 3.33×. In the five sessions that
alternated both in every round, Aegis kept 83 % to 93 % of the four-thread
throughput of `cryptography`. Sessions that timed them apart varied much more.

**P11 with its current target, 2026-12-26.** [ADR-0071](decisions.md#adr-0071-measure-p11-against-cryptography)
replaced the 2× target with a ratio to the same job. The [benchmark](../benchmarks/bench_parallel.py)
(blob `d63ed101`, `src/` tree `cd7413f6`) ran three times in each environment, alternated, on
the same Apple M1 under heavy load from other work, with a load average between 13 and 23. Each
value is the median of six rounds, with the range in parentheses.

| Run | Aegis ÷ `cryptography`, target ≥ 75 % | Speedup, Aegis | Speedup, `cryptography` | Speedup, raw |
| --- | --- | ---: | ---: | ---: |
| Locked, 1 | 89.6 % (47.1–98.1) | 1.28× | 1.41× | 2.01× |
| Locked, 2 | 76.2 % (74.7–81.9) | 1.35× | 1.62× | 2.39× |
| Locked, 3 | 75.6 % (70.8–85.7) | 1.31× | 1.57× | 2.54× |
| Floor, 1 | 79.4 % (67.2–95.1) | 1.39× | 1.68× | 2.03× |
| Floor, 2 | 75.3 % (71.2–84.2) | 1.39× | 1.69× | 2.36× |
| Floor, 3 | 77.8 % (71.7–93.0) | 1.38× | 1.70× | 2.40× |

Every run passes, four of them by less than three points. An earlier set of five rounds, at a
load average of 4.6 to 6.3, gave 75.6 % to 93.7 %. One exploratory session of twelve rounds under
the heavy load gave 72.2 % in both environments, below the limit. These local figures do not
settle P11. The [hosted evidence](#hosted-evidence) does. Aegis speedups across both sets were
1.28× to 1.78×, an observation and not a promise.

**Single-pair run, earlier on 2026-12-26.** The first version of these
benchmarks timed one pair per direction, with CPython 3.14.7, `cryptography`
50.0.2 and the same `src/`. It gave P1 55.22 % for sealing and 79.07 % for
opening, P2 3.00 and 1.86 GiB/s, and P11 1.01×. The opening value was an outlier of the first pair and
does not show that P1 was met. Another run of that version gave 60.51 %.

**Floor check at 44.0.0, the floor until 2026-12-26.** In an isolated [lowest-direct environment](decisions.md#adr-0040-the-floor-job-installs-the-published-floors-not-the-lock)
with CPython 3.11.17, `cryptography` 44.0.0 and Click 8.1.0, we repeated
the [raw and public probes](../benchmarks/bench_parallel.py) three times.
Each worker processed 16 MiB for warm-up and 512 MiB for measurement.
The single-worker count was 536,870,912 bytes and the four-worker total
was 2,147,483,648 bytes. All times below are milliseconds.

| Floor workload | One wall / CPU | Four wall / CPU | Aggregate speedup |
| --- | ---: | ---: | ---: |
| Raw 1 | 91.20 / 91.21 | 359.21 / 359.83 | 1.016× |
| Raw 2 | 90.85 / 90.86 | 360.30 / 360.81 | 1.009× |
| Raw 3 | 90.42 / 90.38 | 367.34 / 367.72 | 0.985× |
| Seal 1 | 239.61 / 231.87 | 726.53 / 727.83 | 1.319× |
| Seal 2 | 187.83 / 187.04 | 748.12 / 746.74 | 1.004× |
| Seal 3 | 177.57 / 177.43 | 717.56 / 718.92 | 0.990× |

With the same Python 3.11.17 and hardware, `cryptography` 50.0.2 from the
lock of that day gave 2.84–3.08× raw speedup and 3.34–3.54 times as much
process CPU time as elapsed time with four workers. Whole seals reached only
0.86–1.22×.
At 44.0.0 the raw CPU and wall times stayed nearly equal, so its four threads
ran one at a time.

**Version check, 44.0.0 to 51.0.1.** [ADR-0069](decisions.md#adr-0069-raise-the-cryptography-floor-to-500)
raised the floor to 50.0 the same day. On the same Apple M1 with CPython
3.11.17, each version ran the raw probe in a fresh process, one after another.
Each value is the median of five rounds with 512 MiB per worker, with the range
in parentheses. A CPU to wall ratio above 1 means threads were encrypting at
the same time.

| Raw AES-GCM, four workers | Aggregate speedup | CPU / wall |
| --- | ---: | ---: |
| 44.0.0 | 1.00× (0.97–1.09) | 1.00 (0.99–1.00) |
| 46.0.7 | 1.01× (0.99–1.05) | 1.00 (1.00–1.00) |
| 47.0.0 | 1.00× (0.99–1.06) | 1.00 (1.00–1.00) |
| 48.0.0 | 1.01× (0.99–1.04) | 1.00 (1.00–1.00) |
| 49.0.0 | 1.00× (1.00–1.08) | 1.00 (1.00–1.00) |
| **50.0.0, the floor** | 3.02× (2.84–3.32) | 3.48 (3.35–3.51) |
| 50.0.2 | 3.08× (2.74–3.14) | 3.52 (3.28–3.61) |
| 51.0.1 | 2.90× (2.72–3.17) | 3.30 (3.24–3.45) |

Three earlier sets of runs at 50.0.0, while the host carried more load, gave
median speedups between 1.51× and 2.12× and median CPU to wall ratios above 2.
44.0.0 stayed at 0.99 under the same load.

Whole seals did not benefit before the read-ahead change. At 50.0.0 four of them in threads ran at
**0.92×** (0.84–1.01) the speed of one, against 2.50× (2.20–2.61) for four
processes timed from a common start. The GIL check at the floor is settled.

### Format version 2

[ADR-0074](decisions.md#adr-0074-bind-each-file-to-its-context-in-the-header) derives one more key
per file. On 2026-12-29 we measured the code before and after it, alternated in ten fresh processes
each, on an Apple M1 with CPython 3.14 and `cryptography` 51.0.1. Each value is the median of the
ten.

| | Before | After | Target |
| --- | ---: | ---: | ---: |
| P5 seal, p50 / p99, µs | 23.2 / 24.4 | 26.0 / 27.2 | ≤ 50 / 200 |
| P5 unseal, p50 / p99, µs | 23.5 / 24.9 | 26.6 / 27.6 | ≤ 50 / 200 |
| P1 seal / unseal | 82.7 % / 83.0 % | 82.5 % / 83.1 % | ≥ 75 % |
| `rewrap` of a small file, p50, µs | 27.8 | 28.3 | reported |

A seal and an open each cost about 3 µs more. Throughput does not change.
[Redacted keys](decisions.md#adr-0075-redact-keys-in-every-frame) then added about 1 µs to each,
measured the same way: 27.1 µs to seal and 27.8 µs to open at the median. On 2026-12-30
[opaque keys](decisions.md#adr-0080-keep-keys-in-objects-that-hold-no-readable-bytes) added about 1 µs
more to each. In five alternated runs the median went from 26.0 to 27.1 µs to seal, and from 26.1 to
27.2 µs to open. The hosted results below came before these changes.

### Hosted evidence

Both reference runners measured every objective twice on 2026-12-27, with CPython 3.14.8 and
`cryptography` 51.0.1. The [first run](https://github.com/Voynan/aegis/actions/runs/52135459608)
used commit `bb21f37`, before the cheaper blocks, with 7 pairs, 6 rounds and 10 imports. The
[second run](https://github.com/Voynan/aegis/actions/runs/52150243318) used commit `6216ac5`, with
that change and the current sample counts. Each value is the median, with the range in parentheses.
P5 and P8 show p50 / p99. The macOS job of the first run is attempt 2, because attempt 1 never got
a runner. Each runner therefore measured once per run.

A rebase merge changes commit IDs, so these object IDs identify what ran:

| Run | `src/` tree | `benchmarks/` tree | `uv.lock` blob |
| --- | --- | --- | --- |
| First | `cd7413f6` | `d6bc1658` | `6b00d9ce` |
| Second | `9d273010` | `e564dd2b` | `6b00d9ce` |

| Objective | Ubuntu, first | Ubuntu, second | macOS, first | macOS, second | Target |
| --- | --- | --- | --- | --- | --- |
| P1 seal | **74.1 %** (73.2–75.2), missed | 75.3 % (74.1–76.5) | **73.9 %** (60.8–84.8), missed | 81.8 % (43.9–88.9) | ≥ 75 % |
| P1 unseal | **74.1 %** (73.8–75.1), missed | 77.4 % (75.3–80.0) | 87.4 % (71.7–131.1) | 83.9 % (60.7–142.2) | ≥ 75 % |
| P2 seal / unseal, GiB/s | 4.87 / 4.90 | 5.01 / 5.08 | 2.31 / 2.51 | 4.21 / 4.12 | ≥ 1 |
| P5 seal, µs | 23.8 / 37.1 | 23.4 / 39.7 | 27.0 / 189.3 | 22.2 / 29.0 | ≤ 50 / 200 |
| P5 unseal, µs | 24.6 / 33.5 | 24.3 / 43.0 | 27.5 / 170.8 | 22.5 / 30.5 | ≤ 50 / 200 |
| P8 rotation, µs | 24.0 / 32.2 | 23.8 / 41.5 | 28.4 / 248.6 | 21.8 / 29.2 | ≤ 1,000 |
| P11 | 87.3 % (86.2–91.0) | 91.3 % (87.4–93.8) | **74.5 %** (57.6–90.4), missed | 89.5 % (68.4–144.8) | ≥ 75 % |
| Four seals against one | 0.84× (0.82–0.99) | 0.82× (0.78–0.84) | 0.93× (0.72–1.05) | 1.40× (1.20–1.96) | reported |
| `cryptography`, same job | 0.88× (0.81–0.89) | 0.85× (0.82–0.86) | 1.03× (0.83–1.21) | 1.54× (1.12–2.01) | reported |
| Raw AES-GCM | 1.77× (1.43–1.82) | 1.57× (1.51–1.60) | 1.52× (1.20–1.89) | 2.41× (1.65–3.02) | reported |
| P13, ms | 39.4 (38.4–40.0) | 38.0 (37.5–38.8) | **87.6** (60.1–153.6), missed | 33.1 (30.6–37.1) | ≤ 50 |
| `cryptography` import, ms | not measured | 10.3 (10.1–11.1) | not measured | 9.5 (9.0–18.7) | reference |

The second run meets every objective on both runners. Three limits apply:

- **P1 on Ubuntu has almost no margin when sealing.** The median is 0.3 points above the target,
  and some samples are below it. A later run can miss.
- **The macOS hosts differ.** Raw AES-GCM took 22.5 µs per segment in the first run and 10.9 µs
  in the second. The code that P13 imports changed only inside `stream.py`, so the difference
  points to the host.
- **Threads added throughput in one of the four measurements.** Four seals ran slower than one in
  both Ubuntu runs and in the first macOS run. `cryptography` alone did little better.

| Runner | Processor | Cores |
| --- | --- | --- |
| `ubuntu-latest` | AMD EPYC 9V74 | 2 physical, 4 threads, all four allowed, quota not reported |
| `macos-latest` | Apple M1 (Virtual) | 3 physical, 3 logical, AES and PMULL available |

**The next weekly run missed two objectives on macOS.** The
[run of 2026-12-28](https://github.com/Voynan/aegis/actions/runs/52316316476) measured `ac511a1`,
which has the same `src/` tree and lock as the second run.

| Objective | Ubuntu | macOS | Target |
| --- | --- | --- | --- |
| P1 seal / unseal | 83.4 % / 84.0 % | 75.9 % / 82.2 % | ≥ 75 % |
| P2 seal / unseal, GiB/s | 8.96 / 8.91 | 2.38 / 2.45 | ≥ 1 |
| P5 seal, µs | 17.1 / 26.6 | 24.8 / **201.9**, missed | ≤ 50 / 200 |
| P5 unseal, µs | 18.3 / 64.8 | 24.8 / 176.8 | ≤ 50 / 200 |
| P8 rotation, µs | 17.9 / 24.5 | 23.5 / 116.2 | ≤ 1,000 |
| P11 | 95.6 % | 83.2 % | ≥ 75 % |
| P13, ms | 36.2 | **77.2**, missed | ≤ 50 |
| `cryptography` import, ms | 9.6 | 21.3 | reference |

The import of `cryptography` alone also took more than twice as long as in the second run, and raw
AES-GCM took 19.4 µs per segment instead of 10.9 µs, so this macOS host was slow. That explains the miss but does not remove it: a release candidate that
measures on such a host does not pass.

**With every correction of the reviews, one objective missed on macOS.** The
[run of 2026-12-30](https://github.com/Voynan/aegis/actions/runs/52879666205) measured `9605093`, with `src/`
tree `3b1b8b0f`, `benchmarks/` tree `6c7783be` and the same lock. It is the first run with format version 2.

| Objective | Ubuntu | macOS | Target |
| --- | --- | --- | --- |
| P1 seal / unseal | 81.7 % / 81.5 % | 75.2 % / 83.7 % | ≥ 75 % |
| P2 seal / unseal, GiB/s | 2.69 / 2.70 | 2.76 / 2.82 | ≥ 1 |
| P5 seal, µs | 45.5 / 64.2 | 29.6 / 138.7 | ≤ 50 / 200 |
| P5 unseal, µs | 47.3 / 66.4 | 29.9 / 177.7 | ≤ 50 / 200 |
| P8 rotation, µs | 59.9 / 81.9 | 41.6 / 188.2 | ≤ 1,000 |
| P11 | 84.4 % | 81.4 % | ≥ 75 % |
| P13, ms | 47.2 | **54.8**, missed | ≤ 50 |
| `cryptography` import, ms | 13.0 | 17.3 | reference |

Both hosts were slow. Ubuntu ran on an AMD EPYC 7763 instead of a 9V74. Raw AES-GCM took 18.5 µs per segment
there and 16.2 µs on macOS. To separate the host from the code, we compared `ac511a1` and `9605093`
side by side on one Apple M1, with CPython 3.14.7:

| Median | `ac511a1` | `9605093` |
| --- | ---: | ---: |
| `import aegis`, 60 processes each | 38.6 ms | 38.0 ms |
| `seal_bytes`, 1 KiB | 24.1 µs | 30.4 µs |
| `unseal_bytes`, 1 KiB | 24.3 µs | 30.7 µs |

- **The import did not get slower**, so the miss of P13 comes from the host. It still counts as a miss.
- **A small call costs about 6 µs more** than before the reviews. The context tag of version 2 and the opaque
  keys are the price. P5 has a margin of 2.7 µs on the slower Ubuntu host.

**The import then became a third faster.** Aegis no longer loads `logging`, and loads `tempfile` only in
`unseal_to_path` ([ADR-0087](decisions.md#adr-0087-load-only-the-modules-that-an-import-needs)). On the same Apple M1 the
median went from 38.2 to 25.2 ms.

**The hosted run confirms it on Ubuntu.** The
[next run](https://github.com/Voynan/aegis/actions/runs/52887620534) measured `5a285ff`, with `src/` tree `cb7ec5b2`
and the same benchmarks and lock.

| Objective | Ubuntu | macOS, slow host | Target |
| --- | --- | --- | --- |
| P1 seal / unseal | 81.8 % / 81.7 % | 80.9 % / 84.7 % | ≥ 75 % |
| P2 seal / unseal, GiB/s | 2.72 / 2.71 | 2.54 / 2.83 | ≥ 1 |
| P5 seal, µs | 44.7 / 67.5 | 36.1 / **467.5**, missed | ≤ 50 / 200 |
| P5 unseal, µs | 47.2 / 67.7 | 32.3 / **291.6**, missed | ≤ 50 / 200 |
| P8 rotation, µs | 59.9 / 96.1 | 44.4 / 307.0 | ≤ 1,000 |
| P11 | 83.2 % | 89.4 % | ≥ 75 % |
| P13, ms | 33.9 | **63.2**, missed | ≤ 50 |
| `cryptography` import, ms | 13.1 | 25.6 | reference |

Ubuntu got the same processor model as in the run before, and `cryptography` took the same time, so the fall from 47.2 to
33.9 ms comes from the code. The macOS host was the slowest of the four that have a reference. This run led to
[ADR-0088](decisions.md#adr-0088-count-a-benchmark-run-only-on-a-host-of-normal-speed). By that rule it would not count on
macOS, so P13 is still unconfirmed there after ADR-0087.

**The first candidate for 1.0.0 missed two objectives on Ubuntu.** The
[run of 2026-12-31](https://github.com/Voynan/aegis/actions/runs/53040961131) measured `8141400`, with the same `src/` tree,
`benchmarks/` tree `9b4de8a7` and `uv.lock` blob `61dd6a5c`. Ubuntu counted on its first start and macOS on its third. The
targets are those of that day.

| Objective | Ubuntu | macOS | Target |
| --- | --- | --- | --- |
| P1 seal / unseal | **64.9 %** / **66.5 %**, missed | 82.2 % / 82.0 % | ≥ 75 % of raw AES-GCM |
| P2 seal / unseal, GiB/s | 4.60 / 4.69 | 4.45 / 4.11 | ≥ 1 |
| P5 seal, µs | 46.9 / 57.8 | 29.2 / 121.2 | ≤ 50 / 200 |
| P5 unseal, µs | **50.7** / 62.5, missed | 29.7 / 170.2 | ≤ 50 / 200 |
| P8 rotation, µs | 62.6 / 76.2 | 40.2 / 160.9 | ≤ 1,000 |
| P11 | 92.7 % | 84.3 % | ≥ 75 % |
| P13, ms | 32.2 | 29.2 | ≤ 50 |
| `cryptography` import, ms | 12.1 | 12.1 | reference |

It was the first Intel host, a Xeon Platinum 8370C. In the same run `cryptography` alone, with one worker on the job of
P11, reached 69.4 % of raw AES-GCM, so no Aegis could reach 75 % there. The release stopped. The key schedule became
cheaper ([ADR-0092](decisions.md#adr-0092-extract-once-per-file)), and P1 and P5 got the reference that P11 already had
([ADR-0093](decisions.md#adr-0093-measure-p1-and-p5-against-cryptography)).

**Three exploratory runs fixed the new targets.** The runs
[53052930912](https://github.com/Voynan/aegis/actions/runs/53052930912),
[53053143315](https://github.com/Voynan/aegis/actions/runs/53053143315) and
[53053341155](https://github.com/Voynan/aegis/actions/runs/53053341155) measured `4082f9e` on 2026-12-31, the branch of ADR-0093 before
its merge, with `src/` tree `5147fe47`. They decide nothing about the release.

| Host | P1 seal / unseal | P5 seal / unseal | P5 p99, µs | p99 ratio | Counts |
| --- | --- | --- | --- | --- | --- |
| Ubuntu, Intel Xeon 8573C | 96.9 % / 98.0 % | 51.4 % / 45.5 % | 53.2 / 55.1 | 57.5 % / 54.4 % | yes |
| Ubuntu, AMD EPYC 7763 | 94.9 % / 94.5 % | 51.0 % / 44.3 % | 67.2 / 64.3 | 57.4 % / 55.0 % | yes |
| Ubuntu, AMD EPYC 9V45 | 91.7 % / 93.1 % | 60.2 % / 53.7 % | 25.4 / 25.5 | 66.5 % / 62.7 % | yes |
| macOS, first | 99.1 % / 92.2 % | 58.5 % / 52.0 % | 174.1 / 161.1 | 49.2 % / 40.7 % | yes |
| macOS, second | 96.2 % / 89.9 % | 57.7 % / 51.2 % | 261.6 / 219.2 | 45.2 % / 44.7 % | yes |
| macOS, third | 97.6 % / 97.5 % | 58.7 % / 52.1 % | 97.7 / 138.5 | 50.4 % / 41.8 % | no |

The p99 of P5 still had a limit of 200 µs in that commit, and the second macOS host missed it. `cryptography` alone had a p99
of 118.1 and 98.0 µs there, six times its own median, so the limit became a ratio too. P2, P8, P11 and P13 met their targets on every
host. Of the raw cipher, P1 would have been 66.5 % and 68.4 % on the Intel host.

**The candidate that became 1.0.0 met every objective on both runners.** The
[run of 2026-12-31](https://github.com/Voynan/aegis/actions/runs/53054893256) measured `073f1b0`, with `src/` tree `5147fe47`, `benchmarks/` tree
`91acb49d` and `uv.lock` blob `61dd6a5c`. Ubuntu counted on its first start and macOS on its third.

| Objective | Ubuntu | macOS | Target |
| --- | --- | --- | --- |
| P1 seal / unseal | 93.2 % / 94.1 % | 90.2 % / 88.3 % | ≥ 80 % of `cryptography` |
| P2 seal / unseal, GiB/s | 5.29 / 5.33 | 2.46 / 1.99 | ≥ 1 |
| P5 seal / unseal | 51.7 % / 44.7 % | 58.5 % / 52.0 % | ≥ 40 % of `cryptography` |
| P5 at the p99, seal / unseal | 56.6 % / 52.1 % | 51.8 % / 47.6 % | ≥ 30 % of `cryptography` |
| P5 seal, µs | 29.6 / 44.7 | 27.4 / 213.2 | p50 ≤ 100 |
| P5 unseal, µs | 32.6 / 47.4 | 27.5 / 198.1 | p50 ≤ 100 |
| P8 rotation, µs | 32.4 / 47.6 | 30.0 / 188.2 | ≤ 1,000 |
| P11 | 91.9 % | 94.5 % | ≥ 75 % |
| P13, ms | 28.1 | 28.8 | ≤ 50 |
| `cryptography` import, ms | 10.6 | 11.5 | reference |

Ubuntu ran on an Intel Xeon Platinum 8573C. On macOS the p99 of `seal_bytes` would have missed the old limit of 200 µs, and that
of `cryptography` alone was 110.5 µs. The first two macOS hosts did not count, with 19.7 and 20.8 ms for the import of
`cryptography`. They missed only P13, with 52.9 and 51.3 ms.

For a release candidate, match the commit and lock IDs in each `runner.txt` to the candidate
before using `bench.json`, and record the topology beside the P11 ratio.

## 6. Gates

| Kind | Objectives | When | A miss… |
|---|---|---|---|
| Blocking test | P3, P4, P6, P7, P9, P10, P12, P14 | every PR, every matrix cell | fails the PR |
| Benchmark | P1, P2, P5, P8, P11, P13 | weekly, on release tags, manually | the maintainer opens an issue for a miss |
| Release check | all benchmarks | the release candidate, on a [host that counts](#5-how-it-is-measured) of both reference runners | **blocks the release** — 1.0 and every minor |

**Regression rule.** A P1 drop of more than 10 percentage points against the previous release
is investigated before release, even if still above target.

## 7. Non-goals

- **Beating `cryptography` or OpenSSL.** Aegis sits on top of them; raw AES-GCM is the
  ceiling.
- **Using several cores inside one call.** No internal threading
  ([ADR-0007](decisions.md#adr-0007-no-async-api-in-10)). Parallelism is whole calls in a pool.
- **Async throughput.** There is no async API.
- **Speed with slow I/O.** When a disk or a network is the bottleneck, Aegis only promises
  not to buffer (P3). End-to-end speed belongs to the application.
- **Tunable chunk size.** Fixed by the suite
  ([ADR-0010](decisions.md#adr-0010-64-kib-chunks)).
- **Free-threaded CPython.** Not benchmarked in 1.0.

## 8. Changing an objective

- **Tightening a target:** a PR that edits this document, with benchmark output from both
  reference runners.
- **Loosening a target:** the same, plus the reason in the PR description. Loosening P3 or P4
  also needs a reviewer's explicit agreement, as
  [tests.md § 5](tests.md#5-layer-4--constant-memory-as-a-tested-invariant) already requires.
- **Changing an exact objective** (P6, P7, P9, P10, P14) is a format or architecture change
  and follows those documents' rules instead.
