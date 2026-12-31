# Testing strategy

In a cryptography library the suite is not there to catch regressions. **It is the argument
that the code deserves trust.** A reviewer who cannot audit our AES will read our tests, so
the tests are written to be read.

---

## 1. Principles

1. **Test the invariant.** For example, every byte delivered by a streaming reader belongs
   to an authenticated chunk. Check that property across generated inputs and boundary cases.
2. **The frozen vectors are the compatibility promise.** If a code change makes them fail,
   the code is wrong. They are never regenerated to match new behaviour — regenerating them
   *is* a format change ([file-format.md § 8](file-format.md#8-changing-this-format)).
3. **Randomness lives at the edges**, so the risky code is testable as a pure function.
   If a test needs to patch `os.urandom` to reach `envelope.py` or `stream.py`, the
   architecture broke, not the test
   ([architecture.md § 4](architecture.md#4-the-purity-boundary-randomness-lives-at-the-edges)).
4. **Failure modes are asserted, not observed.** Every test that expects an error asserts
   the *specific* class. `pytest.raises(AegisError)` is too weak to be a test.
5. **Never assert on a message string.** Errors carry structured attributes for that.
6. **No test touches the network, the clock, or a real home directory.**

## 2. The layers

| # | Layer | Answers | Tool | Gate |
|---|---|---|---|---|
| 1 | Frozen vectors (KAT) | "Will today's file open in five years?" | `pytest` + JSON | blocking |
| 2 | Property round-trip | "Does it work for every input, every stream shape, every read pattern?" | Hypothesis | blocking |
| 3 | Adversarial | "Can a tampered file ever produce plaintext?" | Hypothesis | blocking |
| 4 | Constant memory | "Is 'streaming' true, or marketing?" | `tracemalloc` | blocking |
| 5 | Rotation & dogfood | "Does rotation really not touch the body? Is the public API complete?" | `pytest` + AST | blocking |
| 6 | Unit | "Does each module do its one job?" | `pytest` | blocking |
| 7 | Integration | "Does the CLI work end to end?" | subprocess | blocking |
| 8 | Benchmarks | "Did throughput regress?" | `pytest-benchmark` | **not** a PR gate |

Layers 1–5 have their own sections. The [M4 reference](dev/m4-vector-review.md)
pins the output of the M3 public API and the underlying primitives.

```
tests/
├── vectors/v1.json            # frozen. Read-only forever. Proves that version 1 is refused.
├── vectors/v2.json            # frozen. Read-only forever. Its generator is beside it.
├── unit/                      # format, context, envelope, keys, errors
├── property/                  # round-trip, short reads, readers, canonicalization
├── adversarial/               # the mutation property, the final flag and the context binding
├── invariants/                # memory ceiling, rotation body-identity, dogfood imports
└── integration/               # the CLI
benchmarks/                    # separate suite, separate command
```

The Django adapter's tests arrive with the adapter in V2 ([dev/v2-django.md](dev/v2-django.md)).

**M6 integration.** Run the [CLI](architecture.md#12-the-cli) in subprocesses.
Exercise both [entry points](stack.md#41-cli--click), every exit code
from 0 to 6, binary pipes including Windows, and inspection without a
configured key. Check that an operational I/O error participates in
recursive first-failure reporting ([ADR-0060](decisions.md#adr-0060-report-operational-io-failures-with-exit-code-6)).
Verify that [sealing to an existing path](decisions.md#adr-0061-create-sealed-output-exclusively)
exits 2 before reading input and preserves the previous bytes.
Exercise [typed context](decisions.md#adr-0064-interpret-cli-paths-and-context)
in both directions between Python and the CLI. Cover path aliases, private
caller-key creation and [cleanup after partial output](decisions.md#adr-0065-protect-sealed-output-and-caller-keys).
Run [recursive rotation](decisions.md#adr-0066-traverse-rotation-trees-in-a-defined-order)
against a mixed tree, including a recoverable file. Check skip reports,
first-failure order and the summary with and without `--fail-fast`.
Use the [public API import check](#6-layer-5--rotation-and-dogfood)
and measure [P9 and P12](performance.md#3-objectives) independently.
Count physical reads below a redirected stdin buffer, exercise broken data
and diagnostic pipes separately, and protect configured keys from journal
cleanup. Check [valid progress](decisions.md#adr-0045-reject-invalid-write-counts)
on small CLI key writes as well. An invalid count from a CLI output is an
operational failure. Check unavailable descriptors, single-value key
options, directory syntax, report and diagnostic redirection, and journal
name equivalence on the actual filesystem. The [M6 test map](testing/trace-check.md#m6-command-line-interface)
identifies the process and in-process tests for each contract.

## 3. Layer 1 — Frozen vectors (KAT)

A versioned JSON file pinning, for fixed inputs, the exact expected output byte for byte.

```json
{
  "format_version": 2,
  "generated": "2026-12-30",
  "note": "FROZEN. Regenerating this file is a format change. See docs/file-format.md §8.",
  "cases": [
    {
      "name": "local-kek/0",
      "mode": "local-kek", "kek_hex": "…", "dek_hex": "…", "salt_hex": "…",
      "body_key_hex": "…", "nonce_prefix_hex": "…", "commitment_hex": "…",
      "context_tag_hex": "…",
      "context": [],
      "plaintext_hex": "",
      "expected_container_hex": "41454700020101…"
    }
  ]
}
```

**Required cases**, each in **all three custody modes**: caller-held, local KEK, and external.
External uses a deterministic test key source whose capacity is larger than its payload, so the
zero padding is pinned too.

- empty plaintext (one chunk, zero-length — the rule that keeps a bare header invalid)
- 1 byte
- 65535, 65536, 65537 bytes (the chunk boundary in all three directions)
- exactly 2 × 65536 bytes (a full final chunk, no empty trailing chunk)
- a context exercising every type tag, including `bool` versus `int` and the keys
  U+FF5E and U+1F600, whose UTF-8 order differs from UTF-16 code-unit order
- an empty context `{}` ([ADR-0020](decisions.md#adr-0020-context-is-required-but-may-be-empty))

Three more cases of 4 bytes pin the limits:

- an external source of capacity 1 and one of capacity 4,078, each with a payload that fills the
  record, so there is no padding
- a caller-held context with `False`, an empty key, an empty `str`, an empty `bytes` and both limits of
  an `int`

Every case pins the derived `body_key`, `nonce_prefix`, `commitment` and `context_tag` as well as
the container, so a key-schedule bug cannot hide behind a matching round-trip.

**One long case**, caller-held, of 300 chunks. A decoder whose counter stops at 1 or wraps at 256
passes every shorter case and fails this one. The corpus stores its SHA-256 instead of 19 MB.

Plus **negative vectors** — byte sequences that must be rejected, each with the exact expected
exception:

| Input | Exception |
|---|---|
| an empty file | `NotAnAegisFile` |
| `41 45` (a matching magic prefix, then nothing) | `MalformedHeader` |
| bad magic, also when only the fourth byte is wrong or only two bytes exist | `NotAnAegisFile` |
| a file that ends before the version or before the suite | `MalformedHeader` |
| `version = 1`, `version = 3` | `UnsupportedVersion` |
| `suite = 2` | `UnsupportedVersion` |
| `custody = 0x03` | `MalformedHeader` |
| caller-held with `custody_len ≠ 0` | `MalformedHeader` |
| local KEK with `custody_len` of 65 or 67, or with `payload_len ≠ 48` | `MalformedHeader` |
| external with `custody_len` of 17, 18 or 4 097 | `MalformedHeader` |
| external with `payload_len = 0`, or larger than `custody_len − 18` | `MalformedHeader` |
| non-zero padding in the custody record, in its first or only in its last byte | `MalformedHeader` |
| an all-zero `key_id` (the header a writer builds before filling in the wrap), local and external | `MalformedHeader` |
| a core cut short at 104 bytes; a custody record cut short | `MalformedHeader` |
| a caller-held file with another kind of vault, or another kind of file with a caller-held vault | `UsageError` |
| a local file with an external vault, or an external file with a local vault | `UnknownKek` |
| a complete header with no body | `TruncatedFile` |
| a body of 15 bytes | `TruncatedFile` |
| a two-chunk file cut right after its first chunk | `TruncatedFile` |
| 1–15 trailing bytes after an authenticated non-final block | `TruncatedFile` |
| 1–15 trailing bytes after a full final block or an invalid preceding block | `UnsealFailed` |
| a damaged chunk: the first of two, a short final one, or a full final one | `UnsealFailed` |
| a cut inside a chunk that leaves 16 bytes or more | `UnsealFailed` |
| a short last chunk that authenticates only as non-final | `UnsealFailed` |
| 32 bytes after a full final chunk | `UnsealFailed` |
| a flipped commitment byte | `KeyMismatch` |
| a caller-held file opened with another key | `KeyMismatch` |
| an unknown local or external `key_id` | `UnknownKek` |
| a damaged local wrap or external payload | `KeyMismatch` |
| a changed context tag, local or external | `KeyMismatch` |
| a changed context tag in a caller-held file, with a body that authenticates under it | `ContextMismatch` |
| a body that authenticates for another context under the original header | `ContextMismatch` |
| a context whose key differs only in its Unicode normalization, in both directions | `ContextMismatch` |
| a full final chunk re-encoded as a non-final chunk plus an empty final chunk | `UnsealFailed` |

Every row of the reading steps in [file-format.md § 6.2](file-format.md#62-unsealing) that a file can show has a
rejection here. Where a careless decoder could refuse a file for a second reason, a vector whose name ends in `complete`
breaks only the one rule.

**How they are generated.** By a standalone script, `tests/vectors/generate_v2.py`, which imports
no Aegis code and also builds the deliberately non-canonical case above. It wrote the file on 2026-12-30 and
refuses to write over it. A test compares its output with the file, and the test of the long case uses it
to build that container. The script for version 1, `tests/vectors/generate.py`, stays as documentation of
provenance. There is no `--update-vectors` flag, deliberately.

**How they are consumed.** The test injects `dek` and `salt` through the pure seam in `vault.py`
that the architecture already requires — no monkey-patching — seals, and compares the full
container to `expected_container_hex`. Then it unseals `expected_container_hex` and compares to
`plaintext_hex`. Both directions, every case.

Run `uv run pytest tests/unit/test_frozen_vectors.py` to replay version 2 and to check that
every container of `v1.json` is refused. The digests must equal those in the review records of
[version 1](dev/m4-vector-review.md) and [version 2](dev/m8-vector-review.md). Git checks out the vector JSON with LF on every platform.
Each negative entry names the positive case supplying its custody and context inputs.
The external fixture specifies its public lookup token in the JSON, and each external case its ID and
capacity. Byte-valued context entries use hexadecimal. The release job runs this same test
module against the installed wheel. Data of [version 1](../tests/vectors/v1.json) and [version 2](../tests/vectors/v2.json)

## 4. Layer 2 & 3 — Property-based testing

### 4.1 Round-trip

```python
@given(plaintext=st.binary(max_size=200_000), context=contexts())
def test_roundtrip(plaintext, context):
    assert unseal(seal(plaintext, context), context) == plaintext
```

Hypothesis will not find the chunk boundary on its own — 65536 is a needle in a 200 KB
haystack — so the sizes are supplied explicitly:

```python
BOUNDARIES = [0, 1, 15, 16, 17, 65535, 65536, 65537, 131071, 131072, 131073]
```

Framing bugs live at exactly those numbers.

**Stream shapes** ([ADR-0031](decisions.md#adr-0031-the-stream-io-contract-full-segments-full-writes-blocking-streams)).
Every test above uses `BytesIO`, which never returns a short read. Real sources do:

```python
@given(plaintext=st.binary(max_size=200_000), reads=st.lists(st.integers(1, 70_000), min_size=1))
def test_short_reads_and_partial_writes_change_nothing(plaintext, reads):
    trickle = TrickleStream(plaintext, read_sizes=reads)   # short reads, single bytes included
    sink = PartialWriteSink()                              # accepts part of each write
    seal_with(trickle, sink, dek=DEK, salt=SALT)
    assert sink.getvalue() == seal_with(BytesIO(plaintext), BytesIO(), dek=DEK, salt=SALT)
```

**Readers** ([ADR-0032](decisions.md#adr-0032-pull-style-readers-vaultsealed-and-vaultunsealed-seekable-when-the-source-is)):

- `vault.sealed()` produces the same bytes as `vault.seal()` for the same `dek` and `salt`.
- Reading `vault.unsealed()` to the end returns the plaintext, through `read`, `readinto` and
  `chunks()` alike.
- **Random access:** for arbitrary `(offset, length)` pairs, `reader.seek(offset);
  reader.read(length)` equals `plaintext[offset:offset + length]`, and `reader.size` equals
  `len(plaintext)`.

Also property-tested:

- **Canonicalization** — key order does not affect the encoding; distinct dictionaries never
  collide (`{"a|b": "c"}` vs `{"a": "b|c"}`, `1` vs `"1"` vs `True`); every accepted value
  round-trips through the encoder; every rejected type, subclasses included, raises
  `UsageError`.
- **Header** — `Header.from_bytes(h.to_bytes()) == h` for arbitrary valid headers in every
  custody mode, and `from_bytes` never raises anything outside `FormatError` for arbitrary inputs
  up to 105 + 4 096 bytes.

### 4.2 The adversarial suite

On a damaged body, unsealing raises and any bytes already written are an authenticated
prefix of the original plaintext. A malformed custody record fails before body output.
For a structurally valid external record, the provider's contract determines which
payloads it accepts under the file's key ID. If it accepts an equivalent representation
of the same wrap, the expected result is the original plaintext after the normal commitment
and chunk checks. [Format § 4.4](file-format.md#44-header-integrity-by-custody-mode)

| Mutation | Blocked by |
|---|---|
| Flip a bit in the immutable core, ciphertext or chunk tag | Core parsing, key recovery and commitment, or chunk authentication |
| Truncate at any offset | final-chunk flag → `TruncatedFile` where § 6.2 proves it, `UnsealFailed` inside a chunk |
| Append bytes | the extra data is not an authenticated chunk |
| Reorder two chunks | chunk counter in the nonce |
| Duplicate a chunk | chunk counter in the nonce |
| Drop a middle chunk | chunk counter in the nonce |
| Swap headers between two files | the body key and the core come from the header → `UnsealFailed` on chunk 0 |
| Transplant a body under a different header | same |
| Move a local wrap to a different core | Local wrap authentication → `KeyMismatch` |
| Unseal with a different context | context tag → `ContextMismatch`, before any chunk |
| Encrypt a body for another context with the file's DEK, under its header | context tag → `ContextMismatch` |
| Rewrite the tag of a wrapped file for another context | wrap authentication → `KeyMismatch` |
| Unseal with a different KEK | `UnknownKek` |
| Unseal a caller-held file with a different key | commitment → `KeyMismatch` |
| Change the custody byte | `MalformedHeader`, `UsageError` or `UnknownKek` — never plaintext |
| Supply an out-of-range record or payload length, or nonzero padding | Strict parsing → `MalformedHeader` |
| Open a truncated file through a seekable reader | final chunk checked at open → raises before any byte |

For a rejected input, assert the exact exception wherever the design specifies one.
The EOF table defines when truncation yields `TruncatedFile`. The header and
key-recovery rules specify `MalformedHeader`, `UnknownKek` and `KeyMismatch`.
[Unsealing rules](file-format.md#62-unsealing)

**The final flag has a suite of its own.** It is the only thing that reveals a cut
file, so [test_final_flag.py](../tests/adversarial/test_final_flag.py) does not trust
the library to check itself. It recovers each chunk's flag by trying both nonces with
`AESGCM` directly, and derives the expected flags from the length alone. It opens all
2ⁿ flag patterns of one to four chunks, cuts at and around every block boundary,
appended data and sources that lose the connection ([US-008.AC8](stories/US-008-authenticated-stream.md)).

Hypothesis settings: `derandomize=False` in CI, with a nightly high-`max_examples` run, so that
CI stays fast but coverage keeps growing. The example database (`.hypothesis/`) is git-ignored;
every failure Hypothesis finds is pinned as an explicit `@example(...)` on the property it broke,
where a reviewer can read it ([ADR-0037](decisions.md#adr-0037-smaller-resolutions), Q17).

## 5. Layer 4 — Constant memory as a tested invariant

```python
def test_seal_uses_constant_memory():
    src = SyntheticStream(512 * 1024 * 1024)   # generated, never touches disk
    tracemalloc.start()
    vault.seal(src, NullSink(), context={"k": "v"})
    _, peak = tracemalloc.get_traced_memory()
    assert peak < CEILING          # 1 MiB — performance.md P3
```

The source is a generator-backed stream, so the test needs no disk and no fixture file. The sink
discards. The ceiling is a constant in the test file with a comment explaining how it was
chosen; raising it requires a reviewer to agree in the PR.

Run for `seal`, `unseal`, `unseal_to_path`, `sealed` and `unsealed` — forward-only and seekable —
in every custody mode. Marked `slow`, always run in CI, and this is what turns "streaming" in the
README from marketing into a verifiable fact.

## 6. Layer 5 — Rotation and dogfood

**Rotation touches only the custody record.**

```python
def test_rotation_leaves_body_byte_identical():
    before = path.read_bytes()
    record = slice(105, 105 + CUSTODY_LEN)                # 66 bytes for a local KEK
    vault_v2.rotate(path)                                 # primary=KEK_V2, previous=[KEK_V1]
    after = path.read_bytes()
    assert after[:105] == before[:105]                    # the core: salt, commitment, tag, length
    assert after[record.stop:] == before[record.stop:]    # the entire body
    assert after[record] != before[record]                # key_id and wrapped DEK re-wrapped
    assert unseal(after, vault=vault_v2) == plaintext
```

Direct proof of the design claim, and the test that would have caught the AAD/rotation
contradiction in `initial-spec.md` § 6 on day one
([ADR-0014](decisions.md#adr-0014-chunk-aad-covers-the-immutable-header-core-only)).

Also, for `vault.rotate`:
- rotating twice is idempotent in effect;
- rotating to the key already in use is a no-op that writes nothing;
- an unknown `key_id` raises `UnknownKek`, and a commitment mismatch raises `KeyMismatch`; both
  leave the file byte-identical;
- a process killed mid-rotation leaves a file that still opens;
- **a torn write** — a custody record half old, half new, with its journal on disk — is
  recovered on the next rotation
  ([ADR-0035](decisions.md#adr-0035-rotation-write-path-torn-write-journal-public-calls-recursive-runs)),
  and a journal with a bad checksum is never applied. It is deleted only when the record on disk
  opens.

Exercise inconsistent provider byte counts and short or long serialized
records. Both paths must reject them before emitting the replacement.
Assert that the original file is intact and the output stream remains empty.

For journal recovery, prefer a verified disk record even when the saved one
also opens. Check `recovered=True` after cleanup alone and after restoration.
Deleting a journal with a bad checksum leaves it false. When neither record verifies,
retain the valid journal and target and report the disk error. Check that
[journal conflicts](decisions.md#adr-0056-diagnose-an-unusable-rotation-journal)
preserve both files. A short target write or failed target sync
must leave recovery possible. [ADR-0054](decisions.md#adr-0054-reconcile-interrupted-rotation-before-a-new-write)

For `vault.rewrap`, compare the body byte for byte and open a rotated copy with
the new key alone. For `already_current` and `skipped_caller_held`, compare
the entire destination to the input. Assert `recovered=False` in all three
cases. Exercise independent forward-only streams, short reads, partial writes,
failure before output on a bad record, and bounded memory. Copying a damaged
body must preserve its bytes. [ADR-0053](decisions.md#adr-0053-always-emit-a-complete-copy-on-successful-rewrap)

**The dogfood test — the public API is complete.**

```python
def test_adapters_import_only_public_api():
    for module in walk("src/aegis/cli"):
        for imported in ast_imports(module):
            assert imported in PUBLIC_API or not imported.startswith("aegis.")
```

If the CLI needs a private import, that is not an implementation detail — it is proof that the
public API is incomplete. A structural test, not a convention. The same test will walk
`src/aegis/contrib/django` when the V2 adapter lands. A fake KMS key source in the test suite —
importing nothing but the public API — proves the `KeySource` protocol is complete, in the same
spirit.

**No import cycles, and randomness in one place.** The same AST walk asserts the dependency
direction declared in [architecture.md § 2](architecture.md#2-module-map), that `format.py`,
`context.py`, `envelope.py` and `stream.py` never import `os`, `random` or `secrets`, and that
`os.urandom` appears in `vault.py` only.

**Secrets never leak into text.**

```python
def test_repr_and_errors_never_contain_key_material():
    # every object that touches keys, both readers, and every error raised in a failure scenario
    assert SECRET.hex() not in repr(obj) and SECRET not in str(exc).encode()
```

## 7. Unit tests worth naming

- `format.py`: every rejection path of [file-format.md § 2](file-format.md#2-header) — magic,
  version, suite, custody byte, `custody_len` per mode, `payload_len`, padding, zero `key_id`,
  every short read — and the order in which they fire (Q20). Every offset asserted against a
  literal, so a field cannot move silently. In every custody mode, an exact header succeeds
  and the same header with one byte appended raises `MalformedHeader` in `Header.from_bytes`
  ([ADR-0042](decisions.md#adr-0042-parse-exactly-one-header)).
- `context.py`: a table of (dict → expected hex) cases; every rejected type, including `IntEnum`,
  `StrEnum`, a `str` subclass, `bytearray` and `memoryview`; `int` bounds at ±2⁶³; a lone surrogate
  in a key; `True` vs `1`; a 4 GiB length rejection (constructed, not allocated).
- `envelope.py`: pin the key schedule, `kek_id` and the local wrap to independently
  calculated bytes. Include two distinct DEKs with their matching cores under the same
  KEK and salt. Check each expected payload in both directions and check that rewrapping
  the same DEK under the same KEK and core reproduces its payload. Cover failed unwrap
  and commitment mismatch separately. [ADR-0043](decisions.md#adr-0043-bind-the-local-wrapping-key-to-the-header-core)
- `keys.py`: for each of `EnvKey`, `FileKey` and `BytesKey` — a missing variable or file, a bad
  encoding, a wrong length, a duplicate primary/previous, a printable-ASCII key, a key with fewer
  than 16 distinct byte values, selection by `key_id`. `FileKey` with one trailing `\n` or `\r\n`
  (accepted) and with two (rejected). `CallerHeld` with a missing key, a short key, a key of the
  wrong type.
- M6 [key methods](decisions.md#adr-0059-keep-cli-key-operations-on-public-classes):
  exercise fresh KEK generation, duplicate checks across local sources and the exact
  caller-key file length. Retain a final LF when it is byte 32. Reject an additional byte.
- `stream.py`: the I/O contract — `None` from `read` or `write`, a `read` that returns more than
  asked, a text stream — each raising `UsageError`; `MAX_CHUNKS` lowered through its parameter,
  in both directions (Q22).
- `errors.py`: the hierarchy is asserted explicitly — `KeyMismatch`, `ContextMismatch` and
  `TruncatedFile` are `UnsealFailed`s, which are `AegisError`s — because an `except UnsealFailed` in user code depends
  on it.
- `vault.py`:
  - `unseal_to_path` cleans up the temporary file and preserves any old destination on
    pre-replacement failure. Test mode `0600` on POSIX, file sync before replacement, and
    directory sync afterwards on POSIX. A failed directory sync leaves the replacement visible.
  - a shared input and output object, invalid context and incorrect caller key arguments
    raise before any read (ADR-0048, Q23, Q26). Mismatches
    that depend on file custody or key ID raise after the header and before any body read;
  - `seal_bytes` on `CallerHeld()` raises `UsageError` (Q46).

## 8. Coverage

| Target | Requirement |
|---|---|
| `stream.py`, `envelope.py`, `format.py` | **100 % branch coverage, non-negotiable.** CI fails below. |
| `context.py`, `keys.py`, `readers.py`, `rotate.py` | 95 % lines |
| everything else | 90 % lines |

Enforced per-file, not as a project average — an average lets the risky module hide behind
the CLI's coverage. `coverage` alone cannot do that, so `tools/coverage_gates.py` applies
this table ([stack.md § 6.3](stack.md#63-tool-configuration)). Coverage is a floor, not
evidence: 100 % on `stream.py` means every branch ran, not that every attack was tried. That
is what layer 3 is for.

**Mutation testing.** The [nightly job](../.github/workflows/nightly.yml)
runs `mutmut` on the four modules of the format, `stream.py`, `envelope.py`, `format.py` and
`context.py`, and on `vault.py`, `keys.py`, `readers.py`, `rotate.py` and `disk.py`.
The [selection](../pyproject.toml) includes the relevant unit, property,
adversarial, I/O and frozen-vector tests. Investigate each survivor for a
missing assertion. Add a test for an observable difference or document why
the change has no effect under the contract. Retry incomplete runs and
report timeouts separately.

## 9. CI

| Axis | Values |
|---|---|
| Python | 3.11, 3.12, 3.13, 3.14 ([ADR-0023](decisions.md#adr-0023-python-floor-follows-cpythons-support-window)) |
| OS | Linux, macOS, Windows (Windows matters: `os.replace`, `fsync`, no `pwrite`, line endings) |
| `cryptography` | oldest supported (`uv pip install --resolution lowest-direct`, [ADR-0040](decisions.md#adr-0040-the-floor-job-installs-the-published-floors-not-the-lock)) + newest (`uv.lock`) |

Every PR runs: `ruff`, `mypy --strict`, `zizmor`, the full suite, the coverage gates. The
nightly job adds a high-`max_examples` Hypothesis run and mutation testing.

Benchmarks run on a schedule, publish a trend, and **never gate a PR** — a noisy runner
must not block a correct change. They do gate a release; objectives and gates are in
[performance.md](performance.md).

## 10. What a pull request must include

The [trace-check guide](testing/trace-check.md) shows how to link a documented
criterion to the pytest assertion that verifies it and how to generate the matrix.

- A test that fails before the change and passes after it.
- For a bug in `stream.py`, `envelope.py`, `format.py` or `context.py`: a **property** or a
  **negative vector**, not only an example.
- No change to `tests/vectors/*.json`. If a change requires one, it is a format change and
  needs a version byte and its own discussion first.
- Coverage gates still met per-file.

## 11. What the suite does not do

- It does not prove the cryptography is correct. It proves this implementation matches a
  frozen specification and resists the attacks we enumerated.
- It does not replace review. The final review of `stream.py`, `envelope.py` and the format
  before 1.0 is a release blocker ([security.md § 4.1](security.md#41-the-accepted-risk)).
- It does not test `cryptography` or OpenSSL. Their correctness is an assumption, stated in
  [security.md § 1](security.md#1-threat-model).
