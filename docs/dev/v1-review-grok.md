# Aegis v1 release review — Grok

## 1. Identification

This is an AI review, not an audit.

| Item | Value |
| --- | --- |
| Model | Grok 4.7 |
| Tool | Grok Build |
| Effort | Full agent session; no reduced-effort setting was selected |
| Date | 2026-12-27 |
| Commit | `ac511a1e7107a7ff7a2930dc85ecf61c0e183ee4` |

Section 2 checks, run from the repository root:

```
git rev-parse HEAD HEAD:src HEAD:tests HEAD:docs/file-format.md
ac511a1e7107a7ff7a2930dc85ecf61c0e183ee4
9d2730101e7870d1a58cfd00673965d15aa40fc0
aa269f7b3cd58c0c6d294e7e562596ab38492189
c12c3b6fd7e439f9674f854cf975b9f08d2e2b20

git status --porcelain -- src tests docs/file-format.md
```

The second command printed nothing. The object IDs match the prompt.

The disposable copy was created with `git archive HEAD`. `import aegis` resolved to that copy. The baseline suite in the copy reported `1504 passed in 28.68s`.

Documents were read from the checkout. Several documentation files in the checkout have uncommitted edits relative to `HEAD`. The source trees named above match the commit. This report is the only checkout file created for the review.

## 2. Verdict

**Format: publish.** An independent decoder written from `docs/file-format.md` opened all 18 frozen containers and rejected all 26 negative entries with the named classes. The construction, the implementation of that construction, and the attacks against nonce use, commitment, truncation, reordering and record transplant held. No finding requires a v1 byte change.

**Release: publish after fixes.** Caller-held `aegis seal` to stdout can deliver a complete container and then delete the only persisted data key when the later key write, flush or close fails. That contradicts ADR-0065 and the user-facing statements in `usage.md`, `security.md` and `architecture.md`. The format can stay as it is; this CLI failure path should be repaired before 1.0.0.

## 3. Findings

| ID | Severity | File and line | Title | Changes the format | Must be fixed before 1.0.0 | Evidence | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| F1 | High | `src/aegis/cli/_files.py:152-154`, `170-174` | Caller-held seal to stdout deletes the data key after ciphertext delivery | no | yes | demonstrated | new |
| F2 | Low | `src/aegis/vault.py:231-232` | `Vault.unseal` docstring treats truncation as `UnsealFailed` only | no | no | demonstrated | new |
| F3 | Low | `docs/architecture.md:476-477` | Architecture claims `bytearray` wiping that the code does not do | no | no | reasoned | new |

No Critical or Medium findings.

### F1 — Caller-held seal to stdout deletes the data key after ciphertext delivery

**What happens.** `seal_output` writes the container first and the caller key second. For a named destination, `_exclusive` keeps the ciphertext unfinished until the key file has been written and closed, then removes both unfinished outputs on failure. For `dst == "-"`, stdout is a `nullcontext`. After `vault.seal` has already written a complete container to stdout, a failure in `write_key`, in the key-file flush, or in `os.close` leaves `_exclusive` with `complete = False`. The cleanup path then unlinks the key file. Stdout cannot be retracted.

The same cleanup is correct for a named ciphertext, which the CLI can still delete. It is wrong for stdout, where the ciphertext may already have reached a pipe, a redirected file, or another process.

**Who is affected.** Anyone who runs `aegis seal --caller-held --key-out KEY SRC -`, including the documented pipe form. If `SRC` is a named file, the plaintext usually remains and the user can seal again, producing a different container. If stdout was consumed, or if stdin was the only copy of the plaintext, the delivered ciphertext is unopenable and the data key is gone. Caller-held custody has no recovery path (`file-format.md` § 3.5, `security.md` § 3).

**Guarantee it breaks.** This is not a break of the STREAM construction in `security.md` § 2. It is a break of the accepted output rule in ADR-0065: “Preserve a complete key if ciphertext may already have been delivered.” The same rule is restated in `usage.md` § 9 (lines 566-569), `security.md` § 5.1 (lines 192-194) and `architecture.md` § 12 (lines 552-555). `usage.md` also tells the operator to check the exit code, and ADR-0065 notes that stdout cannot be retracted. Those sentences do not repair a deleted complete key. A consumer of a pipe can already hold the container before the process status is known.

**How to reproduce.** In a disposable copy, with `PYTHONPATH` pointing at that copy:

```python
from io import BytesIO
from pathlib import Path
import tempfile
import click
from aegis.cli.__main__ import main
from aegis.cli import _files

td = Path(tempfile.mkdtemp())
plain = td / "plain"
plain.write_bytes(b"secret-bytes-for-f1")
key = td / "out.key"
stdout = BytesIO()
orig = click.open_file
click.open_file = lambda path, mode: stdout if path == "-" and "w" in mode else orig(path, mode)
_files.write_key = lambda output, data: (_ for _ in ()).throw(OSError("injected key write failure"))
print(main(["seal", "--caller-held", "--key-out", str(key), str(plain), "-"]))
print(len(stdout.getvalue()), stdout.getvalue()[:4], key.exists())
```

Observed output:

```
I/O failure.
6
108 b'AEG\x00' False
```

The same stdout destination was then retried with two later failures, after the 32 key bytes had already been written:

- `write_key` wrote and flushed the 32 bytes, then raised `OSError`. Result: exit 6, stdout 108 bytes starting with `AEG\0`, key file absent.
- `os.close` of the key descriptor raised `OSError` after a successful write. Result: exit 6, stdout 108 bytes starting with `AEG\0`, key file absent.

The success path with the same stdout destination returned exit 0, wrote a 32-byte key, and reopened the 108-byte container. The named-destination form of the write failure removed both the unfinished ciphertext and the key file, which matches ADR-0065 for retractable outputs.

`tests/invariants/test_cli_output.py` covers named-destination cleanup in `test_seal_cleanup` and delayed stdout flush after a successful key write in `test_seal_cleanup_delayed_stdout`. It does not cover a key-write, key-flush or key-close failure after stdout delivery. `US-020.AC4` requires that a complete caller key survive delayed ciphertext failures; the stdout cases above delete that key.

**Suggested fix.** After a caller-held seal has written ciphertext to a destination the CLI cannot retract, keep the key file once the 32 receipt bytes are on disk, even if a later flush or close fails. If the key write itself fails after stdout delivery, do not treat the invocation as a simple unfinished-file cleanup: the receipt key still exists in the process, and the operator needs a documented way to persist those 32 bytes. Add a test that seals to stdout and then fails the key write, flush and close.

**Refutation tried.** The named-destination path does remove unusable ciphertext when the key write fails, so the defect is specific to a non-retractable destination. Checking the exit code does not restore a deleted key and does not recall bytes already written to a pipe. ADR-0065 is an accepted decision, and the implementation does not follow it on this path. The finding stays High.

### F2 — `Vault.unseal` docstring treats truncation as `UnsealFailed` only

**What happens.** `Vault.unseal` documents `UnsealFailed: The body failed authentication or was truncated.` Truncation that the reader can prove raises `TruncatedFile`, a subclass of `UnsealFailed`. `except UnsealFailed` still catches it, so callers that follow the docstring do not miss the error. Callers that distinguish the two classes, as `usage.md` § 6 and `architecture.md` § 5.2 and § 9 teach, get a less precise contract from the public method.

**Who is affected.** Library users reading the method docstring rather than the error guide.

**Guarantee it breaks.** None of the cryptographic guarantees. The runtime behaviour matched the format in the truncation matrix below.

**How to reproduce.** Read `src/aegis/vault.py` lines 231-232 and compare with a truncated container. A local-KEK file cut after the header raised `TruncatedFile`. `unseal_bytes` inherits the same wording by saying it uses “the same errors as unseal.”

**Suggested fix.** Name `TruncatedFile` in the `Raises` list, as `architecture.md` § 5.2 already does.

### F3 — Architecture claims `bytearray` wiping that the code does not do

**What happens.** `architecture.md` § 10 says that where it is cheap the library keeps key material in `bytearray` and clears it after use. `security.md` § 3 correctly says Aegis does not claim to zeroize key material. In `src/aegis/`, `bytearray` is used for read buffers and canonical context bytes, not for keys, DEKs or derived keys. No `clear()` of key material appears in the package.

**Who is affected.** A reader of the architecture document who treats the wiping sentence as a memory-hygiene property.

**Guarantee it breaks.** None. Memory dump is already out of scope. The architecture paragraph also says wiping would be theatre and that a memory-dump adversary is out of scope, so the extra sentence is the inaccurate part.

**How to reproduce.** Search `src/aegis` for `bytearray` and for key clearing. The only `bytearray` uses are `stream.read_exactly`, `info._fill` and `context.canonicalize`.

**Suggested fix.** Remove the claim that key material is kept in `bytearray` and cleared, or implement that handling and then describe its limits. The first change matches the current code and `security.md`.

## 4. The six review questions

These answers cover the release snapshot, including the `stream.py` changes from ADR-0070 and ADR-0072.

1. **Can a nonce repeat under any interleaving of these changes?**  
   No, within the documented assumptions. Each seal draws a fresh DEK and salt in `vault.py` lines 336-339. `envelope.schedule` derives the body key and the 7-byte nonce prefix from that pair (`envelope.py` lines 31-37). Each chunk nonce is `prefix ‖ BE32(index) ‖ last_flag` (`stream.py` lines 52-53). The writer emits each index once (`stream.py` lines 111-122). Two files share a body key and prefix only if they share both DEK and salt. Concurrent seals use independent draws. The local wrap uses a fixed zero nonce, and the wrapping key is bound to the core digest (`envelope.py` lines 51-61), which keeps wrap nonces unique per KEK, salt and core.

2. **Is every data key still drawn by `vault.py`, and is the key commitment still checked before the body?**  
   Yes. `_start_seal` draws the DEK and salt with `urandom` (`vault.py` lines 336-339). Key sources wrap or unwrap; they do not choose the DEK. `_open_body` recovers the DEK, schedules, then calls `envelope.check_commitment` before returning body inputs (`vault.py` lines 181-185). `check_commitment` uses `hmac.compare_digest` (`envelope.py` lines 40-43). Rotation verifies the recovered DEK against the original core before rewriting the record (`rotate.py` lines 97-101).

3. **Is every byte written to disk either authenticated, or pinned by an exact rule?**  
   Yes for the container. The 73-byte core is in every chunk’s associated data (`vault.py` lines 39-40; `file-format.md` § 4.3). Local custody authenticates the wrap under the core digest and key id (`envelope.py` lines 51-70). External custody checks record bounds, a nonzero id, payload length and zero padding (`format.py` lines 83-96, 133-186); the provider authenticates its opaque payload. Caller-held custody has `custody_len = 0`. Chunks are AES-256-GCM under the derived body key. The rotation journal is not part of the container; its SHA-256 checksum detects an incomplete write, and restoration still requires unwrap and commitment (`rotate.py` lines 35-51, 139-158).

4. **What does this do on a truncated, reordered or transplanted input?**  
   Truncation follows `file-format.md` § 6.2. A missing body, a body shorter than a tag, or a full non-final block at EOF raises `TruncatedFile`. A cut that leaves at least 16 bytes of a chunk, extra bytes after a full final chunk, or an empty trailing chunk raises `UnsealFailed`. Reordered, duplicated or dropped chunks fail authentication. A local custody record copied onto another core fails unwrap with `KeyMismatch`. A seekable reader authenticates the final chunk before returning any byte (`readers.py` lines 162-166, 176-209). Demonstrations are in section 7.

5. **Can key material reach a string?**  
   Not on the paths reviewed. `FileKeys`, `Vault`, local key sources and `Receipt` redact `repr`. `UnknownKek` renders the public `key_id`, not a key. The CLI writes the caller key as raw bytes to `--key-out` and does not print it. `inspect` prints `key_id` in hex. Error messages reviewed do not include DEKs, KEKs or derived keys.

6. **Is the failure path as well tested as the success path?**  
   For the format and the crypto modules, yes: frozen negatives, truncation, mutation of the four pure modules, and the planted defects in section 7 were caught, except a no-op reordering of exact `bool` and `int` checks. For the CLI, named-output cleanup and delayed stdout failure after a successful key write are tested. The stdout path in F1 is not.

## 5. Independent decoder

The decoder was written in a temporary directory from `docs/file-format.md` alone, using `cryptography` for HKDF-SHA256 and AES-256-GCM. It did not import Aegis. The review prompt supplied the vector JSON shape: `context` as `[key, type, value]` entries, `inputs` naming the positive case for a negative entry, and `external_fixture` for the external key.

Positive cases, each decrypted to `plaintext_hex`, with body key, nonce prefix and commitment matching the recorded derived fields:

| Case | Result |
| --- | --- |
| `caller-held/0` | opened |
| `caller-held/1` | opened |
| `caller-held/65535` | opened |
| `caller-held/65536` | opened |
| `caller-held/65537` | opened |
| `caller-held/131072` | opened |
| `local-kek/0` | opened |
| `local-kek/1` | opened |
| `local-kek/65535` | opened |
| `local-kek/65536` | opened |
| `local-kek/65537` | opened |
| `local-kek/131072` | opened |
| `external/0` | opened |
| `external/1` | opened |
| `external/65535` | opened |
| `external/65536` | opened |
| `external/65537` | opened |
| `external/131072` | opened |

Negative entries, each rejected with the class in `error`:

| Entry | Class | Result |
| --- | --- | --- |
| `empty-file` | `NotAnAegisFile` | rejected |
| `magic-prefix` | `MalformedHeader` | rejected |
| `bad-magic` | `NotAnAegisFile` | rejected |
| `unknown-version` | `UnsupportedVersion` | rejected |
| `unknown-suite` | `UnsupportedVersion` | rejected |
| `unknown-custody` | `MalformedHeader` | rejected |
| `caller-length` | `MalformedHeader` | rejected |
| `local-length` | `MalformedHeader` | rejected |
| `local-payload-length` | `MalformedHeader` | rejected |
| `external-too-short` | `MalformedHeader` | rejected |
| `external-too-long` | `MalformedHeader` | rejected |
| `empty-payload` | `MalformedHeader` | rejected |
| `oversized-payload` | `MalformedHeader` | rejected |
| `nonzero-padding` | `MalformedHeader` | rejected |
| `zero-key-id` | `MalformedHeader` | rejected |
| `short-core` | `MalformedHeader` | rejected |
| `short-record` | `MalformedHeader` | rejected |
| `bare-header` | `TruncatedFile` | rejected |
| `short-body` | `TruncatedFile` | rejected |
| `boundary-cut` | `TruncatedFile` | rejected |
| `nonfinal-short-tail` | `TruncatedFile` | rejected |
| `commitment` | `KeyMismatch` | rejected |
| `wrong-caller-key` | `KeyMismatch` | rejected |
| `empty-trailing-chunk` | `UnsealFailed` | rejected |
| `final-short-tail` | `UnsealFailed` | rejected |
| `invalid-short-tail` | `UnsealFailed` | rejected |

Summary: `cases 18/18 negatives 26/26`. The library consumer `tests/unit/test_frozen_vectors.py` reported `107 passed`.

Gaps in the format text, none of which changed a decoded byte:

- The vector JSON schema is not part of `file-format.md`. The prompt supplied it.
- External custody leaves the wrap opaque (§ 3.4). Opening the external vectors required the public fixture rule recorded in `v1.json`: token = SHA-256(`aegis-kat-external` ‖ `0x00` ‖ DEK ‖ custody AAD), capacity 40.
- § 3.2 says the three HKDF outputs may share one extract or use three independent derivations. Both matched the vectors.
- § 5 states the Python `bool`-before-`int` pitfall. The format rule that matters on disk is the distinct type tags.

## 6. Permanent after 1.0.0

These cannot change after 1.0.0 without a new format version or a new major version.

**Format bytes and algorithms**

- Magic `AEG\0`, version `0x01`, suite `0x01`.
- 73-byte immutable core and the field offsets in `file-format.md` § 2.1.
- Custody modes `0x00`, `0x01`, `0x02` and their length rules.
- Custody record layout, nonzero `key_id`, payload length and zero padding.
- HKDF-SHA256 labels `aegis-body-key-v1`, `aegis-nonce-prefix-v1`, `aegis-commitment-v1`.
- Local wrap: `kek_id`, custody AAD, `aegis-dek-wrap-v1` ‖ core digest, zero nonce, AAD = custody digest ‖ `kek_id`.
- Chunk size 65536, tag size 16, nonce `prefix(7) ‖ counter_be32 ‖ last_flag`.
- AAD = SHA-256(`aegis-hdr-v1\0` ‖ core) ‖ SHA-256(`aegis-ctx-v1\0` ‖ canonical context).
- Canonical context: UTF-8 key order, type tags `0x01`–`0x05`, signed 64-bit integers, exact accepted types.
- Empty plaintext still produces one empty authenticated chunk.
- `MAX_CHUNKS = 2**32`.
- Frozen `tests/vectors/v1.json`. Regenerating it is a format change.

**Public library surface**

- Exported names in `aegis.__all__`.
- `Vault` methods and required keyword-only `context`.
- `CallerHeld.read_key`, `Vault.generate_kek`, `BytesKey.from_sources`.
- `Receipt`, `FileInfo`, `RotationResult` fields.
- Exception classes and the subclass relations `KeyMismatch(UnsealFailed)` and `TruncatedFile(UnsealFailed)`.
- `KeySource` protocol: `key_id`, `capacity`, `wrap`, `unwrap`.

**CLI**

- Commands `keygen`, `seal`, `unseal`, `inspect`, `rotate`.
- Options including `--caller-held`, `--key-out`, `--key-in`, `--key-file`, `--key-env`, `--previous-file`, `--previous-env`, typed context flags, `--recursive`, `--fail-fast`, `--force`.
- Exit codes 0 through 6.

**What I would change now, without touching v1 bytes**

- Repair F1 before 1.0.0.
- Align the `Vault.unseal` docstring with `TruncatedFile`.
- Remove the inaccurate `bytearray` wiping sentence from `architecture.md`.

The rotation journal format is not a container version, but changing it would strand in-flight recoveries. It should be treated as stable for 1.0 as well.

## 7. What held

### Attacks that failed to break the construction or the implementation

Header and body flips on a local-KEK container: magic → `NotAnAegisFile`; custody or length → `MalformedHeader`; salt or commitment → `KeyMismatch`; key id → `UnknownKek`; first body byte or last tag byte → `UnsealFailed`.

Truncation matrix for plaintext sizes 0, 1, 15, 16, 17, 65535, 65536 and 65537, cutting to the header, one body byte, 15 body bytes, one byte short of the end, and with the last 16 bytes removed. Header-only and short bodies raised `TruncatedFile`. A cut that left at least 16 bytes of a chunk raised `UnsealFailed`. Dropping the tag of a 65537-byte plaintext, which ends on a full non-final block plus a short final chunk, raised `TruncatedFile` after the preceding block authenticated as non-final. A 70000-byte pipe truncation emitted the first 65536 plaintext bytes and then raised `UnsealFailed`. Seekable open of the same truncated file raised before returning a byte. `unseal_to_path` left an existing destination unchanged.

Reordering two chunks, duplicating the first chunk, or duplicating the last chunk raised `UnsealFailed`. Dropping the last chunk of a two-chunk file raised `TruncatedFile`.

A local custody record transplanted from another file raised `KeyMismatch` with reason `unwrap`. A wrong context raised `UnsealFailed`. A wrong caller-held key raised `KeyMismatch`. A vault whose previous key sealed the file still opened it.

A source that returned more bytes than requested raised `UsageError` (`invalid_read`). A `None` read and a text sink were rejected. An oversized or empty external wrap raised `UsageError`. An unwrap that returned 31 or 33 bytes raised `KeyMismatch`. A zero external `key_id` was rejected at vault construction.

Rotation crash points, each followed by a later `rotate` that recovered:

- `_write_record` failed after the journal was durable: the file still equalled the original and opened; recovery rotated it; the body bytes were unchanged.
- `os.pwrite` wrote half the new record: the file opened under neither key; recovery restored and rotated it.
- Journal unlink failed after a successful record write: the new record already opened; recovery reported `already_current` with `recovered=True`.

A torn record plus a journal with a flipped checksum byte stayed unopenable, and recovery deleted the bad journal. ADR-0035 and ADR-0056 discard a bad checksum because an incomplete journal means the target was not yet overwritten. That reason holds for a crash during journal creation. It does not describe a later, independent corruption of a valid journal after a torn record write. That double fault is recorded under open questions.

CLI smoke: seal, inspect and unseal of a named file succeeded. Unseal with the wrong context exited 1 and left no named destination. Unseal of a truncated named destination exited 1 and preserved the previous destination bytes.

### Planted defects

Each defect was applied alone in a fresh copy of `HEAD`, then the full suite was run.

| Defect | Result | Tests that caught it |
| --- | --- | --- |
| Skip the commitment check | 24 failed | `test_commitment`, frozen `commitment` and `wrong-caller-key` rejections, `test_open_order_header[caller-wrong_key-KeyMismatch]`, rotate/rewrap commitment rejections |
| Always write `last=False` | 248 failed | `tests/adversarial/test_final_flag.py::test_only_the_last_chunk_is_final[...]` and further stream cases |
| Accept an all-zero `key_id` | 6 failed | `test_bad_record_write`, `test_bad_record_read`, frozen `zero-key-id` |
| Derive the local wrap key without the core digest | 45 failed | `test_wrap_local_payload`, `test_unwrap_local_literals`, frozen local-KEK writer and reader cases |
| Omit the non-final retry on a full EOF block | 66 failed | `test_only_canonical_flags_open[...]` |
| Compare commitments with `==` | 3 failed | `tests/unit/test_envelope.py::test_commitment[None]`, `[0]`, `[31]` |
| Treat a short read as EOF | 160 failed | `test_only_the_last_chunk_is_final` on short-read patterns, plus further stream cases |
| Drop the NUL from `aegis-hdr-v1` | 76 failed | CLI round-trips and further vault/stream cases |
| Sort context keys by UTF-16 | 32 failed | `test_utf8_key_order`, frozen writer cases with non-empty context |
| On a seekable short tail, skip the preceding-block check | 5 failed | frozen `final-short-tail` and `invalid-short-tail`, `test_short_tail_diagnosis[1,5,15]` |
| Leave the rotation journal after a successful rewrite | 17 failed | `test_rotate_order`, `test_rotate_replaces_record`, `test_reconcile_journal`, `test_killed_rotation[before]` |
| Check exact `int` before exact `bool` | 1504 passed | none; `type(value) is bool` and `type(value) is int` make the order irrelevant |

No planted defect that changes observable v1 behaviour survived.

## 8. Coverage

| File | Coverage |
| --- | --- |
| `docs/file-format.md` | read in full |
| `src/aegis/stream.py` | read in full |
| `src/aegis/envelope.py` | read in full |
| `src/aegis/format.py` | read in full |
| `src/aegis/context.py` | read in full |
| `src/aegis/vault.py` | read in full |
| `src/aegis/keys.py` | read in full |
| `src/aegis/readers.py` | read in full |
| `src/aegis/rotate.py` | read in full |
| `src/aegis/info.py` | read in full |
| `src/aegis/errors.py` | read in full |
| `src/aegis/__init__.py` | read in full |
| `src/aegis/cli/__init__.py` | read in full |
| `src/aegis/cli/__main__.py` | read in full |
| `src/aegis/cli/_options.py` | read in full |
| `src/aegis/cli/_files.py` | read in full |
| `src/aegis/cli/_rotation.py` | read in full |
| `src/aegis/py.typed` | read in full; the file is empty |
| `docs/security.md` | read in full |
| `README.md` | read in full |
| `docs/usage.md` | read in part: custody, errors, streaming, CLI output and rotation |
| `docs/architecture.md` | read in part: module map, public API, purity, control flow, memory, concurrency, errors, secret hygiene, CLI |
| `docs/contributing.md` | read in part: § 7 and § 9 |
| `docs/decisions.md` | read in part: ADR-0035, ADR-0053, ADR-0054, ADR-0055, ADR-0056, ADR-0065, ADR-0070, ADR-0071, ADR-0072, ADR-0073 |
| `docs/stack.md` | read in part: workflow table |
| `docs/tests.md` | read in part: principles, layers, mutation, CI, PR requirements |
| `tests/` | read in part: `test_frozen_vectors.py`, `test_final_flag.py`, `test_cli_output.py`, `test_cli_files.py` around caller-held output, and the opening of the other unit, property, adversarial and invariant modules used to interpret planted-defect failures |
| `pyproject.toml` | read in full |
| `.github/workflows/release.yml` | read in full |
| `.github/workflows/ci.yml` | read in full |
| `docs/dev/m2-implementation-review.md` | read in full, in step 7 |
| `docs/dev/m4-vector-review.md` | read in full, in step 7 |
| `docs/dev/m8-mutation-review.md` | read in full, in step 7 |
| `docs/dev/m8-public-review.md` | read in full, in step 7 |

Earlier reviews were opened only after the findings above had been written down. They cover the M2 modules, the M4 vectors, mutation survivors, and the pending final-review record. They do not record F1, F2 or F3. ADR-0070 and ADR-0072 describe performance changes to `stream.py`; the current file still derives the final flag from the look-ahead and still retries a full EOF block as non-final.

`release.yml` verifies the signed tag, audits the lock, builds the wheel, and runs the frozen vectors against that wheel. It does not re-run the CI matrix. `stack.md` and `contributing.md` § 9 describe that split, and `contributing.md` § 9 still requires every matrix gate to be green before release. That process gap is documented, so it is not a finding.

## 9. Open questions and what you did not check

- Windows rotation and `unseal_to_path` durability were not re-run on Windows. Hosted CI is the project’s evidence for that cell. This review ran on macOS.
- `MAX_CHUNKS = 2**32` and a 256 TiB container were not exercised.
- The rotation journal checksum is unkeyed. An attacker who can rewrite the journal can already damage the target. After a torn record write, a later independent corruption of a previously valid journal would make recovery discard the only backup. That double fault was not treated as a finding, because the accepted checksum rule matches the crash window the journal is built for.
- Constant-memory ceilings, mutation testing, `ruff`, `mypy` and coverage gates were not re-run in this review. The prompt forbids `uv` and build tools in the checkout. The copy’s pytest suite passed.
- Hosted CI, the benchmark gates and a wheel install on a clean machine were not run.
- Two processes rotating the same file at once were not raced beyond the documented exclusive journal create.
- `docs/diagrams.md`, `docs/performance.md` and the story files other than `US-020` were not read in full.
- Other reviewers’ reports, diaries, local specs and plans, and generated `build/`, `mutants/` and `dist/` trees were not opened.

Format verdict: publish.  
Release verdict: publish after fixes.  
Findings: Critical 0, High 1, Medium 0, Low 2.
