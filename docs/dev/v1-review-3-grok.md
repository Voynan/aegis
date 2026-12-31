# Aegis v1 — third review

## 1. Identification

| Item | Value |
| --- | --- |
| Model | Grok 4.7 |
| Tool | Cursor |
| Effort | not separately recorded |
| Date | 2026-12-31 |
| Commit | `be8f9ea8df00d53437b2e90529dafad96cb27aa7` |

This is an AI review, not an audit.

Setup, from the repository root:

```
git rev-parse HEAD HEAD:src HEAD:tests HEAD:docs/file-format.md
be8f9ea8df00d53437b2e90529dafad96cb27aa7
cb7ec5b29ef150897d4f40c5ca2379cfdcd261e1
ca99bfc1b6c1db95013ed432ac08e3b775f99180
7b608bac881817629a381833ce29d4295b765d98
```

`git status --porcelain` printed nothing. The four IDs match the prompt.

Work ran on disposable copies made with `git archive HEAD`. `import aegis` resolved inside the copy. The baseline suite on that copy:

```
PYTHONPATH="$COPY/src" PYTHONDONTWRITEBYTECODE=1 \
  "$REPO/.venv/bin/python" -m pytest -q -p no:cacheprovider
2375 passed in 30.19s
```

## 2. Verdict

**Format: publish.** An independent decoder written from `docs/file-format.md` opened all 21 cases, matched the large file, and refused all 60 negative inputs with the named class. No finding in this review changes a field, offset, label, chunk size or context encoding.

**Release: publish after fixes.** The corrections after `1719581` hold on the paths I attacked: wrap confirmation, journal recovery, CLI sync and exit 7, and the named-tracker model of secret objects. Two Medium texts still mislead a user: `usage.md` understates which files rotation deletes, and the user guides say error trackers cannot read keys that still sit in function closures. Those texts should be corrected before 1.0.0. They do not require a new format version.

## 3. Findings

| ID | Severity | File and line | Title | Changes the format | Must be fixed before 1.0.0 | Evidence | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| F-01 | Medium | `docs/usage.md` 567–569; `docs/file-format.md` 619–620 | Journal texts understate which files rotation deletes | no | yes | demonstrated | new |
| F-02 | Medium | `docs/security.md` 293–300; `docs/usage.md` 464–467 | User guides say trackers cannot read keys that closures still hold | no | yes | demonstrated | new |
| F-03 | Low | `src/aegis/cli/__main__.py` 170; `src/aegis/cli/_files.py` 182–195 | CLI frames hold a caller key or a new master-key line | no | no | demonstrated | known |
| F-04 | Low | `docs/architecture.md` 171–185 | Seal flow omits the wrap check that runs before the first write | no | no | reasoned | new |
| F-05 | Low | `docs/file-format.md` 222, 261; `docs/security.md`; `docs/usage.md`; `README.md` | User documents give no post-quantum guidance | no | no | reasoned | new |

No Critical finding. No High finding. Two Medium. Three Low.

### F-01. Journal texts understate which files rotation deletes

**What happens.** `_load_journal` treats a checksum failure as a damaged journal when the first bytes are a prefix of `aegis-rotate-v1\0`, after trailing NUL bytes are stripped:

```46:51:src/aegis/rotate.py
    if len(data) < _OVERHEAD or sha256(data[:-32]).digest() != data[-32:]:
        # A crash can cut a journal or leave zeros in it. Anything else that does not
        # start as one is another file, which rotation must not delete (ADR-0082).
        if not _LABEL.startswith(data[: len(_LABEL)].rstrip(b"\0")):
            raise UsageError(field="path", reason="journal")
        return b""
```

If the record on disk then opens, rotation deletes that file. ADR-0082 states the same rule. `usage.md` does not:

> A file under that name that is empty or starts with 16 zero bytes looks the same and is deleted too. Any other file stays, and rotation fails with `UsageError` and the reason `journal`.

`file-format.md` § 6.4 says a file that “does not start as a journal” is left alone, and never defines that phrase.

**Who is affected.** An operator who follows `usage.md` and leaves a sibling whose content is `a`, `aegis`, the full label, or the label followed by other bytes. Rotation deletes that sibling and continues. A notes file, `aegisX`, or `AEGIS` stays, which matches the narrower cases the tests cover.

**How to reproduce.** Seal a local file, write the sibling, rotate with the new primary and the old key as `previous`:

```
empty            rotated, journal gone, plaintext recovered
16 zero bytes    rotated, journal gone, plaintext recovered
b"a"             rotated, journal gone, plaintext recovered
b"aegis"         rotated, journal gone, plaintext recovered
b"aegis-rotate"  rotated, journal gone, plaintext recovered
full label       rotated, journal gone, plaintext recovered
label then KEEP  rotated, journal gone, plaintext recovered
b"aegisX"        UsageError path/journal, sibling kept
b"keep me"       UsageError path/journal, sibling kept
b"AEGIS"         UsageError path/journal, sibling kept
```

**Suggested fix.** In `usage.md` and `file-format.md` § 6.4, state the rule the code applies: a checksum failure is treated as a damaged journal when the first 16 bytes, after trailing NUL bytes are stripped, are a prefix of `aegis-rotate-v1\0`. Empty files and files of 16 zero bytes are included. Any other content stays.

### F-02. User guides say trackers cannot read keys that closures still hold

**What happens.** `envelope.Secret` keeps the key in a lambda:

```27:29:src/aegis/envelope.py
    def __init__(self, value: bytes = b"") -> None:
        # A tool that walks attributes finds a function here, and no bytes.
        self._open = lambda: value
```

A walker that records `repr`, `str`, bytes, containers and Aegis attributes finds no key. The same walker, once it opens `__closure__`, finds the master key and the data key. `tests/invariants/test_frame_secrets.py` never opens a closure.

`security.md` § 7 says Aegis keeps its keys in objects that a tracker cannot read, and lists four things that stay visible: plaintext, the caller’s variables, the path given to `CallerHeld.read_key()`, and a custom key source. `usage.md` § 6 says the keys inside Aegis do not show in the variables a tracker records. ADR-0080 states the remaining limit: a tool that calls `bytes()` on unknown objects, or that opens the closure of a function, still finds a key. The user guides omit that limit.

**Who is affected.** An operator who relies on the user guides and leaves local-variable capture on. The four named trackers were not re-run in this review. The current Sentry serializer falls through to `repr` for a custom object, and `Secret.__repr__` is `<redacted>`. A Sentry-like scan of the same failing calls found no key. A tracker or crash reporter that walks closures would find one.

**How to reproduce.** Fail `unseal_bytes` on a damaged local file, then walk the traceback. Without closures the scan is empty. With closures:

```
local with closures: ['vault.py:unseal_bytes.self._source._primary._open.closure[0]=OLD']
caller with closures: ['vault.py:unseal_bytes.held._open.closure[0]=DEK']
local sentry-like: []
caller sentry-like: []
local without closures: []
caller without closures: []
```

A finished caller-held `SealedReader` keeps the receipt in `_receipt`. That closure holds `Receipt.key`, which equals the reader’s data key.

**Suggested fix.** In `security.md` § 7 and `usage.md` § 6, name the closure limit that ADR-0080 already records. Extend the frame-secret walker so a planted change that stores a key in a closure fails a test. Keep the claim about the four named trackers only for the capture those tools actually perform.

### F-03. CLI frames hold a caller key or a new master-key line

**What happens.** `aegis unseal --key-in` stores the raw 32-byte data key in the `unseal` frame. `aegis keygen` holds the 45-byte base64 line in `write_key` and `_write` when the write fails. ADR-0080 records the `--key-in` case and says the command catches its own errors. The user guides do not mention CLI frames.

**Who is affected.** A process that records handled exceptions, or a debugger attached to a failed command. A tracker that records only uncaught exceptions would miss these frames, because `_invoke` catches `AegisError` and `OSError`.

**How to reproduce.**

```
cli --key-in damaged unseal: exit 7, destination absent
live stack: ['__main__.py:unseal.key'] holds the 32-byte DEK
keygen write failure: exit 6, held length 45, the base64 line of the new key
```

**Suggested fix.** Hide the `--key-in` value the way library calls hide a caller key, or say in the CLI section of `usage.md` that a failed command can hold that key until the process exits. Keep `keygen` from leaving the encoded line in a frame after a failed write, or document that limit.

### F-04. Seal flow omits the wrap check that runs before the first write

**What happens.** `architecture.md` § 5.1 draws `dst.write(core ‖ record)` immediately after the wrap. `Vault._seal_parts` opens an external record and checks the commitment before it yields the header, unless `check_wraps=False`. Later text in the same document, at lines 309–312, and `usage.md` § 5.2, describe the check.

**Who is affected.** A reader who implements or reviews sealing from the flow diagram alone.

**How to reproduce.** Read `architecture.md` 171–185 beside `vault.py` 170–173. A source that returns a wrap of another data key raises `UsageError` and writes nothing.

**Suggested fix.** Insert the confirm step between the wrap and the first write in § 5.1, and name `check_wraps=False`.

### F-05. User documents give no post-quantum guidance

**What happens.** The format cites RSA-OAEP as an example of a public-key wrap. No user document says which Aegis algorithms a post-quantum migration concerns. Section 8 of this report answers that question.

**Who is affected.** An institution that asks a project to replace classical algorithms and looks in `security.md`, `usage.md` or the README.

**How to reproduce.** Search those documents for post-quantum, ML-KEM, or a statement that AES-256 and HKDF-SHA256 stay.

**Suggested fix.** Add a short section that separates the local master key and a symmetric external wrap from an RSA-OAEP wrap and from release signatures, and that says an ML-KEM `KeySource` can use the frozen format if it binds `aad`. Cite the standards in section 8.

## 4. Independent decoder

The decoder was written from `docs/file-format.md` before `src/` or `tests/` were opened. It uses `hashlib`, `hmac` and `cryptography` only. Script: `/tmp/aegis-review-work/independent_decoder.py`. Input: `tests/vectors/v2.json`, loaded from the script and never printed.

```
=== derived values and decrypt of 21 cases ===
OK caller-held/0 … OK caller-held/context-limits
=== large ===
large rebuilt size 19600170 expected 19600170
large sha 66f88d6adac2cb61000766dbe2563fcfdd1508bf74764a4dc37efdf9913c2d41
OK large 19595265 chunks 300
=== 60 negative ===
… each entry matched `error` on a stream and on a seekable source …
=== SUMMARY ===
failures 0
```

Gaps in the text, filled from the JSON or by experiment:

- § 9 names `external_fixture` and does not give the token formula. The formula is in the JSON: `SHA256("aegis-kat-external" ‖ 0x00 ‖ DEK ‖ custody_aad)`, repeated and cut to `payload_len`.
- The large file’s `plaintext_rule` is in the JSON: bytes `00` to `ff`, repeated and cut at `size`. § 9 says the content is described by that field and does not restate the rule.
- Journal recovery is only sketched in § 6.4. The prefix rule for a damaged journal is in ADR-0082 and in the code, and is incomplete in the format text (F-01).
- A body shorter than 16 bytes is `TruncatedFile` in the table of § 6.2. The seekable algorithm first requires `body_len == 0` to raise, then applies the short-tail rules. Both paths agreed on the vectors.
- The leftover anchor `9-reference-vectors-to-be-generated-at-m4` sits above a section that says the vectors are frozen.

## 5. The required attacks

Disposable copy, synthetic keys. Each row is one variant.

| Attack | What I ran | What happened |
| --- | --- | --- |
| Keys in a failed local call | Damaged local `unseal_bytes`; walk frames, attributes, `__context__`, `__cause__` | No closures: no key. With closures: master key in `Secret._open`. Sentry-like `repr` scan: no key |
| Keys in a failed caller-held call | Damaged caller-held `unseal_bytes` with the data key | No closures: no key. With closures: data key in `held._open`. Sentry-like scan: no key |
| Keys after a finished seal | Caller-held `SealedReader` to EOF, then inspect `_receipt` | Closure holds `Receipt` and the data key. `receipt.key` equals `reader.key` |
| Keys with an external source | Damaged external file; custom source holds the data key in its store | No closures: no key in Aegis frames. With closures: data key in the custom store, which the guides already call visible |
| Raw key as a source | `Vault(key=raw)` | Configuration error. Scan found no key, including with closures |
| Unexpected caller key | Local vault, `unseal_bytes(..., key=dek)` | `UsageError`. Closures still hold the master key and the caller key. No closures: empty |
| Duplicate `from_sources` | Two rings with the same primary | `ConfigurationError`. Closure holds the old key. No closures: empty |
| CLI `--key-in` | Damaged caller-held file, named destination | Exit 7, destination absent. Traceback without closures: empty. Live stack holds the raw data key in `unseal.key` |
| CLI `keygen` write failure | Patch `write_key` to fail | Exit 6. `_write` / `write_key` hold the 45-byte base64 line |
| Seal with a wrong wrap | External source returns wrong bytes, another data key, a wrap that unwraps to another key, or a wrap that fails unwrap | `seal`, `sealed`, `seal_bytes`: `UsageError`, nothing written |
| Rotate or rewrap with a wrong wrap | Same sources | `UsageError`. File unchanged, or destination empty |
| `check_wraps=False` | Wrong wrap | Seal returns size 193. Later open: `KeyMismatch`. Documented |
| Source changes after the check | Wrap opens, then later unwrap returns another key | Later open: `KeyMismatch`. The file opened at seal time |
| Crash at each sync of `rotate` | Successful rotate: 4 syncs, 2 directory syncs, 1 unlink. Raise `OSError` at each | Retry recovered. New key opens. Old key: `UnknownKek`. No data loss |
| Crash at journal unlink | Raise at `unlink` | Retry: `already_current`, `recovered=True`, new key opens, journal gone |
| Crash during record write | `pwrite` raises `OSError` | Retry: `rotated`, `recovered=True`, new key opens |
| Crash during journal write | Weak simulation: journal left in place | Retry saw `FileExistsError`, then a later retry rotated. See section 10 |
| Torn journal prefix | Sibling `b"aegis-rotate"` | Rotation succeeded, journal deleted, file opens |
| Foreign valid journal | Journal of another file beside this one | `recovered=True`, core unchanged, file opens under the new key |
| Torn record and damaged journal | Disk record torn, sibling `b"aegis-rotate"` | `UsageError`, journal kept |
| Planted notes | Sibling `notes` | `UsageError`, file unchanged, notes kept |
| Journal that is a symlink | Sibling link to a notes file | `UsageError`, file unchanged, target kept |
| Symbolic link to the sealed file | Rotate through the link | Journal beside the real file. Rotation succeeded. A caller-held sibling `keep me` stayed |
| Two processes, same file | Two `aegis rotate` processes | One exit 6, `File exists` on the journal; one exit 0, `rotated`. File opens under the new key |
| CLI success | `keygen --force`, `seal`, `unseal`, `rotate` | Exit 0. Unsealed bytes match |
| CLI damaged data | Named unseal of a damaged file; truncated header; wrong context | Exit 7, destination absent; exit 3; exit 7, destination absent |
| CLI usage and I/O | Existing destination; reserved name; uppercase reserved name; caller-held without `--key-out`; missing directory; missing input; closed stdout; `--key-out` parent is a file | 2, 2, 2, 2, 6, 6, 6, 6. Failed `--key-out` left no container |
| CLI damaged stdout | Large damaged file to stdout | Exit 7. 65536 plaintext bytes already released. Documented streaming prefix |
| Data key, caller-held, other context | Open under B; rewrite tag, keep body; rebuild under B | `ContextMismatch`; `UnsealFailed`; rebuilt file opens. Accepted limit |
| Data key, local, other context | Open under B; flip tag; rebuild with the KEK | `ContextMismatch`; `KeyMismatch`; KEK holder can rebuild. Documented |
| After rotation | Old key; new key under A; new key under B | `UnknownKek`; opens; `ContextMismatch`. Data key unchanged |
| Data key, external strict | Open under B; flip tag | `ContextMismatch`; `KeyMismatch` |
| Data key, external loose | Rewrite tag, keep body; rebuild under B | `UnsealFailed`; rebuilt file opens. Documented |
| Truncate, pipe and seekable `unseal` | Cut mid final chunk; short tail; boundary cut; empty body | `UnsealFailed` released 65536; `TruncatedFile` released 65536; `TruncatedFile` released 0; `TruncatedFile` released 0 |
| Extend, swap, reorder | Extra bytes; swap two chunks; last chunk first | `UnsealFailed`. Swap and reorder released 0 |
| Seekable `unsealed()` | Same mutations | Refused at open. No plaintext released |
| Pipe `unsealed()` | Open, then read | Open succeeds with `size=None`. Read then matches the streaming diagnoses and prefix lengths |
| Short reads | Source returns one byte at a time | Valid file opens, 70000 bytes released |
| Over-read | Source returns more than asked | `UsageError`, released 0 |
| Lying destination | `write` returns 0 | `UsageError` |

## 6. Planted defects

Each defect was planted in a disposable copy, in a line the corrections changed, then restored. Targeted tests ran first. A defect that survived the targeted set ran the full suite.

| ID | Defect | Tests that caught it |
| --- | --- | --- |
| D1 | Damaged journal requires the full label | 12 failed: `test_unfinished_journal_is_recognized` at cut 0, 1, 8, 14, 15; zeros 0, 1, 8, 14; lost start 16 and 100; `test_journal_descriptor_closed_on_open_failure` |
| D2 | Seal skips confirm | 20 failed: `test_seal_refuses_a_wrap_that_does_not_open` for payload, key, aad, id and length, on `_seal`, `_sealed` and `_seal_bytes` |
| D3 | `check_wraps` defaults to `False` | 20 failed: the same wrap tests |
| D4 | `Secret.__repr__` shows the key | 54 failed: `test_failed_call_hides_keys[...]` |
| D5 | Discard skips the directory sync | 6 failed: `test_deleted_journal_cannot_come_back` for none, old, new, damaged; `test_rotate_order[66]` and `[82]` |
| D6 | Damaged files still exit 1 | Targeted CLI message tests passed. Full suite: 7 failed, including `test_cli_status_mapping[error0-7]` and `test_a_broken_installation_is_not_a_damaged_file` |
| D7 | `can_seek` calls a non-method | 6 failed: `test_pipe_reader`, `test_seekable_that_is_not_a_method[...]`, `test_source_that_has_only_read` |
| D8 | `BytesKey` leaves the primary in the frame | 9 failed: `test_failed_call_hides_keys` for weak key, duplicate, `from_sources`, and related cases |
| D9 | Reserved journal names are case-sensitive | Targeted 290 passed. Full suite of the copy: 2375 passed. `run_cli` strips `PYTHONPATH` and loads the installed checkout. With `PYTHONPATH` pointing at the mutated copy, `seal … report.AEGIS-ROTATE` exited 0 and created the file. The original tree exited 2 and created nothing. CI installs the tree under test, so `test_seal_refuses_a_journal_name` would catch D9 there |
| D10 | Finished receipt stored as an attribute | 3 failed: `test_failed_call_hides_keys` for sealed caller-key read after close, wrong size after the end, and source does not close |
| D11 | Rotation skips confirm | 21 failed: `test_new_record_is_opened_first[...]` |
| D12 | `unseal` keeps the caller key as bytes | 2 failed: `test_failed_call_hides_keys[caller key, unseal]`, `test_open_order_arguments[caller-ctx5-…]` |

D9 is a harness limit of a `PYTHONPATH` copy, and a caught defect in CI. It is not a missing-test finding.

## 7. The 27 answers

Checked against the code and texts at this commit.

| ID | Result | Evidence |
| --- | --- | --- |
| S-01 | holds in part | `Secret` is no longer a `bytes` subclass. A repr and attribute scan of failing calls found no key. Closures still hold keys, the frame-secret test does not open them, and the user guides omit that limit (F-02). The four named SDKs were not re-run |
| S-02 | holds | External `seal`, `sealed` and `seal_bytes` open the new record before the first write. Wrong wraps raised `UsageError` and wrote nothing. `check_wraps=False` is documented |
| S-03 | holds | `security.md` § 5.2 and `usage.md` now share one table: sealed-file hash, plaintext hash, or no match |
| S-04 | holds | `can_seek` requires a callable. A source with `seekable = False` inspected and opened as a pipe (`size=None`, plaintext `hello`) |
| S-05 | holds | `architecture.md` § 9 now limits the early `UsageError` promise and says `invalid_write` can follow a partial write |
| S-06 | holds | `Vault(key=[raw])` raised `ConfigurationError`. A raw `previous` to `from_sources` raised `AttributeError`, which the frame-secret test expects. Scans found no key without walking closures |
| S-07 | holds | `_discard` unlinks, then `sync_directory`. Crash at unlink: retry recovered, journal gone. D5 is caught |
| S-08 | holds | `keygen` and `seal` call `sync_output`. Named seal also syncs the directory. `rotate` syncs `--key-file` first. `usage.md` asks for a second copy of a new key |
| S-09 | holds in part | Code deletes only prefix journals and keeps other files. Recursive rotation reports `skipped_journal`. `aegis seal` refuses the reserved name, including uppercase. `usage.md` still says any other file stays (F-01) |
| S-10 | holds | `aegis inspect FILE` with stdout and stderr on one log exited 0 and wrote 446 bytes |
| S-11 | holds | Closed stdout: exit 6, `standard output: I/O failure, Broken pipe` |
| S-12 | holds in part | The five modules are in the mutation list. Twelve defects on correction lines were caught when the suite loaded the tree under test. The original 23 changes were not all re-planted |
| S-13 | holds | The decoder opened `external/capacity-1`, `external/capacity-4078` and `caller-held/context-limits` |
| S-14 | holds | `check_source` now refuses a source that ignores the key ID |
| S-15 | holds | The AWS sketch translates `InvalidCiphertextException` and `IncorrectKeyException` |
| S-16 | holds | README and `security.md` § 10 say Claude helped to write the code |
| S-17 | holds | `docs/README.md` says version 1 was frozen and never released, and that version 2 vectors are frozen |
| S-18 | holds | Format § 4.2 says suite `0x01` fixes 96 bits, which SP 800-38D recommends |
| S-19 | holds | Format § 6.2 says `read_exactly(n)` returns fewer bytes only at the end of the input |
| S-20 | holds | Format § 3.6 says moving an existing file needs its data key and the KEK or the right to wrap |
| S-21 | holds | `architecture.md` § 5.3 says `unsealed()` runs § 5.2 through the context-tag check |
| S-22 | holds | `usage.md` and `architecture.md` say `read()` without a size returns the whole rest |
| S-23 | holds | `usage.md` says `MultiFernet` can rotate a key by encrypting the whole token again |
| S-24 | holds | `stream.py` names v2. Architecture counts four derivations, a fifth for a local wrap, and a vault built in each worker |
| S-25 | holds | `_exit_code` returns 7 for `UnsealFailed`. Damaged named unseal exited 7. D6 is caught by the full suite |
| S-26 | holds | `release.yml` fails if `tests/vectors/v2.json` is missing. The vectors job replays `test_frozen_vectors.py` against the wheel, and that test pins the SHA-256 |
| S-27 | holds | `tests/conftest.py` drops `FORCE_COLOR`, `MYPY_FORCE_COLOR` and `CLICOLOR_FORCE` |

## 8. Post-quantum

Large institutions ask projects to replace classical algorithms that a quantum computer breaks. For Aegis that request concerns public-key wrap and release signatures. It does not concern the local master key, a symmetric external wrap, AES-256-GCM, HKDF-SHA256 or SHA-256.

**Local master key.** The KEK is 32 random bytes. Local wrap is AES-256-GCM under a key derived with HKDF-SHA256 (`file-format.md` § 3.3). AES-256 is acceptable for all uses on the NIST transition page, and maps to category 5 (NIST IR 8547 Table 6; FIPS 197; CSRC Cryptographic Algorithm Transitions, last updated 2026-12-30). NIST IR 8547 § 2.1.3 and § 4.1.3 say NIST does not expect to transition away from its symmetric standards. Grover’s algorithm reduces the exhaustive-search cost of a 256-bit key; it does not make AES-256 a quantum-vulnerable public-key algorithm in the sense of that transition.

**External source with a symmetric key.** A KMS or HSM that wraps the data key with AES, including AES-KW, AES-KWP, AES-GCM or AES-CCM, stays in the same class (SP 800-38F; SP 800-38D; CSRC transition page, key wrapping). The frozen format stores an opaque payload of at most 4 078 bytes. Aegis does not choose that wrap.

**External source with a public key such as RSA-OAEP.** RSA key establishment, including KTS-OAEP, is quantum-vulnerable (NIST IR 8547; SP 800-56B Rev. 2). The CSRC transition page, whose dates supersede IR 8547 and SP 800-131A, keeps RSA with a modulus of at least 2048 bits acceptable through 2028-12-31, deprecated from 2029, and planned to be generally disallowed after 2032-12-31. After that, recomputing keys is legacy use. Format § 3.4 and § 3.6 already warn that a public-key wrap lets anyone with the public key wrap a data key. A harvest-now attack on stored RSA-OAEP payloads is the long-term confidentiality risk.

**Signatures of a release.** `release.yml` requires an annotated tag whose signature GitHub reports as verified, and PyPI trusted publishing with attestations. RSA signatures follow the same 2028 / 2032 dates. ECDSA on P-256 and Ed25519 are already deprecated and are disallowed after 2027-12-31, except legacy verification (CSRC transition page; FIPS 186-5). Replacement signatures are ML-DSA (FIPS 204) and SLH-DSA (FIPS 205). This review did not inspect the maintainer’s tag key.

**ML-KEM through `KeySource`.** Yes, with the frozen format. `KeySource.wrap` returns an opaque payload. FIPS 203 Table 3 gives ciphertext sizes 768, 1 088 and 1 568 bytes for ML-KEM-512, ML-KEM-768 and ML-KEM-1024. All three fit the capacity limit of 4 078. The source must bind `aad`, keep a fixed capacity, return a 16-byte nonzero key ID, and return exactly 32 bytes from `unwrap`. ML-KEM produces a shared secret; the source still has to protect the 32-byte data key under that secret, or store a KEM ciphertext plus a wrapped data key, and keep the total within capacity. NIST recommends ML-KEM-768 as the default (FIPS 203 § 8; IR 8547 § 4.1.2).

**What the documents should tell a user.**

- The container algorithms of suite `0x01` — AES-256-GCM, HKDF-SHA256, SHA-256 — are not on the public-key replacement list (FIPS 197, SP 800-38D, RFC 5869, FIPS 180-4, CSRC transition page).
- A local master key and a symmetric KMS wrap do not need ML-KEM.
- An RSA-OAEP `KeySource` does. Plan to replace it before the RSA dates above, and treat stored RSA wraps as harvest-now material.
- Release tags and attestations need a signature algorithm that will still be acceptable when those files must be verified. After disallowance, verification of an old signature is legacy use.
- An ML-KEM source can keep format version 2 if it meets `KeySource` and binds `custody_aad`.

HKDF-SHA256 as used here is the RFC 5869 construction. SP 800-131A covers HKDF only when it is used as an SP 800-56C two-step KDF; Aegis uses HKDF as a per-file key schedule from a random data key, which is the use RFC 5869 describes.

## 9. Coverage

| File | Coverage |
| --- | --- |
| `git diff 1719581 HEAD -- src`, each change in its whole function | read in full |
| `src/aegis/stream.py` | read in full |
| `src/aegis/envelope.py` | read in full |
| `src/aegis/format.py` | read in full |
| `src/aegis/context.py` | read in full |
| `src/aegis/vault.py` | read in full |
| `src/aegis/keys.py` | read in full |
| `src/aegis/readers.py` | read in full |
| `src/aegis/rotate.py` | read in full |
| `src/aegis/disk.py` | read in full |
| `docs/file-format.md` | read in full |
| `tests/vectors/generate_v2.py` | read in full |
| `src/aegis/info.py` | read in full |
| `src/aegis/errors.py` | read in full |
| `src/aegis/__init__.py` | read in full |
| `src/aegis/cli/__init__.py` | read in full |
| `src/aegis/cli/__main__.py` | read in full |
| `src/aegis/cli/_files.py` | read in full |
| `src/aegis/cli/_options.py` | read in full |
| `src/aegis/cli/_rotation.py` | read in full |
| `src/aegis/cli/_messages.py` | read in full |
| `docs/architecture.md` | read in full |
| `docs/security.md` | read in full |
| `docs/usage.md` | read in full |
| `README.md` | read in full |
| `.github/workflows/release.yml` | read in full |
| Tests the corrections added | read in part: frame secrets, journal recovery, frozen vectors, CLI reserved names, colour fixture, `run_cli` |
| ADR-0080 to ADR-0088 | read in full |
| `docs/dev/m8-public-review.md` | read in full, after the findings were written |
| `docs/dev/v1-review-2-consolidated.md` | read in part, for the text of S-01 to S-27 |

## 10. Open questions and what I did not check

- I did not re-run Sentry 2.78.0 or 3.1.0, Rollbar 1.5.0, Elastic APM 6.26.3 or Raygun 8.0.0. Those packages are not in the review environment. Whether a current build of any of them walks `__closure__` is open. F-02 rests on the closures, the user texts, and the project test.
- I did not inspect the maintainer’s Git tag key, so the signature algorithm of a future release is open.
- The journal-write crash was a weak simulation: a leftover journal made the first retry raise `FileExistsError`. Record-write, sync, directory-sync and unlink crashes recovered. A power-cut model of a partial journal write remains less settled than those cases.
- Windows rotation, Windows key-file sync, and a real full disk were not exercised. The host was macOS.
- Two processes rotating one file produced one exit 6 (`File exists`) and one success. The guides already require serialized writers.
- `from_sources` with a raw `previous` raises `AttributeError`. The frame-secret test expects that. I did not treat it as a user-facing contract finding.
- I did not re-plant the original 23 changes of S-12.
- I did not run the nightly mutation job or the release workflow.
- Public references used: RFC 5869; NIST SP 800-38D; FIPS 180-4; FIPS 197; FIPS 203; FIPS 204; FIPS 205; NIST IR 8547 final (October 2026); CSRC Cryptographic Algorithm Transitions (updated 2026-12-30); the STREAM paper as cited by the format; the current Sentry serializer source.

Format: publish. Release: publish after fixes. Findings: 0 Critical, 0 High, 2 Medium, 3 Low.
