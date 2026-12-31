# Aegis v1 — second review (Grok)

## 1. Identification

- **Model:** Grok 4.7
- **Tool:** Grok Build
- **Reasoning effort:** xhigh
- **Date:** 2026-12-30
- **Commit:** `3516b64d69fd2373cf89999ad448c81aa704043e` (`docs(dev): prepare the second review`)
- **This is an AI review, not an audit.**

### Section 2 checks

From the repository root:

```
git rev-parse HEAD:src HEAD:tests HEAD:docs/file-format.md
git status --porcelain -- src tests docs/file-format.md
```

| Object | Expected | Observed |
| --- | --- | --- |
| `src/` | `c44a9f807ae09a1d22f5879c1ccebdfdef8cf5e9` | `c44a9f807ae09a1d22f5879c1ccebdfdef8cf5e9` |
| `tests/` | `a4b709f47a4fde9e62af1d1e0a9e7ff4ccaba014` | `a4b709f47a4fde9e62af1d1e0a9e7ff4ccaba014` |
| `docs/file-format.md` | `a1e611b1f194575a688f144e18be4009725aed83` | `a1e611b1f194575a688f144e18be4009725aed83` |

`git status --porcelain -- src tests docs/file-format.md` produced no output. HEAD is `3516b64`, one commit after `1719581690a274d97a30f4e41d60d41f236bea41`. The three object IDs match the prompt.

A disposable copy was created with `git archive HEAD`. `import aegis` resolved inside that copy. `unset FORCE_COLOR` was set before pytest. Result: **2070 passed in 29.66s**.

The candidate generator wrote `tests/candidate/v2.json` in the copy. Its SHA-256 is `655f4bb90c88200aa8c5d63ca900a28a4c19fd5e238efbba3f5bff942839a218`, the value pinned in `tests/unit/test_frozen_vectors.py`. The JSON itself was not printed.

## 2. Verdict

**Format: publish.** An independent decoder written only from `docs/file-format.md` reproduced every candidate container, opened all 18 cases and the 300-chunk large case, and rejected all 35 negative entries with the named class, on both a streaming path and a random-access path. The construction binds nonce uniqueness, key commitment, context, chunk order and the final-chunk flag. The remaining format-text gaps are small and did not prevent a conforming decoder.

**Release: publish.** The library opened and rejected the same candidate corpus. The six required attacks either failed or succeeded only where `security.md` § 3 and format § 7.2 already say they succeed. Crash, torn-write, damaged-journal, symlink and CLI caller-held experiments left every tested file openable or recoverable. The only findings are Low documentation defects. None of them changes the bytes of format version 2.

## 3. Findings

These findings were written before the earlier review records were opened. After that reading, each status is **new**.

| ID | Severity | File and line | Title | Changes the format | Must fix before 1.0.0 | Evidence | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| L1 | Low | `docs/architecture.md` 219–221 | Reader open is described without the context-tag check | no | no | reasoned | new |
| L2 | Low | `docs/file-format.md` 500–501 | Unseal algorithm names `read_exactly(65552)` without defining a short remainder | no | no | reasoned | new |
| L3 | Low | `docs/file-format.md` 262–263 | Public-key wrap sentence omits that moving a file still needs its DEK | no | no | reasoned | new |

No Critical, High or Medium finding survived the experiments.

### L1 — Reader open is described without the context-tag check

**What happens.** `architecture.md` § 5.3 says `unsealed()` performs § 5.2 “up to and including the commitment check”. § 5.2 itself, `vault.py` `_open_body`, format § 6.2 and `usage.md` all check the context tag after the commitment and before any chunk. A reader of § 5.3 alone could implement an opener that stops at the commitment.

**Who is affected.** An implementer or reviewer using architecture.md as the control-flow map. Users of the library are not affected: every public open path goes through `_open_body`.

**Guarantee.** None of `security.md` § 2 is broken by the code. The document understates the check that format version 2 added.

**Reproduction.** Read `docs/architecture.md` lines 219–221 and `src/aegis/vault.py` lines 207–213.

**Suggested fix.** Say that `unsealed()` performs § 5.2 through the context-tag check.

### L2 — Unseal algorithm names `read_exactly(65552)` without defining a short remainder

**What happens.** Format § 6.2 step 7 says `block = read_exactly(65552)` and then `if len(block) < 16 → TruncatedFile`. The name suggests a full read. The next line requires a short buffer at EOF. § 6.1 defines full writes and full segments for sealing, but the unseal algorithm never says that this read returns whatever remains.

**Who is affected.** An independent implementer of the format. The Aegis reader already returns a short remainder (`stream.read_exactly`).

**Guarantee.** None. The outcome table in the same section is enough to recover the intended behaviour, which the independent decoder did.

**Reproduction.** Read `docs/file-format.md` lines 500–506. The independent decoder treated the call as “read up to 65552 bytes, stopping at EOF”, and every truncation vector then matched.

**Suggested fix.** Define the read as returning at most 65552 bytes and stopping only at EOF, matching `stream.read_exactly`.

### L3 — Public-key wrap sentence omits that moving a file still needs its DEK

**What happens.** Format § 3.6 says that changing the context tag needs the KEK or the right to wrap, and that with RSA-OAEP everyone who has the public key has that right. Changing the tag changes the core, so the body AAD changes. Whoever lacks the file’s DEK cannot re-encrypt the body. The public key lets a party wrap a new DEK and seal a new file; it does not, by itself, move an existing file to another context.

**Who is affected.** An integrator choosing a public-key wrap. The accepted limit for a leaked DEK plus wrap right is already in § 3.6 and `security.md` § 3.

**Guarantee.** None. The code still requires a matching wrap and a matching tag.

**Reproduction.** Read `docs/file-format.md` lines 258–263. The required DEK-reuse attack against a binding external source failed with `KeyMismatch` when only the tag and wrap were changed, and with `ContextMismatch` when the original header was kept and the body was rewritten for another context.

**Suggested fix.** Say that rewriting the tag of an existing file also needs that file’s DEK, because the body is bound to the core.

## 4. The six review questions

1. **Can a nonce repeat under any interleaving of these changes?**  
   No, under the stated assumptions. Each file draws a fresh 32-byte DEK and salt in `vault.py` `_start_seal` (lines 378–379). `envelope.schedule` derives the body key and 7-byte nonce prefix from that pair (`envelope.py` 49–55). The chunk nonce is prefix ‖ counter ‖ last flag (`stream.py` 52–53). Two files share a body key and prefix only if they share both DEK and salt. The salt birthday bound is 2^128. The local wrap uses a zero nonce, but the wrapping key is HKDF of the KEK, salt and core digest (`envelope.py` 80–83; format § 3.3), so two wraps under one KEK reuse a wrapping key only if the cores match.

2. **Is every data key still drawn by `vault.py`, and is the key commitment still checked before the body?**  
   Yes. `_start_seal` draws the DEK with `urandom(32)` (`vault.py` 378). Key sources only wrap. `_open_body` schedules the DEK, then `check_commitment`, then the context tag, then returns keys for the body (`vault.py` 207–213). Rotation calls `verify`, which unwraps and checks the commitment (`rotate.py` 92–96).

3. **Is every byte written to disk either authenticated, or pinned by an exact rule?**  
   Yes for a conforming writer. The 105-byte core is in every chunk AAD (`vault.py` 54–55; format § 4.3). The local wrap authenticates the DEK under the core digest and key id (`envelope.py` 86–90). External payloads are opaque and pinned by length, nonzero id and zero padding (`format.py` 140–149, 184–192). Caller-held custody has `custody_len = 0`. Rotation rewrites only the custody record, after opening the new wrap (`rotate.py` 104–125). The journal is a labelled record plus SHA-256 (`rotate.py` 31–33). `inspect` reports unauthenticated sizes and says so.

4. **What does this do on a truncated, reordered or transplanted input?**  
   Truncation follows format § 6.2: a body shorter than a tag, or an authenticated non-final block with 0–15 bytes after it, raises `TruncatedFile`; extra bytes after a full final block, a cut inside a chunk with at least 16 bytes left, and an empty trailing chunk raise `UnsealFailed`. Demonstrated with the candidate negatives and with a 70 000-byte file cut after the first chunk. Reordered chunks of a 70 000-byte file raised `UnsealFailed`. A custody record transplanted onto another local file raised `KeyMismatch`. A seekable reader authenticates the final chunk at open (`readers.py` 193–210); a corrupt first chunk still opens and fails on read, as `security.md` § 6 describes.

5. **Can key material reach a string?**  
   Not in the Aegis frames walked here, when locals are rendered as an error tracker would render them. `envelope.Secret` repr is `<redacted>` (`envelope.py` 16–23). `unwrap_local` held `kek` as `Secret` with repr `<redacted>`. Duplicate-key construction held `Secret` values. `Receipt`, `Vault` and key-source reprs hide keys. The caller’s own variables and a custom key source remain visible, as `security.md` § 7 states. Raw process memory still holds keys; that adversary is out of scope.

6. **Is the failure path as well tested as the success path?**  
   Largely yes. The suite has 2070 tests, including candidate rejections, truncation classes, transplanted wraps, rotation recovery, CLI cleanup and frame walking. Eight planted defects in priority-1 modules were each caught. Gaps that remain are operational: this review did not run Windows, a real power cut, or a 256 TiB file.

## 5. Independent decoder

The decoder lived in the temporary directory, imported only `hashlib`, `hmac` and `cryptography`, and followed `docs/file-format.md`. It did not import Aegis. For each of the 18 cases it also re-encoded the container from the case inputs and compared the bytes.

### Positive cases

| Case | Encode | Derived fields | Stream open | Random-access open |
| --- | --- | --- | --- | --- |
| caller-held/0 | match, 121 B | match | match | match |
| caller-held/1 | match, 122 B | match | match | match |
| caller-held/65535 | match, 65656 B | match | match | match |
| caller-held/65536 | match, 65657 B | match | match | match |
| caller-held/65537 | match, 65674 B | match | match | match |
| caller-held/131072 | match, 131209 B | match | match | match |
| local-kek/0 | match, 187 B | match | match | match |
| local-kek/1 | match, 188 B | match | match | match |
| local-kek/65535 | match, 65722 B | match | match | match |
| local-kek/65536 | match, 65723 B | match | match | match |
| local-kek/65537 | match, 65740 B | match | match | match |
| local-kek/131072 | match, 131275 B | match | match | match |
| external/0 | match, 179 B | match | match | match |
| external/1 | match, 180 B | match | match | match |
| external/65535 | match, 65714 B | match | match | match |
| external/65536 | match, 65715 B | match | match | match |
| external/65537 | match, 65732 B | match | match | match |
| external/131072 | match, 131267 B | match | match | match |

### Large case

`caller-held/large`: size 19600170, SHA-256 `66f88d6adac2cb61000766dbe2563fcfdd1508bf74764a4dc37efdf9913c2d41`, derived fields match, stream open match, random-access open match. The plaintext rule is the bytes 00 to ff, repeated and cut at 19 595 265.

### Negative entries

Each entry was rejected with the class in `error`, on both paths:

| Entry | Result |
| --- | --- |
| empty-file | NotAnAegisFile |
| magic-prefix | MalformedHeader |
| bad-magic | NotAnAegisFile |
| version-1 | UnsupportedVersion |
| unknown-version | UnsupportedVersion |
| unknown-suite | UnsupportedVersion |
| unknown-custody | MalformedHeader |
| caller-length | MalformedHeader |
| local-length | MalformedHeader |
| local-payload-length | MalformedHeader |
| external-too-short | MalformedHeader |
| external-too-long | MalformedHeader |
| empty-payload | MalformedHeader |
| oversized-payload | MalformedHeader |
| nonzero-padding | MalformedHeader |
| zero-key-id | MalformedHeader |
| short-core | MalformedHeader |
| short-record | MalformedHeader |
| bare-header | TruncatedFile |
| short-body | TruncatedFile |
| boundary-cut | TruncatedFile |
| nonfinal-short-tail | TruncatedFile |
| unknown-local-key | UnknownKek |
| unknown-external-key | UnknownKek |
| damaged-local-wrap | KeyMismatch |
| damaged-external-payload | KeyMismatch |
| context-tag-local | KeyMismatch |
| context-tag-external | KeyMismatch |
| commitment | KeyMismatch |
| wrong-caller-key | KeyMismatch |
| context-tag-caller | ContextMismatch |
| wrong-context | ContextMismatch |
| empty-trailing-chunk | UnsealFailed |
| final-short-tail | UnsealFailed |
| invalid-short-tail | UnsealFailed |

The library, run separately against the same JSON, opened all 18 cases and rejected all 35 negatives with the named class.

### Gaps in the format text

- § 6.2 names `read_exactly(65552)` and then uses a short length. Finding L2.
- “If a further byte exists” does not say whether the reader peeks or reads one extra block. Reading the next block up to 65552 bytes, as the Aegis reader does, matches the outcome table.
- HKDF `info` labels have no trailing NUL; hash labels do. The document states both, but the difference is easy to miss. The candidate generator and the library agree.
- The order of rejecting an unknown `custody` byte versus a bad `custody_len` is unspecified when both are wrong. No candidate entry has both faults.
- Journal version `aegis-rotate-v1` is independent of container version 2. The format says so.

## 6. The required attacks

| Attack | What was run | Result |
| --- | --- | --- |
| DEK reuse, caller-held, before rotation | Rewrote the context tag with the leaked DEK and encrypted a new body for context B | **Succeeded.** The forged file opened under context B. Accepted in format § 3.6 and `security.md` § 3. |
| DEK reuse, caller-held, after rotation | Caller-held `rotate` is a no-op; same forge | Same accepted success. |
| DEK reuse, local, before rotation | Kept the wrap, changed the tag, opened under context B | Failed: `KeyMismatch`. |
| DEK reuse, local, before rotation | Kept the original header, encrypted a body for context B | Failed: `ContextMismatch`. |
| DEK reuse, local, after rotation | Same two forgeries on the rotated file | Failed: `KeyMismatch` and `ContextMismatch`. DEK unchanged. Old copy still opened with the old KEK; new KEK alone raised `UnknownKek`. |
| DEK reuse, external with AAD binding, before rotation | Changed the tag, kept the wrap | Failed: `KeyMismatch`. |
| DEK reuse, external with AAD binding, before rotation | Original header, body for context B | Failed: `ContextMismatch`. |
| DEK reuse, external with AAD binding, after rotation | Changed the tag on the rotated file | Failed: `KeyMismatch`. |
| DEK reuse, external without AAD binding | Rewrote tag, kept unbound wrap, new body for context B | **Succeeded.** Accepted in format § 3.4 and § 3.6. |
| Key source wrap returns 40 garbage bytes | `seal_bytes` | Wrote a 184-byte file that later raised `KeyMismatch`. Seal does not open the wrap (ADR-0076). |
| Key source wrap returns garbage at rotation | `rotate` of a good file | `UsageError` `invalid_wrap`. File unchanged and still opened. |
| Unwrap raises `OSError` | `unseal_bytes` | `OSError` propagated. File intact. |
| Unwrap returns 32 zero bytes | `unseal_bytes` | `KeyMismatch`. |
| Unwrap returns 16 bytes | `unseal_bytes` | `KeyMismatch`. |
| Open local file with a different KEK | `unseal_bytes` | `UnknownKek`. |
| Crash before journal create | monkeypatched `os.open` | File still opened with the old key. Retry rotated. |
| Crash after journal sync | monkeypatched `disk.sync` | Old key still opened. Retry recovered and rotated. |
| Crash after journal directory sync | monkeypatched `sync_directory` | Same. |
| Torn record write | `pwrite` wrote half the record, then failed | Neither key opened the torn file. Journal kept. Retry recovered and rotated. |
| Crash after record write, before sync | `pwrite` succeeded, sync failed | New key opened. Retry reported `already_current`, recovered. |
| Crash before journal unlink | `Path.unlink` failed | New key opened. Retry cleaned up. |
| Zero-length `pwrite` | simulated full disk | `OSError`, journal kept, old file still opened. Retry recovered and rotated. |
| Damaged journal, intact file | journal `b"not-a-journal"` | Rotate succeeded, journal removed, new key opened. |
| Damaged journal, torn record | both damaged | `UnknownKek`, journal kept, file still unopenable. |
| Valid journal, torn record | restore path | Recovered, old key opened, journal removed. |
| Rotate through a symlink | `rotate(link)` | Rotated the real file. Journal beside the real file, not the link. |
| Rotate through a hard link | `rotate(hard)` | Both names opened with the new key. |
| `unseal_to_path` onto a symlink | destination was a symlink | Symlink replaced; old target unchanged. |
| `rotate("file/")` | trailing slash | `UsageError` `file_required`. File unchanged. |
| Two processes rotate the same file | two children | One rotated; the other got `FileExistsError` on the journal. File opened with the new key. |
| Keys in frames, wrong local key | tracker-style repr walk | No Aegis frame showed a key. |
| Keys in frames, wrong caller key | same | No Aegis frame showed the DEK. |
| Keys in frames, raw key as `Vault` key | same | No Aegis frame showed the key. |
| Keys in frames, duplicate key | same | Locals were `Secret` / `<redacted>`. |
| Keys in frames, seal sink failure | same | No Aegis frame showed the KEK. |
| Keys in frames, rotate damaged record | same | `unwrap_local.kek` was `Secret` `<redacted>`. |
| CLI caller-held named seal | `aegis seal --caller-held --key-out` | Exit 0, 32-byte key, container opened. |
| CLI caller-held stdout seal | pipe | Exit 0, key saved, stdout container opened. |
| CLI existing `--key-out` | second seal | Exit 2. Existing key bytes unchanged. |
| CLI caller-held without `--key-out` | seal | Exit 2. No container written. |
| CLI named dest already exists | seal | Exit 2. Dest and key path unchanged. |
| CLI kill named seal | SIGKILL after 50 ms on a 2 MB input | Key file 32 bytes; named output empty. Container did not open. Key was not lost. |
| CLI kill stdout seal | SIGKILL after 50 ms | Key file 32 bytes; stdout empty. |
| Leak procedure, attacker file at step 1 | new primary, leaked key in `previous` | Attacker file opened. |
| Leak procedure, mistaken rotate of attacker file | rotate then drop leaked key | Attacker file opened with the new key alone. |
| Leak procedure, hash check | compare stored hashes | User files matched; attacker file did not. |
| Leak procedure, reseal matched file that may have been copied | reseal u0 under the new key | New file opened with the new key. Stolen old copy opened only with the leaked key. |
| Leak procedure, rotate a copied file | rotate u1, unwrap stolen copy | Stolen DEK still opened the current body. |

## 7. Permanent after 1.0.0

These cannot change in a patch release. Items marked “would change now” are recommendations, not findings that currently break a guarantee.

**Format bytes**

- Magic `AEG\0`, version `0x02`, suite `0x01`.
- 105-byte core: custody, salt, commitment, context tag, `custody_len`.
- Custody modes `0x00` / `0x01` / `0x02` and their length rules.
- Local record: 16-byte `kek_id`, `payload_len = 48`, AES-256-GCM wrap, zero nonce, AAD = custody digest ‖ `kek_id`.
- External record bounds: `custody_len` 19–4096, payload 1 … `custody_len − 18`, zero padding, nonzero `key_id`.
- HKDF-SHA256 labels `aegis-body-key-v2`, `aegis-nonce-prefix-v2`, `aegis-commitment-v2`, `aegis-context-v2`, `aegis-dek-wrap-v2`.
- Hash labels `aegis-hdr-v2\0`, `aegis-ctx-v2\0`, `aegis-custody-v2\0`, `aegis-kek-id\0`.
- STREAM: 65536-byte segments, 32-bit counter, final flag in the last nonce byte, 16-byte tag, empty plaintext is one empty chunk.
- Context encoding: UTF-8 key sort, type tags 1–5, signed 64-bit integers, exact types.
- Chunk AAD = SHA256(hdr label ‖ core) ‖ context hash.
- Journal: `aegis-rotate-v1\0` ‖ `u16be(custody_len)` ‖ record ‖ SHA256. Later versions must still read this.
- Version 1 remains refused. Byte `0x01` is never reused.

**Would change now, before freeze:** freeze the candidate vectors into `tests/vectors/` only after this review round; keep the generator out of the frozen directory until then. No byte change is recommended.

**Public names and signatures** (`aegis.__all__`, ADR-0079)

- `Vault`: `seal`, `unseal`, `seal_bytes`, `unseal_bytes`, `unseal_to_path`, `sealed`, `unsealed`, `rotate`, `rewrap`, `generate_kek`.
- `EnvKey`, `FileKey`, `BytesKey`, `BytesKey.from_sources`, `CallerHeld`, `CallerHeld.read_key`, `KeySource` (`key_id`, `capacity`, `wrap` returning `(key_id, payload)`, `unwrap`).
- `inspect`, `FileInfo`, `Receipt` (including `key` and `key_id`), `RotationResult`, `SealedReader.key` / `receipt`, `UnsealedReader.size`.
- Result classes are keyword-only.

**Exception classes and attributes**

- `AegisError`, `ConfigurationError`, `FormatError`, `NotAnAegisFile`, `UnsupportedVersion`, `MalformedHeader`, `UnknownKek`, `UnsealFailed`, `KeyMismatch`, `ContextMismatch`, `TruncatedFile`, `UsageError`.
- Stable attributes include `reason`, `field`, `version`, `suite`, `file_key_id`, `available_key_ids`, `file_custody`, `type_name`, `hint`.
- `KeyMismatch.reason` is `unwrap` or `commitment`.

**CLI**

- Commands: `keygen`, `seal`, `unseal`, `inspect`, `rotate`.
- Options listed in `usage.md` § 9 and ADR-0079, including `--caller-held`, `--key-out`, `--key-in`, typed context flags, `--recursive`, `--fail-fast`.
- Default key variable `AEGIS_MASTER_KEY`.
- Exit codes 0–6.
- Master key file: strict base64 of 32 bytes. Caller key file: exactly 32 raw bytes.
- Rotate report lines and the `summary` line.

**Would change now:** none of the public names. The architecture sentence in L1 should be corrected in documentation, which is not a 1.x contract.

## 8. What held

### Other attacks that failed

- Short reads of one byte still opened a sealed file.
- A source that returns more bytes than asked raised `UsageError`.
- A destination that returns write count 0 raised `UsageError` `invalid_write`.
- A non-blocking read of `None` raised `UsageError` `invalid_read`.
- A text source raised `UsageError`.
- The same object as `src` and `dst` raised `UsageError` `same_stream` before I/O.
- Caller-held `seal_bytes` raised `UsageError` `receipt_required`.
- A float in context raised `UsageError`.
- Opening `{"a": True}` as `{"a": 1}` raised `ContextMismatch`.
- Wrap payload longer than capacity raised `UsageError` `invalid_wrap`.
- Truncated streaming `unseal` of a two-chunk file wrote a 65536-byte authentic prefix, then raised `TruncatedFile`.
- The same truncated file on a seekable reader raised `TruncatedFile` at open, before any plaintext.
- `unseal_to_path` of a damaged body left the previous destination bytes in place.
- `inspect` of a 20-byte prefix raised `MalformedHeader`. A body cut by 3 bytes can still look size-consistent; `usage.md` says plausible lengths cannot detect tampering.
- Seekable open of a file whose first chunk was corrupted succeeded and reported size 70000; the later read raised `UnsealFailed`. Documented in `security.md` § 6.
- `rewrap` of a truncated but header-valid input copied the truncated bytes and reported `already_current`. Documented: rewrap does not authenticate the body.

### Planted defects

Each defect was planted alone in a fresh archive copy. Tests ran with `-x` and `unset FORCE_COLOR`.

| Defect | Change | Caught by |
| --- | --- | --- |
| D1 | `format.py`: accept an all-zero `key_id` | `tests/unit/test_format.py::test_bad_record_write[...-key_id]` |
| D2 | `envelope.py`: skip the commitment comparison | `tests/unit/test_envelope.py::test_commitment[None]` |
| D3 | `stream.py`: encrypt every chunk as non-final | `tests/unit/test_stream.py::test_encrypt_framing[0]` |
| D4 | `context.py`: treat `bool` as `int` | `tests/unit/test_context.py::test_literal_encoding` for `True`/`False` |
| D5 | `vault.py`: skip `check_context` | `tests/unit/test_readers.py::test_seekable_open[0]` (wrong context then raised `UnsealFailed`) |
| D6 | `stream.py`: accept an empty trailing chunk | `tests/unit/test_stream.py::test_decrypt_ending[trailing-empty]` |
| D7 | `rotate.py`: skip opening the new wrap | `tests/unit/test_rotate.py::test_new_record_is_opened_first[lost byte-rotate]` |
| D8 | `stream.py`: little-endian chunk counter | `tests/unit/test_stream.py::test_indexed_chunk_literal` |

No planted defect went uncaught.

## 9. Coverage

| File | Coverage |
| --- | --- |
| `docs/file-format.md` | read in full |
| `tests/candidate/generate_v2.py` | read in full |
| `src/aegis/stream.py` | read in full |
| `src/aegis/envelope.py` | read in full |
| `src/aegis/format.py` | read in full |
| `src/aegis/context.py` | read in full |
| `src/aegis/vault.py` | read in full |
| `src/aegis/keys.py` | read in full |
| `src/aegis/readers.py` | read in full |
| `src/aegis/rotate.py` | read in full |
| `src/aegis/disk.py` | read in full |
| `src/aegis/info.py` | read in full |
| `src/aegis/errors.py` | read in full |
| `src/aegis/__init__.py` | read in full |
| `src/aegis/cli/__init__.py` | read in full |
| `src/aegis/cli/__main__.py` | read in full |
| `src/aegis/cli/_files.py` | read in full |
| `src/aegis/cli/_messages.py` | read in full |
| `src/aegis/cli/_options.py` | read in full |
| `src/aegis/cli/_rotation.py` | read in full |
| `docs/security.md` | read in full |
| `README.md` | read in full |
| `docs/usage.md` | read in full |
| `docs/architecture.md` | read in full |
| `docs/decisions.md` ADR-0073 to ADR-0079 | read in full |
| `docs/contributing.md` § 7 | read in full |
| `tests/` | read in full |
| `pyproject.toml` | read in full |
| `.github/workflows/release.yml` | read in full |
| `.github/workflows/ci.yml` | read in full |

I did not help write any part of the code or the corrections.

Earlier reviews were not opened until the findings above were written. After that, `docs/dev/m2-implementation-review.md`, `m4-vector-review.md`, `m8-mutation-review.md` and `m8-public-review.md` were read, together with ADR-0073 to ADR-0079. None of those records names L1, L2 or L3. The accepted limits that the required attacks hit — caller-held tag rewrite, unbound external `aad`, rotation not re-keying the body, streaming prefix output — are already stated in `security.md` § 3, format § 7.2 and ADR-0074, and their reasons still hold.

## 10. Open questions and what I did not check

- This review ran on macOS only. Windows `pwrite` fallback, directory-sync absence, and the CLI refusal to replace a held key file were read in tests and not executed here.
- Crash experiments killed the Python process or injected I/O errors. A real power cut was not performed. macOS `F_FULLFSYNC` was not observed on a failing disk.
- The 256 TiB chunk limit was not exercised. Tests lower `max_chunks` instead.
- Two-process rotation was tried once. A longer race with readers during `pwrite` was not scheduled.
- A custom `KeySource` that lies about `key_id` after wrap is the provider’s duty (format § 3.4). Only the library’s length and identity checks were attacked.
- Error-tracker walking rendered locals with `repr`. A tracker that serializes raw `bytes` subclasses by value would still see `Secret` contents; ADR-0075 and `security.md` § 7 limit the claim to rendered reports.
- `docs/decisions.md` outside ADR-0073 to ADR-0079 was consulted only where a finding needed a recorded reason.
- Personal working files listed in the prompt were not opened.

### Comparison with earlier reviews

The four earlier review records and ADR-0073 to ADR-0079 were read only after section 3 was written. L1, L2 and L3 are new. No finding is marked known or disputed. The first-round reports themselves were not opened.
