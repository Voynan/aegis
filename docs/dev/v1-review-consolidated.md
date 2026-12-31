# Aegis v1 release review, consolidated

**Every finding here is corrected or answered.** The [public record](m8-public-review.md#answers) has each answer.
What follows is the text of 2026-12-27, about commit `ac511a1`.

**Do not publish 1.0.0 yet.** The three AI reviews of `ac511a1` hold 29 findings, 23 without the
repeats: 0 Critical, 2 High, 4 Medium, 17 Low. All 23 were checked again on 2026-12-27 with new
scripts. 21 were demonstrated by running them. Two were confirmed by reading only: R-17, because
testing it needs a release tag, and R-19, because testing it needs a power cut.

**This file stayed out of Git until the findings were fixed**, because it described open vulnerabilities.
It was published on 2026-12-30.

| Decision of the maintainer, 2026-12-27 | |
| --- | --- |
| Format | Change it before 1.0.0, as format version 2, so that R-01 is fixed in the bytes and not only in the text |
| Scope | Correct everything, not the shortest list that allows a release |

## 1. The reviews

| Reviewer | Effort | Format | Release | High | Medium | Low |
| --- | --- | --- | --- | ---: | ---: | ---: |
| [Claude Opus 5.6](v1-review-claude.md) | max | publish after fixes | publish after fixes | 1 | 3 | 12 |
| [Grok 4.7](v1-review-grok.md) | not recorded | publish | publish after fixes | 1 | 0 | 2 |
| [GPT 6.3 Astra](v1-review-gpt.md) | high, by token limit | publish after clarifying the text | do not publish | 2 | 3 | 5 |

- **These are AI reviews, not an audit.** Claude helped to write the code, reviewed it, and
  consolidated this file. The grades below are Claude's proposal. The maintainer decides them.
- **The bytes held where all three looked.** Each reviewer wrote a decoder from the format text, and
  all three matched 18/18 reference files and 26/26 rejections.
- **GPT looked for less.** Its report says that it searched for no vulnerabilities and tried no
  hostile input, so its advice to keep the bytes does not contradict R-01. It could not confirm its own
  model name or effort. Both come from the maintainer.
- **Grok did not consider a leaked data key**, which is the starting point of R-01.

## 2. All findings

CL is Claude, F is Grok, G is GPT. "Was" gives the reviewers' grades where they differ from this one.

| ID | Grade | Finding | Source | Changes |
| --- | --- | --- | --- | --- |
| [R-01](#r-01) | **High** | One leaked data key forges files for every context | CL-01 | **format**, text |
| [R-02](#r-02) | **High** | Rotation replaces a good record with one that never opens, and reports success | CL-03 (was Medium), G1 | code, contract |
| [R-03](#r-03) | **Medium** | A damaged file puts the master key into error reports | CL-04 | code, text |
| [R-04](#r-04) | **Medium** | Rotation after a master key leak keeps the attacker's files valid | CL-02 | text |
| [R-05](#r-05) | **Medium** | `seal --caller-held` to stdout can deliver the file and delete its only key | F1 (was High) | code |
| [R-06](#r-06) | **Medium** | A path that ends in `/` replaces a regular file | G2 (was High) | code |
| [R-07](#r-07) | Low | `unseal_to_path` can leave plaintext behind and changes mode and links | CL-06, G3 (was Medium) | code, text |
| [R-08](#r-08) | Low | The texts give the wrong capacity rules for external keys | CL-07, G4 (was Medium) | text |
| [R-09](#r-09) | Low | Seven statements that the code does not keep | CL-10, F3, G5 (was Medium) | text |
| [R-10](#r-10) | Low | The stored size reveals the exact length, not "within 0.03 %" | CL-05, G6 | text |
| [R-11](#r-11) | Low | Command messages hide the cause or give the wrong advice | CL-08 | code |
| [R-12](#r-12) | Low | The rotation journal is not found through a link, and long names cannot rotate | CL-09 | code, text |
| [R-13](#r-13) | Low | Gaps in the format text | CL-11, GPT § 5 | text |
| [R-14](#r-14) | Low | Wrong decoders pass every reference vector | CL-12 | vectors |
| [R-15](#r-15) | Low | Two planted defects that no test catches | CL-13 | tests |
| [R-16](#r-16) | Low | A third one, in relative `seek` | G8 | tests |
| [R-17](#r-17) | Low | The release does not check for `main` or a green CI | CL-14 | workflow |
| [R-18](#r-18) | Low | Two places are unclear about who the reviewers were | CL-15 | text |
| [R-19](#r-19) | Low | On macOS, `fsync` alone may not survive a power cut | CL-16 | code or text |
| [R-20](#r-20) | Low | The docstring of `unseal` does not name `TruncatedFile` | F2 | docstring |
| [R-21](#r-21) | Low | The documented re-seal fails strict type checking | G7 | types |
| [R-22](#r-22) | Low | Without the `cli` extra, `aegis` prints a traceback | G9 | code |
| [R-23](#r-23) | Low | The M2 record still asks for a public review | G10 | text |

## 3. How the findings were reproduced

`build/m8-evidence/repro/run.sh` runs everything against disposable copies of `ac511a1` in about one
minute. It uses synthetic keys only and changes nothing in the checkout. It runs 56 checks and
`output.txt` beside it holds the last run, in which all 56 came out as described here. The directory is
local and ignored by Git.

Environment: macOS, CPython 3.14.7, `cryptography` 51.0.1. The forged files come from a writer that
uses no Aegis code.

## 4. High

<a id="r-01"></a>

### R-01 — One leaked data key forges files for every context

`file-format.md` 587–590, `security.md` 45, 69–72, 215–223. Source: CL-01.

Only the chunks authenticate the context, and their key comes from the data key (DEK). The header does
not bind the context. Anyone with a file's public header and its DEK can write new content for any
context, and the vault opens it. This breaks `security.md` § 2: "compromising one file's DEK compromises
exactly that file". The attacker also needs write access to the storage.

| The attacker has | Result when opened as document B |
| --- | --- |
| The DEK of document A | `b'forged'` |
| A retired master key K1 and one old copy of A, with A already rotated to K2 | `b'forged'`, under K2 alone |
| Permission to unwrap with the KMS, never to wrap | `b'forged'`, with one `unwrap` call |
| Only the local variables of one failed read of A, as an error tracker stores them | `b'forged'`, without a DEK |

**Correction: bind the context in the header.** Add 32 bytes to the immutable core:

```
context_tag = HKDF-SHA256(ikm=DEK, salt=salt, info=b"aegis-context-v1" ‖ context_hash, length=32)
```

The wrapped key already authenticates the core, so it then belongs to one context. The reader checks
the tag before the body. Rotation keeps the core and still needs no context. Without the DEK, the tag
reveals nothing about the context.

A prototype in a disposable copy confirmed it:

| Attack | Today | Header kept | Attacker also rewrites the tag |
| --- | --- | --- | --- |
| Leaked DEK of A, opened as B | opens | `UnsealFailed` | `KeyMismatch` |
| K1 retired, one old copy | opens | `UnsealFailed` | `KeyMismatch` |
| Unwrap permission, source binds `aad` | opens | `UnsealFailed` | `KeyMismatch` |
| Unwrap permission, source **ignores** `aad` | opens | `UnsealFailed` | **still opens** |
| Local variables of a failed read | opens | `UnsealFailed` | not possible without the DEK |

In the prototype, normal use, rotation without the context and caller-held custody still worked. The
cost was 32 bytes per file and about 3 µs for each seal and open.

**What the correction cannot do:**

- Whoever has a file's DEK can still replace the content of that file under its own context. That is the
  limit that § 2 promises.
- An external source that ignores `aad` gets only part of the protection. Binding `custody_aad` is a
  SHOULD in § 3.4 today. It has to become a condition of the guarantee.

This reopens a freeze: ADR-0013 and § 8 freeze the bytes, ADR-0051 rejected a context commitment, and CI
refuses any change to an existing vector file. No published version can seal a file, so no user has one to
migrate. The first format review raised a related point in October (A4).

<a id="r-02"></a>

### R-02 — Rotation replaces a good record with one that never opens

`vault.py` 128–134, `rotate.py` 109–126 and 177–181. Sources: CL-03 and G1, two ways to the same loss.

Aegis writes what a custom `KeySource` returns without checking that it opens. `rotate` then deletes its
journal, which held the only working record. The three bundled key sources are not affected.

| Trigger | Observed |
| --- | --- |
| `wrap()` returns a token with one byte missing, during `rotate` | Opened before. Result `rotated`. Now `KeyMismatch`, also on the next `rotate`. No journal |
| The source changes its key between the read of `key_id` and `wrap()`, during `rotate` | The same |
| The same change during `seal` | 168 bytes sealed without an error, then `KeyMismatch` |
| Damaged `wrap()` during `rewrap` | `rotated`, and the copy never opens. The original survives |

High, because the call destroys a good file and reports success.

**Correction.** Before `rotate` or `rewrap` writes a new external record, unwrap it and compare the DEK.
Read `key_id` again after `wrap()` in every path, `seal` included, and raise if it changed. Settle the
`KeySource` contract now, since 1.0.0 makes it permanent. The extra `unwrap` needs that permission on the
new key, and the documents must say so.

## 5. Medium

<a id="r-03"></a>

### R-03 — A damaged file puts the master key into error reports

`envelope.py` 64–70, `security.md` 249–256. Source: CL-04.

`unwrap_local` receives the raw master key and raises the error itself, so the key is a local variable
in the traceback. One changed bit in the custody record is enough, and any user who can upload a file can
cause it.

| Tool | Complete master key in the report |
| --- | --- |
| `sentry-sdk` 3.1.0, default settings | yes, in `unwrap_local.kek` |
| `sentry-sdk` 2.78.0, default settings | yes, in `unwrap_local.kek` |
| Python `traceback` with `capture_locals=True` | yes |
| Normal Python traceback | no |

Treat it as High where many people can read the error tracker.

**The problem is wider than the report says.** A later measurement, `frames.py` beside the other scripts,
tried 20 failing paths of Aegis. In 18 of them a local variable held a key: a master key, a data key, a
body key or a caller key. A duplicate key at startup is enough.

**Correction.** Raise from a frame that holds no raw key. Add a test that walks the frames of every
failing path and looks for keys. Tell users how to turn off captured variables.

<a id="r-04"></a>

### R-04 — Rotation after a master key leak keeps the attacker's files valid

`security.md` 174 and 215–219, `usage.md` 484–490. Source: CL-02.

Rotation cannot know who made a file. With a leaked K1, a planted file fails with `UnknownKek` once K1 is
retired. If the documented rotation runs first, the same file opens under K2:

```
before rotation: UnknownKek        after rotation: b'attacker'
```

**Correction.** Say that after a suspected leak each file must first be checked against something outside
the storage, such as a hash in the database. Rotate only what matches. Say that every key in `previous`
can also create files. The format change does not remove this, because the attacker holds a real key.

<a id="r-05"></a>

### R-05 — `seal --caller-held` to stdout can delete the only key

`cli/_files.py` 152–154 and 170–174. Source: F1.

The container goes to stdout first and the key file second. If the key file then fails, the cleanup
deletes it, but the container has already left.

| Failure | Observed |
| --- | --- |
| Key volume full, real process and pipe | Exit 6, 98 container bytes delivered, no key file |
| Error after all 32 key bytes were written | Exit 6, 98 bytes delivered, the complete key deleted |

The second case contradicts ADR-0065: "Preserve a complete key if ciphertext may already have been
delivered." Medium and not High, because the command reports the failure and the source usually remains.

**Correction.** Never delete a complete key once stdout has received data. The first case needs a design
choice, such as writing and syncing the key before the container.

<a id="r-06"></a>

### R-06 — A path that ends in `/` replaces a regular file

`vault.py` 276, 315 and 324. Source: G2. `rotate` was named in the report and is confirmed here.

`Path()` drops a final `/` or `/.`. A program that joins a directory and an empty file name can overwrite
an unrelated file.

| Call | Operating system | Aegis |
| --- | --- | --- |
| Replace `t/` | `NotADirectoryError` | `unseal_to_path` replaces `t` |
| Replace `t/.` | `NotADirectoryError` | `unseal_to_path` replaces `t` |
| `rotate("t/")` | — | rotates `t` |

The command line already refuses these paths. Medium and not High, because the caller has to pass a
malformed path.

**Correction.** Check the original spelling before building the `Path`, in both methods.

## 6. Low

<a id="r-07"></a>

**R-07 — `unseal_to_path` can leave plaintext and changes mode and links.** `vault.py` 315–328,
`architecture.md` 465–468. Sources: CL-06, G3. A process killed before the rename leaves a `tmp…` file
with the plaintext, mode `0600`, and nothing removes it. On success, a `0644` file becomes `0600`, and a
symbolic link is replaced while its target keeps the old content. *Correction:* use a recognisable
temporary name, and document the leftover, the mode and the link.

<a id="r-08"></a>

**R-08 — Wrong capacity rules in the texts.** `file-format.md` 524–534, `usage.md` 804–805. Sources: CL-07,
G4. For a file sealed with capacity 200, sources with capacity 60, 199, 201 and 4,078 all open it and all
fail to rotate it with `UsageError`. Only 200 works. The format says "`UsageError` if it cannot fit", and
the FAQ allows a wrap of "up to 4 KiB", but the maximum is 4,078 bytes. *Correction:* state the equal
capacity and the real maximum. Keep the check (ADR-0028, ADR-0035).

<a id="r-09"></a>

**R-09 — Seven statements that the code does not keep.** Sources: CL-10, F3, G5.

| Statement | What was observed |
| --- | --- |
| Keys are kept in `bytearray` and cleared (`architecture.md` 475–478) | The three `bytearray` buffers hold file or context bytes. None is cleared |
| `UnknownKek` says "you have b7c2…" (`usage.md` 360) | "No configured key for file key ID …" |
| A local build never ships untracked files (`pyproject.toml` 52) | `uv build --sdist` shipped an untracked `tests/untracked.key` |
| `repr()` of `Vault` and of readers shows `<redacted 32 bytes>` (`security.md` 249) | `Vault(key=<redacted>)`, and the default object text for readers. No key appears |
| `ConfigurationError` "never happens at runtime" (`usage.md` 354) | Raised during `seal` when a source returns an invalid ID |
| No secret-dependent branching (`security.md` 85–87) | The entropy check in `keys.py` branches on key bytes when a key loads |
| No exception message contains a key (`security.md` 252) | True for Aegis. It cannot promise this for the errors of a custom source |

*Correction:* change each sentence to what the code does.

<a id="r-10"></a>

**R-10 — The size leak is exact.** `security.md` 22 and 65–66. Sources: CL-05, G6. The exact length came
back for 57 of 57 files, from the stored size alone. *Correction:* write "reveals the exact length".

<a id="r-11"></a>

**R-11 — Command messages hide the cause.** `errors.py` 25–29, `cli/__main__.py`. Source: CL-08.

| Command | Message | Missing |
| --- | --- | --- |
| `unseal` without a key | "Generate a new key …", exit 5 | The variable name. A new key cannot open old files |
| `rotate` beside an unusable journal | "Invalid argument", exit 2 | The word "journal" |
| `seal k64 out --key-file k64` | "Invalid argument", exit 2 | That the input is the key file |
| `--context a=1 --context a=2` | "Invalid argument", exit 2 | The repeated name |
| `seal` of a missing file | "I/O failure.", exit 6 | The file and the cause |

*Correction:* print `field` and `reason`, which the errors already carry.

<a id="r-12"></a>

**R-12 — Journal and links, long names.** `rotate.py` 169. Source: CL-09. After an interrupted rotation
through a symbolic link, rotating or opening the real file fails with `KeyMismatch`. Rotating the link
again recovers it. A file name of 242 bytes rotates, and one of 243 fails with `OSError`. *Correction:*
resolve links before choosing the journal's place. Document hard links and the limit.

<a id="r-13"></a>

**R-13 — Gaps in the format text.** `file-format.md`. Sources: CL-11 and section 5 of the GPT report.
Missing or wrong:

- the length of the master key in § 3.3;
- which custody mismatch gives which error: a local file gave `UsageError` in a caller-held vault and
  `UnknownKek` in an external one;
- the error for a source that returns a DEK of the wrong length (`KeyMismatch`);
- line 467, which says that step 3 runs before any byte is read, although it needs the custody byte;
- a warning about Unicode: "é" as one or two code points gives different contexts, and the file does not
  open (`UnsealFailed`);
- references for HKDF, AES-GCM and SHA-256;
- the name and bytes of the journal, which later versions must still read;
- the field `caller_key_hex` of the vectors.

*Correction:* add each one. The format change needs this document edited anyway.

<a id="r-14"></a>

**R-14 — Wrong decoders pass every vector.** `tests/vectors/v1.json`. Source: CL-12. The longest reference
file has two chunks.

| Counter in the nonce | Vectors | Real file, 3 chunks | Real file, 300 chunks |
| --- | --- | --- | --- |
| correct | 18/18, 26/26 | opens | opens |
| `min(counter, 1)` | 18/18, 26/26 | refused | refused |
| `counter % 256` | 18/18, 26/26 | opens | refused |

No negative vector expects `UnknownKek`, and the report adds a damaged local wrap and a wrong context.
*Correction:* cover these in the new vectors, with one case of at least 257 chunks.

<a id="r-15"></a>

**R-15 — Two planted defects that no test catches.** `vault.py` 326–328, `readers.py` 200–201. Source:
CL-13. Each defect was planted alone, and all 1504 tests passed both times. The code today is right.

| Defect | Effect |
| --- | --- |
| Temporary file removed only after `Exception` | Ctrl-C leaves the plaintext file |
| No length check after a read | A source that shrinks gives `UnsealFailed` instead of `TruncatedFile` |

*Correction:* one test for each.

<a id="r-16"></a>

**R-16 — Relative `seek` before the start.** `readers.py` 245–248. Source: G8. Without the lower bound,
`seek(-1, 1)` returns −1 instead of 0, and all 1504 tests still pass. The code today is right.
*Correction:* cover both relative modes across zero.

<a id="r-17"></a>

**R-17 — The release does not check for `main` or a green CI.** `release.yml`. Source: CL-14. Confirmed by
reading: the workflow never looks at the branch or at `ci-ok`. The settings on GitHub reduce the risk.
Only repository administrators can create `v*` tags, and the maintainer must approve the `pypi` step.
`pyproject.toml` also still says "1 - Planning". *Correction:* fail unless the commit is on `main` with a
passed `ci-ok`, and update the classifier.

<a id="r-18"></a>

**R-18 — Who the reviewers were.** `README.md` 21, `security.md` 130 and 292, `roadmap.md` 28. Source:
CL-15. The README calls Kaio Vinícios "the sole human reviewer" without saying that this is also the
author. Two documents credit the draft review to "an independent agent" without saying AI. *Correction:*
say both. The maintainer confirmed on 2026-12-27 that the agent was an AI.

<a id="r-19"></a>

**R-19 — `fsync` on macOS.** `rotate.py` 62, 74 and 80, `usage.md` 446–448. Source: CL-16. Not
demonstrated, because it needs a power cut. The macOS manual says that data may be lost or reordered after
`fsync` and points to `F_FULLFSYNC`, which Aegis never uses. On this Mac the median was 0.05 ms for
`fsync` and 3.9 ms for `F_FULLFSYNC`, so the two do different work. *Correction:* use `F_FULLFSYNC` where
it exists, or limit the promise about power cuts.

<a id="r-20"></a>

**R-20 — Docstring of `unseal`.** `vault.py` 231–232. Source: F2. A cut file raises `TruncatedFile`, which
the docstring never names. *Correction:* name it.

<a id="r-21"></a>

**R-21 — The documented re-seal fails strict typing.** `vault.py` 156, `security.md` 220–223. Source: G7.
`mypy --strict` rejects `new.seal(old.unsealed(…), …)`: `"UnsealedReader"; expected "BinaryIO"`. It works
at runtime. *Correction:* accept a small protocol with the operations that Aegis uses.

<a id="r-22"></a>

**R-22 — `aegis` without the `cli` extra.** `pyproject.toml` 28–29 and 37–38. Source: G9. Exit 1 and a
traceback that ends in `No module named 'click'`. Exit 1 normally means a failed authentication.
*Correction:* print how to install the extra, with another exit code.

<a id="r-23"></a>

**R-23 — The M2 record.** `m2-implementation-review.md` 30–32. Source: G10. It ends with "public review
before 1.0 remains required", which ADR-0073 replaced. *Correction:* keep the sentence and add a dated
pointer.

## 7. Also raised, not counted as findings

- **A damaged journal is deleted.** Grok asked about it, and the check confirms it. With a half-written
  record on disk, a journal whose checksum fails is removed, although it was the only backup. `rotate`
  then fails with `KeyMismatch`. This takes two separate faults. Keeping the file would cost nothing.
- **What 1.0.0 makes permanent.** The reviewers suggest settling these now: whether users may build
  readers directly, keyword-only result classes, which `reason` and `field` values are stable, and whether
  scripts may parse the report lines.

## 8. Limits of this check

- Everything ran on one Mac. Linux, Windows, other Python versions, a real KMS and a real power cut were
  not tried.
- The checks confirm the findings of the three reports. They were not a fourth search for new ones.
- The prototype of R-01 was a trial and was thrown away. The real change needs its own specification,
  tests, vectors and review.
- The decoder that the vector check uses was written for the earlier review of the format.

## 9. What comes next

1. The specification of the corrections, with the format change first, for the maintainer's approval.
2. One plan per slice. The format and the crypto modules get their own.
3. A new review of the changed parts. The present reviews do not cover the new bytes.
4. The maintainer's own review and a written answer to each finding, as ADR-0073 requires.
