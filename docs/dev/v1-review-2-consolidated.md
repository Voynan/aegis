# Aegis v1 second review, consolidated

**Every finding here is corrected or answered.** The [public record](m8-public-review.md#answers) has each answer.
What follows is the text of the day of the review, about commit `1719581`.

**The format can stay as it is. Correct the list below before 1.0.0.** The three AI reviews of
`1719581` hold 27 findings, 24 without the repeats. Three more points come from outside the finding
lists. Total: 0 Critical, 0 High, 3 Medium, 24 Low. None changes the bytes of format version 2.

**This file stayed out of Git until the findings were fixed**, because S-01 and S-06 describe how a key could
reach a third party. It was published on 2026-12-30.

## 1. The reviews

| Reviewer | Effort | Format | Release | Medium | Low |
| --- | --- | --- | --- | ---: | ---: |
| [Claude Opus 5.6](v1-review-2-claude.md) | max | publish | publish after fixes | 2 | 11 |
| [GPT 6.3 Astra](v1-review-2-gpt.md) | xhigh | publish after fixes to the text | do not publish | 4 | 7 |
| [Grok 4.7](v1-review-2-grok.md) | xhigh, its highest | publish | publish | 0 | 3 |

- **These are AI reviews, not an audit.** Claude helped to write the code, reviewed it, and
  consolidated this file. The grades below are Claude's proposal. The maintainer decides them.
- **The bytes held.** Each reviewer wrote a decoder from the format text. All three matched the 18 cases,
  the long case and the 35 rejections.
- **The GPT review is partial.** OpenAI's filter stopped it twice. It ran after the maintainer added a
  statement of purpose and authorisation to the start message. The model still declined the required
  attacks, and its report says not to count it as a complete review under ADR-0073. Grok and Claude did
  all the attacks.
- **Every finding was checked again on 2026-12-30.** The scripts are in
  `build/m8-evidence/second-review/`, and `before.txt` holds their output. Findings about a text were checked by
  reading. For S-12, 7 of the 23 uncaught changes were repeated with the whole suite.

## 2. All findings

C is Claude, F is GPT, L is Grok. "Was" gives the reviewer's grade where it differs from this one.

| ID | Grade | Finding | Source | Changes |
| --- | --- | --- | --- | --- |
| S-01 | **Medium** | Keys reach Rollbar, Elastic APM and Raygun | C-01 | code, text |
| S-02 | **Medium** | `seal` reports success for a file that nobody can open | C-02 | code, contract |
| S-03 | **Medium** | The steps after a key leak contradict each other | F2 | text |
| S-04 | Low | A source with `seekable = False` as a value fails after the header | F1 (was Medium) | code |
| S-05 | Low | A usage error can come after data was read and written | F4 (was Medium) | text |
| S-06 | Low | A key inside a list, tuple or dict is still shown | C-08 | code |
| S-07 | Low | A power cut can undo a rotation that reported success | C-05 | code |
| S-08 | Low | New master keys and sealed containers are not synced | C-11 | code, text |
| S-09 | Low | Rotation is silent about `*.aegis-rotate` files, and can delete one that is not a journal | C-12 | code, contract |
| S-10 | Low | `aegis inspect` is silent when both outputs share one file | C-06 | code |
| S-11 | Low | `aegis inspect` does not name the output that failed | F8 | code |
| S-12 | Low | 23 changes that break a documented rule and no test catches | C-09, F3 (was Medium), F7 | tests |
| S-13 | Low | The vectors skip the limits of the external record and some context values | C-10 | vectors |
| S-14 | Low | The startup check passes a source that ignores the key ID | C-03 | text |
| S-15 | Low | The AWS KMS sketch lets `IncorrectKeyException` through | C-04, F5 | text |
| S-16 | Low | The README and security.md do not say that Claude helped to write the code | C-07 | text |
| S-17 | Low | The index says that the current format is frozen | F9 | text |
| S-18 | Low | "96 bits, as AES-GCM requires" is wrong | F10 | text |
| S-19 | Low | `read_exactly(65552)` does not say that it can return less at the end | L2 | text |
| S-20 | Low | § 3.6 does not say that moving an existing file also needs its data key | L3 | text |
| S-21 | Low | architecture.md § 5.3 leaves out the context-tag check | L1 | text |
| S-22 | Low | `read()` without a size stands beside a claim of constant memory | F6 | text |
| S-23 | Low | "Fernet has no rotation story" is wrong | F11 | text |
| S-24 | Low | Three small errors in the texts | C-13 | text |
| S-25 | Low | Exit code 1 means both "damaged file" and "the program crashed" | Claude § 7 | contract |
| S-26 | Low | Nothing stops a release whose vectors were not frozen | Claude § 7 | workflow |
| S-27 | Low | Two tests fail when the terminal forces colours | found while preparing the round | tests |

## 3. Decisions for the maintainer

| # | Question | Proposal | Why now |
| --- | --- | --- | --- |
| D-1 | S-02: does `seal` check the record of an external key source? | Yes by default, with an explicit way to switch it off for a service that may not unwrap | A stricter default after 1.0.0 breaks callers |
| D-2 | S-25: which exit code does a damaged file get? | A new code, 7. Aegis stops using 1 | ADR-0079 freezes the codes |
| D-3 | Does the partial GPT review count for ADR-0073? | Yes, with its limits written in the public review record | The release waits for three reviews |

S-09 also changes frozen lines (a refused name and a new counter in the summary), so it is free only before 1.0.0.

## 4. The findings

### S-01

**Keys reach Rollbar, Elastic APM and Raygun.** `security.md` § 7 and `usage.md` § 6 say that "Sentry and
similar tools" show Aegis's keys as `<redacted>`. `Secret` is a subclass of `bytes` that hides only its `repr()` and
`str()`. Rollbar writes the bytes as base64, and Elastic APM decodes them as text. Raygun shows a key passed as a
name or a path. One damaged file is enough to send the master key to Rollbar with its default settings.

*Checked:* the 56 failing calls of `test_frame_secrets.py` through the real SDKs, with the network blocked. Rollbar
1.5.0 shows a key in 44 (the reviewer had 45, and the count varies with the random keys), Elastic APM 6.26.3 in 9, Sentry 3.1.0
in 0. The Raygun run passed its time limit here, so its 4 are the reviewer's number.

*Correction:* keep a key in an object that is neither `bytes` nor text, and take the bytes out only in the call to
`cryptography`. `opaque.py` shows that such an object stays hidden in all three trackers. The test must look for the key in the value
and not in its `repr()`. The texts name only the trackers that were tested. This touches `envelope.py`, so it gets a plan of its own.

### S-02

**`seal` reports success for a file that nobody can open.** With an external key source, `seal`, `sealed` and
`seal_bytes` store what `wrap()` returned without opening it. If the answer is wrong, the caller gets a normal receipt and the
content is lost. ADR-0076 gave `rotate` and `rewrap` this check and left `seal` out, because a service may lack the
permission to unwrap and "the source of the data still exists". After an upload it does not.

*Checked:* receipt returned, then `KeyMismatch` on opening.

*Correction (D-1):* open the new record and check the commitment before the first byte is written. The price is one more
call to the key service for each file with external custody. Local and caller-held custody do not change.

### S-03

**The steps after a key leak contradict each other.** `security.md` § 5.2 step 2 says that the comparison "must be a hash
of the sealed file". Step 3 tells whoever has only a hash of the plaintext to seal again. `usage.md` § 8 gives the
first rule only. Someone in an incident cannot tell which step applies.

*Checked:* by reading both texts.

*Correction:* one table in both guides, by the evidence at hand. A matching hash of the sealed file: seal again, or rotate if the
file was never copied. A matching hash of the plaintext only: seal again, never rotate. No match or no hash: set aside.

### S-04

**A source with `seekable = False` as a value fails after the header.** ADR-0079 promises that a source needs only
`read`. `inspect` and `unsealed` call `seekable` if the attribute exists. A plain value raises `TypeError` after 171 bytes were
read. `unseal` works.

*Checked:* `TypeError: 'bool' object is not callable` in both calls. *Grade:* it needs an unusual adapter, and nothing is lost.

*Correction:* one shared probe that treats an attribute that cannot be called as "not seekable".

### S-05

**A usage error can come after data was read and written.** `architecture.md` § 9 says that `UsageError` comes "before the
first byte of a stream is read". A destination that stops accepting data raises `UsageError(dst, invalid_write)` later.

*Checked:* raised after 3 input bytes and 171 output bytes. *Grade:* the code is right and the text is wrong.

*Correction:* limit the promise to the checks that run first, and say that a stream error can leave partial output.

### S-06

**A key inside a list, tuple or dict is still shown.** `Vault(key=[raw])` and `BytesKey.from_sources(ring, previous=raw)`
fail with the key in a variable of Aegis, against ADR-0075. Sentry records it too.

*Checked:* both calls. *Correction:* accept only the known kinds of source and replace everything else by an empty
value. Refuse a `previous` that is itself bytes or text. Same plan as S-01.

### S-07

**A power cut can undo a rotation that reported success.** `rotate` deletes the journal and does not sync the directory after
that. If the journal comes back, a later `rotate` with only the old key restores the old record.

*Checked:* with the journal put back by hand. *Correction:* sync the directory after the deletion, in the three places.

### S-08

**New master keys and sealed containers are not synced.** `aegis keygen` and the container of `aegis seal` skip the sync that
`unseal`, `rotate` and the caller's key file get. After a power cut within seconds, files can need a key that never
reached the disk.

*Checked:* by reading. The only two sync calls of `aegis seal` cover the key file. *Correction:* sync standard output in `keygen` when it is a
regular file, sync a finished named container and its directory, sync the key files before `rotate` changes the first
file, and advise a second copy of a new key.

### S-09

**Rotation is silent about `*.aegis-rotate` files.** A recursive run skips them without a line or a count, also when a
container has such a name. A file of at most 4,146 bytes beside its target is deleted as a damaged journal,
whatever it holds.

*Checked:* two containers left out of the summary with exit 0. One of them was deleted. *Correction:* `aegis seal`
refuses such a name. A damaged journal is deleted only if it can be one. The summary counts what was skipped.

### S-10

**`aegis inspect FILE > log 2>&1` exits 2 and writes nothing.** The rule that protects a container on standard output is
applied to a text for people.

*Checked:* exit 2 and 0 bytes. *Correction:* `inspect` checks only that its input is not one of its outputs.

### S-11

**`aegis inspect` does not name the output that failed.** With a closed pipe it says "I/O failure, Broken pipe", and
`seal` says "standard output: I/O failure, Broken pipe".

*Checked:* both commands. *Correction:* write the report inside the same scope as the other commands.

### S-12

**23 changes that break a documented rule and no test catches.** 21 come from Claude's run of 491 small changes to `vault.py`, `keys.py`,
`readers.py`, `rotate.py` and `disk.py`, which the project's mutation run leaves out. Two come from GPT: `data` of
`seal_bytes` becomes positional-only, and `seek` converts the offset with `int`.

*Checked:* seven with the whole suite, each time 2,070 passed: the key file read of 46 bytes, both limits of the capacity,
the largest torn record, one limit of the weak-key rule, and the two of GPT. *Grade:* the code is right today.

*Correction:* one test for each, proved by planting the change. Check the names and kinds of the parameters of every public
method. Add the five modules to the mutation run.

### S-13

**The vectors skip the limits of the external record and some context values.** All external cases use capacity 40. No
context holds `False`, an empty key or value, or the limits of the integers.

*Checked:* `{40}` and two contexts. *Correction:* add three cases of a few bytes before the freeze. The 18 cases that
were reviewed stay byte for byte the same, and the new ones are checked with the three independent decoders.

### S-14

**The startup check passes a source that ignores the key ID.** `check_source` in `usage.md` § 5.2 uses one ID only. A source that
ignores it later reports `rotated` for a record under the old key.

*Checked:* check passed, then the file was lost with the old key. *Correction:* a third step: another ID must be refused.

### S-15

**The AWS KMS sketch lets `IncorrectKeyException` through.** `architecture.md` § 6 translates only
`InvalidCiphertextException`.

*Checked:* with stand-in clients, not with AWS. *Correction:* translate both, and say in `usage.md` § 5.2 that a wrong key must become `KeyMismatch`.

### S-16

**The README and security.md do not say that Claude helped to write the code.** ADR-0073 says it. 25 of the 44 commits that
touch `src/` name Claude.

*Correction:* one sentence in the README status and in `security.md` § 10, with the remark that AI models can share blind spots.

### S-17 to S-24, texts

| ID | Place | Correction |
| --- | --- | --- |
| S-17 | `docs/README.md` 92–93 | Say that version 1 was frozen and never released, and link the status of version 2 |
| S-18 | `docs/file-format.md` § 4.2 | Suite `0x01` fixes 96 bits. AES-GCM recommends that length and does not require it |
| S-19 | `docs/file-format.md` § 6.2 | The read returns at most 65,552 bytes and stops early only at the end of the input |
| S-20 | `docs/file-format.md` § 3.6 | Moving an existing file to another context also needs its data key |
| S-21 | `docs/architecture.md` § 5.3 | `unsealed()` runs § 5.2 up to and including the context-tag check |
| S-22 | `docs/usage.md` 72–78, `docs/architecture.md` § 7 | `read()` without a size returns the whole rest. The constant memory needs reads with a size |
| S-23 | `docs/usage.md` 910 | `MultiFernet.rotate` exists. It encrypts the whole token again |
| S-24 | `src/aegis/stream.py` 1, `docs/architecture.md` 392–394, 408–409 | "v1" becomes "v2". Four derivations, and one more for a local wrap. Each worker process builds its own vault |

### S-25

**Exit code 1 means both "damaged file" and "the program crashed".** Python exits 1 for every uncaught error. A script that
moves files away on 1 would move good ones.

*Checked:* a broken `cryptography` package and a damaged file both exit 1. ADR-0060 rejected 1 for storage errors for this reason.
*Correction (D-2):* `UnsealFailed` and its subclasses exit 7.

### S-26

**Nothing stops a release whose vectors were not frozen.** The step is done by hand. *Correction:* with the freeze, the release fails
unless `tests/vectors/v2.json` exists and `tests/candidate/` does not.

### S-27

**Two tests fail when the terminal forces colours.** `test_package.py` compares the output of mypy, and `FORCE_COLOR` adds
colour codes. *Correction:* the test starts mypy without those variables.
