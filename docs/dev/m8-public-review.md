# M8 final review

**The maintainer finished the last review on 2026-12-31.** Three AI reviews and the maintainer's own replace the public
review that this file first planned ([ADR-0073](../decisions.md#adr-0073-release-10-on-three-ai-reviews-and-the-maintainers-own)).
No invitation was sent. One outside comment covers an earlier `stream.py`
([partial feedback](#partial-feedback)).

| Reviewer | Tool | Effort | Status | Format | Release |
| --- | --- | --- | --- | --- | --- |
| Claude Opus 5.6 | Claude Code | max | [report](v1-review-claude.md) of 2026-12-27 | publish after fixes | publish after fixes |
| GPT 6.3 Astra | Codex | high, by token limit | [report](v1-review-gpt.md) of 2026-12-27 | publish after clarifying the text | do not publish |
| Grok 4.7 | Grok | not recorded | [report](v1-review-grok.md) of 2026-12-27 | publish | publish after fixes |
| Kaio Vinícios, maintainer | — | — | [complete](#the-maintainers-review), 2026-12-31 | publish | publish |

Each model got the [same prompt](v1-review-prompt.md) and no access to the other reports. The
GPT report could not confirm its own model name or effort, so both come from the maintainer. All
23 findings are [answered](#answers), and the [consolidated report](v1-review-consolidated.md) shows how
each one was checked.

**The reports were published on 2026-12-30, after every correction was on `main`.** They describe the
commit that each one names, not the current code. The six reports of the reviewers are as received, except for
one path of a temporary folder. The two consolidated ones got a note at the top.

## Scope

The snapshot is [`ac511a1e7107a7ff7a2930dc85ecf61c0e183ee4`](https://github.com/Voynan/aegis/commit/ac511a1e7107a7ff7a2930dc85ecf61c0e183ee4),
the tip of `main` on 2026-12-27. The three files match the Git objects below.

| Artifact | Git blob |
| --- | --- |
| [Stream](https://github.com/Voynan/aegis/blob/ac511a1e7107a7ff7a2930dc85ecf61c0e183ee4/src/aegis/stream.py) | `c39f024e336721d68b75f230cd7aa05e856b86fa` |
| [Envelope](https://github.com/Voynan/aegis/blob/ac511a1e7107a7ff7a2930dc85ecf61c0e183ee4/src/aegis/envelope.py) | `43b0f8425f215f225789801dc75f93cddb6c1813` |
| [File format](https://github.com/Voynan/aegis/blob/ac511a1e7107a7ff7a2930dc85ecf61c0e183ee4/docs/file-format.md) | `c12c3b6fd7e439f9674f854cf975b9f08d2e2b20` |

It replaces `ac8e65d8be8f82c17e6fd2fde2092880794664d5`. Since then:

- `stream.py` reads one block ahead
  ([ADR-0070](../decisions.md#adr-0070-read-one-block-ahead)) and handles each block with
  less work ([ADR-0072](../decisions.md#adr-0072-make-each-block-cheaper-without-moving-a-check)).
- `file-format.md` changed in two places, § 6.1 on reading ahead and § 7.1 on memory.
  Neither changes the v1 bytes, and the frozen vectors are the same.
- `envelope.py` did not change.

The [M2 implementation review](m2-implementation-review.md) covers this `envelope.py`, but an
earlier `stream.py` and `file-format.md`.
The earlier [draft format feedback](../decisions.md#adr-0044-defer-further-public-format-review-requests),
M2 approval and [M4 vector review](m4-vector-review.md) have their own scope.
The [final review](../security.md#41-the-accepted-risk) is a release requirement. The project has had [no independent audit](../security.md#10-audit-status).

## Partial feedback

| Source | What was read | Finding | Format impact | Status |
| --- | --- | --- | --- | --- |
| [Pull request 39](https://github.com/Voynan/aegis/pull/39), account `cschanhniem`, 2026-12-26 | The diff, and `stream.py` at blob `7be5907e`, without running it | ADR-0070 did not say that sealing also waits for the next block | None | Confirmed on a pipe and documented before the merge ([reply](https://github.com/Voynan/aegis/pull/39#issuecomment-8107301522)) |

This comment does not cover the whole scope. It does not report reading `envelope.py` or the
whole of `file-format.md`, and `stream.py` changed again with ADR-0072.

## Second round

**Reports received on 2026-12-30.** The first round led to format version 2 and to the decisions in
[ADR-0074](../decisions.md#adr-0074-bind-each-file-to-its-context-in-the-header) to
[ADR-0079](../decisions.md#adr-0079-settle-the-public-contract-of-10). Three AI reviews of the corrected code
come before the version 2 vectors are frozen. Each model gets the [second prompt](v1-review-2-prompt.md)
and no report of either round.

| Reviewer | Tool | Effort | Status | Format | Release |
| --- | --- | --- | --- | --- | --- |
| Claude Opus 5.6 | Claude Code | max | [complete](v1-review-2-claude.md), 2026-12-30 | publish | publish after fixes |
| GPT 6.3 Astra | Codex 0.180.0 | xhigh | [**partial**](v1-review-2-gpt.md), 2026-12-30 | publish after fixes to the text | **do not publish** |
| Grok 4.7 | Grok Build 2.0.21 | xhigh, its highest | [complete](v1-review-2-grok.md), 2026-12-30 | publish | publish |
| Kaio Vinícios, maintainer | — | — | [complete](#the-maintainers-review), 2026-12-31 | publish | publish |

The [consolidated report](v1-review-2-consolidated.md) joins the findings. The verdicts are about the commit
below, before the [corrections](#answers). No external model has read the
corrected code.

**The three decoders agree.** Each model wrote a decoder from the text of the format alone. All three
matched the 18 cases, the long case and the 35 rejections. No finding changes the bytes of version 2.

**The GPT review is partial.** The filter of OpenAI stopped it twice. It ran after the maintainer added a
statement of purpose and authorisation to the start message. The model still declined the attacks that the
prompt asks for. Its report says: "Do not count it as a complete adversarial sign-off under ADR-0073." The
maintainer counts it with this limit
([ADR-0085](../decisions.md#adr-0085-count-the-partial-second-review-by-gpt)). Claude and Grok did every attack.

After the review the generator of the vectors got three more cases, for the limits of an external record
and of the context values. The other content is the same byte for byte. The three decoders read the new
cases as well.

The snapshot is [`1719581690a274d97a30f4e41d60d41f236bea41`](https://github.com/Voynan/aegis/commit/1719581690a274d97a30f4e41d60d41f236bea41).

| Artifact | Git blob |
| --- | --- |
| [Stream](https://github.com/Voynan/aegis/blob/1719581690a274d97a30f4e41d60d41f236bea41/src/aegis/stream.py) | `c39f024e336721d68b75f230cd7aa05e856b86fa` |
| [Envelope](https://github.com/Voynan/aegis/blob/1719581690a274d97a30f4e41d60d41f236bea41/src/aegis/envelope.py) | `f203e9eb29bad36442b87092fa204ea3c626ba3b` |
| [File format](https://github.com/Voynan/aegis/blob/1719581690a274d97a30f4e41d60d41f236bea41/docs/file-format.md) | `a1e611b1f194575a688f144e18be4009725aed83` |
| [Candidate vectors](https://github.com/Voynan/aegis/blob/1719581690a274d97a30f4e41d60d41f236bea41/tests/candidate/generate_v2.py) | `ee55e37bf5b6c4892a929b03a47a4d5c407134b5` |

`stream.py` is the same file as in the first round. At that commit the vectors were a
candidate. They were [frozen](m8-vector-review.md) later. After this snapshot, `stream.py` and `envelope.py` changed only in how they hold a key
([ADR-0080](../decisions.md#adr-0080-keep-keys-in-objects-that-hold-no-readable-bytes)).

## Third round

**No model from outside had read the corrections of the second round**, so the maintainer asked for one more review
before the end of M8. It read commit [`be8f9ea`](https://github.com/Voynan/aegis/commit/be8f9ea8df00d53437b2e90529dafad96cb27aa7),
with the frozen vectors and every correction.

| Reviewer | Tool | Effort | Status | Format | Release |
| --- | --- | --- | --- | --- | --- |
| Grok 4.7 | Grok Build 2.0.21 | xhigh, its highest | [complete](v1-review-3-grok.md), 2026-12-31 | publish | publish after fixes |

- It got its [own prompt](v1-review-3-prompt.md), worked on an isolated copy and wrote down its findings before it
  read this record. The report names its tool as Cursor and gives no effort. Both values above come from the start command.
- Its decoder opened the 21 cases and the long file, and refused the 60 other inputs with the right error.
- It planted 12 defects in corrected lines. The tests catch all 12, one of them only with the tree under test installed.
- It checked the answers S-01 to S-27. 24 hold. S-01 and S-09 held in part because of the two texts below, and it did
  not repeat all of S-12.
- It found [five points](#answers), two Medium and three Low. All five are about texts and all are corrected. None
  changes the format or the code.

After this snapshot, `stream.py` and `envelope.py` did not change. `file-format.md` changed in two explanations, in
§ 3.6 and § 6.4.

## Answers

The three rounds hold 55 findings without the repeats: none is Critical, two are High, nine Medium and 44
Low. Claude, which also helped to write the code, proposed the grades of the first two rounds. The maintainer accepted them
on 2026-12-31, knowing that eight are lower than the grade of one reviewer. The consolidated reports show both. The
grades of the third round are the reviewer's.

**First round**

| ID | Grade | Finding | Answer |
| --- | --- | --- | --- |
| R-01 | High | One leaked data key forges files for every context | The header now holds a context tag, in format version 2. [ADR-0074](../decisions.md#adr-0074-bind-each-file-to-its-context-in-the-header), [#43](https://github.com/Voynan/aegis/pull/43) |
| R-02 | High | Rotation replaces a good record with one that never opens | Rotation opens the new record first. [ADR-0076](../decisions.md#adr-0076-check-a-new-wrap-before-it-replaces-the-old-one), [#45](https://github.com/Voynan/aegis/pull/45) |
| R-03 | Medium | A damaged file puts the master key into error reports | Keys are redacted in every frame, and later held in opaque objects. [ADR-0075](../decisions.md#adr-0075-redact-keys-in-every-frame), [ADR-0080](../decisions.md#adr-0080-keep-keys-in-objects-that-hold-no-readable-bytes), [#44](https://github.com/Voynan/aegis/pull/44), [#52](https://github.com/Voynan/aegis/pull/52) |
| R-04 | Medium | Rotation after a master key leak keeps the attacker's files valid | [security.md § 5.2](../security.md#52-what-rotation-does-and-does-not-do) gives a safe order. [#47](https://github.com/Voynan/aegis/pull/47) |
| R-05 | Medium | `seal --caller-held` to standard output can deliver the file and delete its only key | The key is saved before the container leaves. [ADR-0078](../decisions.md#adr-0078-save-the-callers-key-before-the-container), [#46](https://github.com/Voynan/aegis/pull/46) |
| R-06 | Medium | A path that ends in `/` replaces a regular file | Such a path is refused before reading. [#45](https://github.com/Voynan/aegis/pull/45) |
| R-07 | Low | `unseal_to_path` can leave plaintext behind and changes mode and links | An interrupt removes the temporary file. The texts state the rest. [#45](https://github.com/Voynan/aegis/pull/45) |
| R-08 | Low | Wrong capacity rules for external keys | Texts corrected. [#45](https://github.com/Voynan/aegis/pull/45) |
| R-09 | Low | Seven statements that the code does not keep | Texts corrected. [#47](https://github.com/Voynan/aegis/pull/47) |
| R-10 | Low | The stored size reveals the exact length | Texts corrected. [#47](https://github.com/Voynan/aegis/pull/47) |
| R-11 | Low | Command messages hide the cause | Each message names the cause and the option or path. [#46](https://github.com/Voynan/aegis/pull/46) |
| R-12 | Low | The journal is not found through a link, and long names cannot rotate | The journal is beside the real file. The limit is documented. [ADR-0077](../decisions.md#adr-0077-keep-recovery-evidence-and-sync-to-the-medium), [#45](https://github.com/Voynan/aegis/pull/45) |
| R-13 | Low | Gaps in the format text | Filled in the text of version 2. [#43](https://github.com/Voynan/aegis/pull/43) |
| R-14 | Low | Wrong decoders pass every reference vector | New cases, among them one of 300 chunks. [#43](https://github.com/Voynan/aegis/pull/43) |
| R-15, R-16 | Low | Three planted defects that no test catches | One test for each. [#47](https://github.com/Voynan/aegis/pull/47) |
| R-17 | Low | The release does not check for `main` or a green CI | It does now. [#47](https://github.com/Voynan/aegis/pull/47) |
| R-18, R-23 | Low | Unclear or old statements about the reviews | Texts corrected. [#47](https://github.com/Voynan/aegis/pull/47) |
| R-19 | Low | On macOS, `fsync` alone may not survive a power cut | Aegis uses `F_FULLFSYNC` there. [ADR-0077](../decisions.md#adr-0077-keep-recovery-evidence-and-sync-to-the-medium), [#45](https://github.com/Voynan/aegis/pull/45) |
| R-20 | Low | The docstring of `unseal` does not name `TruncatedFile` | Corrected. [#46](https://github.com/Voynan/aegis/pull/46) |
| R-21 | Low | The documented re-seal fails strict type checking | Every method takes any object with `read` or `write`. [ADR-0079](../decisions.md#adr-0079-settle-the-public-contract-of-10), [#46](https://github.com/Voynan/aegis/pull/46) |
| R-22 | Low | Without the `cli` extra, `aegis` prints a traceback | It says how to install the extra. [#46](https://github.com/Voynan/aegis/pull/46) |

**Second round**

| ID | Grade | Finding | Answer |
| --- | --- | --- | --- |
| S-01 | Medium | Keys reach Rollbar, Elastic APM and Raygun | Keys are objects without readable bytes. [ADR-0080](../decisions.md#adr-0080-keep-keys-in-objects-that-hold-no-readable-bytes), [#52](https://github.com/Voynan/aegis/pull/52) |
| S-02 | Medium | `seal` reports success for a file that nobody can open | `seal` opens an external record before it writes. [ADR-0081](../decisions.md#adr-0081-open-the-wrapped-key-before-sealing), [#53](https://github.com/Voynan/aegis/pull/53) |
| S-03 | Medium | The steps after a key leak contradict each other | One table by the evidence at hand, in both guides. [#53](https://github.com/Voynan/aegis/pull/53) |
| S-04 | Low | A source with `seekable = False` as a value fails after the header | It counts as a pipe. [#53](https://github.com/Voynan/aegis/pull/53) |
| S-05 | Low | A usage error can come after data was read and written | Text corrected. [#53](https://github.com/Voynan/aegis/pull/53) |
| S-06 | Low | A key inside a list, a tuple or a dictionary is still shown | Dropped before the check that refuses it. [ADR-0080](../decisions.md#adr-0080-keep-keys-in-objects-that-hold-no-readable-bytes), [#52](https://github.com/Voynan/aegis/pull/52) |
| S-07 | Low | A power cut can undo a rotation that reported success | The directory is synced after the journal is deleted. [ADR-0083](../decisions.md#adr-0083-sync-every-file-that-the-command-creates), [#53](https://github.com/Voynan/aegis/pull/53) |
| S-08 | Low | New master keys and sealed containers are not synced | The command syncs them. [ADR-0083](../decisions.md#adr-0083-sync-every-file-that-the-command-creates), [#53](https://github.com/Voynan/aegis/pull/53) |
| S-09 | Low | Rotation is silent about `*.aegis-rotate` files, and can delete one that is not a journal | It counts them, and deletes only journals. [ADR-0082](../decisions.md#adr-0082-delete-only-journals-and-report-reserved-names), [#53](https://github.com/Voynan/aegis/pull/53) |
| S-10, S-11 | Low | `aegis inspect` is silent when both outputs share one file, and does not name a failed output | One log can take both, and the message names the output. [#53](https://github.com/Voynan/aegis/pull/53) |
| S-12 | Low | 23 changes that break a documented rule and no test catches | One test for each. The nightly mutation run covers five more modules. [#53](https://github.com/Voynan/aegis/pull/53) |
| S-13 | Low | The vectors skip the limits of the external record and some context values | Three more cases. The reviewed ones did not change. [#53](https://github.com/Voynan/aegis/pull/53) |
| S-14, S-15 | Low | The startup check and the AWS sketch miss a wrong key | Both examples corrected and run. [#53](https://github.com/Voynan/aegis/pull/53) |
| S-16 | Low | The README and security.md do not say that Claude helped to write the code | They do now. [#53](https://github.com/Voynan/aegis/pull/53) |
| S-17 to S-24 | Low | Errors in the texts | Texts corrected. [#53](https://github.com/Voynan/aegis/pull/53) |
| S-25 | Low | Exit code 1 means both "damaged file" and "the program crashed" | A damaged file gives 7. [ADR-0084](../decisions.md#adr-0084-give-damaged-files-an-exit-code-of-their-own), [#53](https://github.com/Voynan/aegis/pull/53) |
| S-26 | Low | Nothing stops a release whose vectors were not frozen | The release checks it. [#53](https://github.com/Voynan/aegis/pull/53) |
| S-27 | Low | Two tests fail when the terminal forces colours | The tests ignore that setting. [#53](https://github.com/Voynan/aegis/pull/53) |

**Third round**

| ID | Grade | Finding | Answer |
| --- | --- | --- | --- |
| T-01 | Medium | The guides do not say exactly which `*.aegis-rotate` files rotation deletes | usage.md § 8 and file-format.md § 6.4 give the rule of the code |
| T-02 | Medium | The guides say that error trackers cannot read the keys, but a tool that opens closures can | security.md § 7 and usage.md § 6 name the limit of [ADR-0080](../decisions.md#adr-0080-keep-keys-in-objects-that-hold-no-readable-bytes) |
| T-03 | Low | A failed command holds a key in its variables | security.md § 7 says so. The command catches its own errors |
| T-04 | Low | The diagram of `seal` leaves out the check of an external record | Added to architecture.md § 5.1 |
| T-05 | Low | No guidance about post-quantum algorithms | [security.md § 4.2](../security.md#42-quantum-computers) and [ADR-0089](../decisions.md#adr-0089-keep-the-core-symmetric-and-leave-ml-kem-to-key-sources) |

## The maintainer's review

Kaio Vinícios reviewed the project on 2026-12-31, at `be8f9ea`, in six steps, and approved each one. **Claude prepared
each step, explained it and ran the checks**, so this review is not independent of Claude. The decisions, the
questions and the opinion are the maintainer's.

| Step | What was checked again that day | Result |
| --- | --- | --- |
| 1. What Aegis promises, and what it does not | A leaked key of a caller-held file, used for another context | A question of the maintainer led to a correction in two documents |
| 2. The file format | 12 ways to cut, swap, repeat or add blocks. Each of the 171 header bytes changed alone. A small file cut at every length | All refused |
| 3. `stream.py` and `envelope.py` | An independent writer, with 8 sizes. 14 planted defects | Same bytes as Aegis. The tests caught all 14 |
| 4. Keys and rotation | A leaked master key. A simulated power cut in 322 states of the disk | As documented. Every file was whole after one more rotation. [usage.md § 8](../usage.md#8-rotating-your-master-key) now says that a file may not open until then |
| 5. The answers to the 50 findings | The nine findings of grade High and Medium | All corrected. The maintainer accepted the grades |
| 6. The accepted risks | The algorithms, against the [guidance of NIST](https://csrc.nist.gov/pubs/ir/8547/final) | Accepted. The maintainer asked for the [third round](#third-round), for clearer texts about the work behind the project, and for [ADR-0089](../decisions.md#adr-0089-keep-the-core-symmetric-and-leave-ml-kem-to-key-sources) |

**Verdict: publish the format, and publish the release.**

The opinion of the maintainer, edited for flow, translated from Portuguese and approved by them:

> What convinced me is the envelope encryption and the key rotation. Both work very well, and they are a good reason
> to adopt Aegis. A developer who encrypts files directly with a library such as `cryptography` has to make hard
> decisions alone. We thought those decisions through and offer solutions that are well considered and acceptable.
>
> Two things still concern me. The first is a leak at run time, in the environment that processes the files. It does
> not depend on Aegis alone, but it is related: a key does not appear in error reports, yet it stays in memory. I
> consider this unlikely. The second is less clear and comes up more and more often: large institutions ask for
> classical algorithms to be replaced by post-quantum ones. Aegis uses neither RSA nor elliptic curves, the first
> ones to go. Even so, we have to check the algorithms that we do use, and what it would cost to adopt the new ones.

**About the two concerns.** Python cannot erase a key from memory with certainty, so a program that reads the memory of
the process can find it. [security.md § 3](../security.md#3-what-aegis-does-not-defend-against) says so.
[security.md § 4.2](../security.md#42-quantum-computers) answers the second one: no algorithm of Aegis has to be replaced.

**Private reports.** The maintainer received none. The only contact from outside was the comment of `cschanhniem` on
[pull request 39](#partial-feedback), which is answered. GitHub showed no private report and no open issue on 2026-12-31.

**A note for readers of the code**

- **The zero nonce of the local wrap looks like an error, but it is safe.**
  [`envelope.py`, line 106](https://github.com/Voynan/aegis/blob/be8f9ea8df00d53437b2e90529dafad96cb27aa7/src/aegis/envelope.py#L106),
  encrypts the data key with a fixed nonce of twelve zero bytes. A repeated nonce breaks AES-GCM only when the same
  key uses it for two different inputs. The wrapping key comes from the master key, the salt and the digest of the
  header core, and that core commits to exactly one data key. The same wrapping key therefore always gets the same data
  key and the same associated data.
  The full argument is in [file-format.md § 3.3](../file-format.md#33-local-kek-custody-custody--0x01) and
  [ADR-0043](../decisions.md#adr-0043-bind-the-local-wrapping-key-to-the-header-core).

## Before the release

Compare `stream.py`, `envelope.py` and `file-format.md` of the release candidate with the objects of the last round, and
account for every change. Keep sensitive details in the
[private reporting channel](../security.md#8-reporting-a-vulnerability).
