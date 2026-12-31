# Decision log

Every load-bearing decision, with its context, its consequences, and the alternatives that
were rejected. The purpose is to keep future contributors — including us in a year — from
relitigating settled questions, and to make the unsettled ones visible.

ADR-0001 to ADR-0012 come from the approved design spec ([initial-spec.md](initial-spec.md))
and are recorded here in their permanent form. ADR-0013 onward were raised while turning that
spec into these documents. ADR-0026 to ADR-0037 come from the design review of 2026-10-18,
which reshaped the header and the key schedule before the format freeze and decided every
open question of [architecture.md § 16](architecture.md#16-open-questions).

**Statuses:** `accepted` · `proposed` (needs confirmation) · `superseded` · `rejected`

| # | Decision | Status |
|---|---|---|
| [0001](#adr-0001-build-the-cryptographic-core-on-cryptography-using-stream) | Build the core on `cryptography`, using STREAM | accepted |
| [0002](#adr-0002-one-custody-seam-two-modes) | One custody seam, two modes | accepted — amended by 0026, 0028 |
| [0003](#adr-0003-streaming-first-and-synchronous) | Streaming-first and synchronous | accepted — amended by 0032 |
| [0004](#adr-0004-a-fixed-size-94-byte-header) | A fixed-size 94-byte header | superseded by 0028 |
| [0005](#adr-0005-context-is-hashed-into-the-aad-never-stored) | `context` is hashed into the AAD, never stored | accepted |
| [0006](#adr-0006-no-compression) | No compression | accepted |
| [0007](#adr-0007-no-async-api-in-10) | No async API in 1.0 | accepted |
| [0008](#adr-0008-collapse-indistinguishable-failures-into-one-error) | Collapse indistinguishable failures into one error | accepted — amended by 0027, 0030 |
| [0009](#adr-0009-mit-license) | MIT license | accepted |
| [0010](#adr-0010-64-kib-chunks) | 64 KiB chunks | accepted |
| [0011](#adr-0011-kek_id-is-derived-never-configured) | `kek_id` is derived, never configured | accepted — scoped to local KEKs by 0028 |
| [0012](#adr-0012-no-legacy-format-reader) | No legacy format reader | accepted |
| [0013](#adr-0013-freeze-the-format-at-milestone-m4) | Freeze the format at milestone M4 | accepted — amended by [0074](#adr-0074-bind-each-file-to-its-context-in-the-header) |
| [0014](#adr-0014-chunk-aad-covers-the-immutable-header-core-only) | Chunk AAD covers the immutable header core only | superseded by 0028 |
| [0015](#adr-0015-keks-in-environment-variables-are-base64) | KEKs in environment variables are base64 | accepted — extended by 0029 |
| [0016](#adr-0016-a-zero-length-plaintext-still-produces-one-chunk) | A zero-length plaintext still produces one chunk | accepted — reader rule added by 0030 |
| [0017](#adr-0017-strict-header-validation-reserved-bits-and-custody-zeros) | Strict header validation | superseded by 0028 |
| [0018](#adr-0018-distribute-as-aegis-voynan-import-as-aegis) | Distribute as `aegis-voynan`, import as `aegis` | accepted |
| [0019](#adr-0019-domain-separated-aad-hashes) | Domain-separated AAD hashes | accepted — header core redefined by 0028 |
| [0020](#adr-0020-context-is-required-but-may-be-empty) | `context` is required but may be empty | accepted |
| [0021](#adr-0021-the-cli-is-built-on-click) | The CLI is built on `click` | accepted |
| [0022](#adr-0022-hatchling-as-the-build-backend) | Hatchling as the build backend | accepted |
| [0023](#adr-0023-python-floor-follows-cpythons-support-window) | Python floor follows CPython's support window | superseded by [0090](#adr-0090-support-the-four-newest-versions-of-python) |
| [0024](#adr-0024-uv-for-development-and-ci) | `uv` for development and CI | accepted — floor job amended by 0040 |
| [0025](#adr-0025-the-package-lives-in-src) | The package lives in `src/` | accepted |
| [0026](#adr-0026-the-library-draws-every-data-key-key-sources-only-wrap-and-unwrap) | The library draws every data key; key sources only wrap and unwrap | accepted — amended by [0076](#adr-0076-check-a-new-wrap-before-it-replaces-the-old-one) |
| [0027](#adr-0027-a-per-file-salt-drives-the-key-schedule-and-the-header-commits-to-the-key) | A per-file salt drives the key schedule, and the header commits to the key | accepted — local wrap amended by 0043 |
| [0028](#adr-0028-a-typed-bounded-custody-record-replaces-the-fixed-80-byte-block) | A typed, bounded custody record replaces the fixed 80-byte block | accepted — core amended by [0074](#adr-0074-bind-each-file-to-its-context-in-the-header) |
| [0029](#adr-0029-local-key-sources-envkey-filekey-and-byteskey-with-an-entropy-floor) | Local key sources: `EnvKey`, `FileKey` and `BytesKey`, with an entropy floor | accepted |
| [0030](#adr-0030-how-a-reader-classifies-truncation-and-when-a-final-chunk-may-be-empty) | How a reader classifies truncation, and when a final chunk may be empty | accepted |
| [0031](#adr-0031-the-stream-io-contract-full-segments-full-writes-blocking-streams) | The stream I/O contract: full segments, full writes, blocking streams | accepted |
| [0032](#adr-0032-pull-style-readers-vaultsealed-and-vaultunsealed-seekable-when-the-source-is) | Pull-style readers: `Vault.sealed` and `Vault.unsealed`, seekable when the source is | accepted — amended by 0070 |
| [0033](#adr-0033-context-values-must-have-an-exactly-accepted-type) | Context values must have an exactly accepted type | accepted |
| [0034](#adr-0034-the-django-adapter-moves-to-v2) | The Django adapter moves to V2 | accepted |
| [0035](#adr-0035-rotation-write-path-torn-write-journal-public-calls-recursive-runs) | Rotation: write path, torn-write journal, public calls, recursive runs | accepted — amended by [0077](#adr-0077-keep-recovery-evidence-and-sync-to-the-medium) |
| [0036](#adr-0036-inspect-and-the-cli-contract) | `inspect` and the CLI contract | accepted — amended by [0084](#adr-0084-give-damaged-files-an-exit-code-of-their-own) |
| [0037](#adr-0037-smaller-resolutions) | Smaller resolutions | accepted |
| [0038](#adr-0038-one-maintainer-crypto-review-is-written-not-enforced-at-merge) | One maintainer: crypto review is written, not enforced at merge | accepted — M2 review amended by [0067](#adr-0067-accept-the-m2-implementation-review), M4 by [0052](#adr-0052-accept-the-m4-vector-review), M8 by [0073](#adr-0073-release-10-on-three-ai-reviews-and-the-maintainers-own) |
| [0039](#adr-0039-milestone-specs-and-plans-are-local-working-files) | Milestone specs and plans are local working files | accepted |
| [0040](#adr-0040-the-floor-job-installs-the-published-floors-not-the-lock) | The floor job installs the published floors, not the lock | accepted |
| [0041](#adr-0041-keep-public-document-paths-and-trace-tested-contracts) | Keep public document paths and trace tested contracts | accepted |
| [0042](#adr-0042-parse-exactly-one-header) | Parse exactly one header | accepted |
| [0043](#adr-0043-bind-the-local-wrapping-key-to-the-header-core) | Bind the local wrapping key to the header core | accepted |
| [0044](#adr-0044-defer-further-public-format-review-requests) | Defer further public format review requests | accepted |
| [0045](#adr-0045-reject-invalid-write-counts) | Reject invalid write counts | accepted |
| [0046](#adr-0046-export-rotationresult-at-m3) | Export `RotationResult` at M3 | accepted |
| [0047](#adr-0047-define-inspection-provider-and-reader-results) | Define inspection, provider and reader results | accepted — amended by [0076](#adr-0076-check-a-new-wrap-before-it-replaces-the-old-one) |
| [0048](#adr-0048-keep-input-and-output-streams-independent) | Keep input and output streams independent | accepted |
| [0049](#adr-0049-verify-the-wrapping-key-identified-by-the-external-record) | Verify the wrapping key identified by the external record | accepted — amended by [0076](#adr-0076-check-a-new-wrap-before-it-replaces-the-old-one) |
| [0050](#adr-0050-classify-a-short-tail-after-checking-the-preceding-block) | Classify a short tail after checking the preceding block | accepted |
| [0051](#adr-0051-retain-suite-01-for-the-v1-reference-vectors) | Retain suite 01 for the v1 reference vectors | accepted — amended by [0074](#adr-0074-bind-each-file-to-its-context-in-the-header) |
| [0052](#adr-0052-accept-the-m4-vector-review) | Accept the M4 vector review | accepted |
| [0053](#adr-0053-always-emit-a-complete-copy-on-successful-rewrap) | Always emit a complete copy on successful rewrap | accepted |
| [0054](#adr-0054-reconcile-interrupted-rotation-before-a-new-write) | Reconcile interrupted rotation before a new write | accepted — amended by [0077](#adr-0077-keep-recovery-evidence-and-sync-to-the-medium) |
| [0055](#adr-0055-place-rotation-below-the-vault) | Place rotation below the vault | accepted |
| [0056](#adr-0056-diagnose-an-unusable-rotation-journal) | Diagnose an unusable rotation journal | accepted — amended by [0077](#adr-0077-keep-recovery-evidence-and-sync-to-the-medium), [0082](#adr-0082-delete-only-journals-and-report-reserved-names) |
| [0057](#adr-0057-assess-m5-on-its-own-acceptance-criteria) | Assess M5 on its own acceptance criteria | accepted |
| [0058](#adr-0058-develop-and-assess-m6-on-its-own-acceptance-criteria) | Develop and assess M6 on its own acceptance criteria | accepted |
| [0059](#adr-0059-keep-cli-key-operations-on-public-classes) | Keep CLI key operations on public classes | accepted |
| [0060](#adr-0060-report-operational-io-failures-with-exit-code-6) | Report operational I/O failures with exit code 6 | accepted — amended by [0084](#adr-0084-give-damaged-files-an-exit-code-of-their-own) |
| [0061](#adr-0061-create-sealed-output-exclusively) | Create sealed output exclusively | accepted |
| [0062](#adr-0062-measure-seekable-inputs-through-the-public-inspection-api) | Measure seekable inputs through the public inspection API | accepted |
| [0063](#adr-0063-define-the-three-key-methods) | Define the three key methods | accepted — amended by [0084](#adr-0084-give-damaged-files-an-exit-code-of-their-own) |
| [0064](#adr-0064-interpret-cli-paths-and-context) | Interpret CLI paths and context | accepted |
| [0065](#adr-0065-protect-sealed-output-and-caller-keys) | Protect sealed output and caller keys | accepted — amended by [0078](#adr-0078-save-the-callers-key-before-the-container) |
| [0066](#adr-0066-traverse-rotation-trees-in-a-defined-order) | Traverse rotation trees in a defined order | accepted — amended by [0082](#adr-0082-delete-only-journals-and-report-reserved-names) |
| [0067](#adr-0067-accept-the-m2-implementation-review) | Accept the M2 implementation review | accepted |
| [0068](#adr-0068-set-reviewability-limits-for-cryptographic-modules) | Set reviewability limits for cryptographic modules | accepted |
| [0069](#adr-0069-raise-the-cryptography-floor-to-500) | Raise the `cryptography` floor to 50.0 | accepted — P11 remarks amended by 0071 |
| [0070](#adr-0070-read-one-block-ahead) | Read one block ahead | accepted — P11 remarks amended by 0071 |
| [0071](#adr-0071-measure-p11-against-cryptography) | Measure P11 against `cryptography` | accepted |
| [0072](#adr-0072-make-each-block-cheaper-without-moving-a-check) | Make each block cheaper without moving a check | accepted |
| [0073](#adr-0073-release-10-on-three-ai-reviews-and-the-maintainers-own) | Release 1.0 on three AI reviews and the maintainer's own | accepted — amended by [0085](#adr-0085-count-the-partial-second-review-by-gpt) |
| [0074](#adr-0074-bind-each-file-to-its-context-in-the-header) | Bind each file to its context in the header | accepted |
| [0075](#adr-0075-redact-keys-in-every-frame) | Redact keys in every frame | accepted — key type superseded by [0080](#adr-0080-keep-keys-in-objects-that-hold-no-readable-bytes) |
| [0076](#adr-0076-check-a-new-wrap-before-it-replaces-the-old-one) | Check a new wrap before it replaces the old one | accepted — sealing amended by [0081](#adr-0081-open-the-wrapped-key-before-sealing) |
| [0077](#adr-0077-keep-recovery-evidence-and-sync-to-the-medium) | Keep recovery evidence and sync to the medium | accepted |
| [0078](#adr-0078-save-the-callers-key-before-the-container) | Save the caller's key before the container | accepted |
| [0079](#adr-0079-settle-the-public-contract-of-10) | Settle the public contract of 1.0 | accepted — amended by [0082](#adr-0082-delete-only-journals-and-report-reserved-names), [0084](#adr-0084-give-damaged-files-an-exit-code-of-their-own) |
| [0080](#adr-0080-keep-keys-in-objects-that-hold-no-readable-bytes) | Keep keys in objects that hold no readable bytes | accepted |
| [0081](#adr-0081-open-the-wrapped-key-before-sealing) | Open the wrapped key before sealing | accepted |
| [0082](#adr-0082-delete-only-journals-and-report-reserved-names) | Delete only journals, and report reserved names | accepted |
| [0083](#adr-0083-sync-every-file-that-the-command-creates) | Sync every file that the command creates | accepted |
| [0084](#adr-0084-give-damaged-files-an-exit-code-of-their-own) | Give damaged files an exit code of their own | accepted |
| [0085](#adr-0085-count-the-partial-second-review-by-gpt) | Count the partial second review by GPT | accepted |
| [0086](#adr-0086-accept-and-freeze-the-version-2-vectors) | Accept and freeze the version 2 vectors | accepted |
| [0087](#adr-0087-load-only-the-modules-that-an-import-needs) | Load only the modules that an import needs | accepted |
| [0088](#adr-0088-count-a-benchmark-run-only-on-a-host-of-normal-speed) | Count a benchmark run only on a host of normal speed | accepted |
| [0089](#adr-0089-keep-the-core-symmetric-and-leave-ml-kem-to-key-sources) | Keep the core symmetric and leave ML-KEM to key sources | accepted |
| [0090](#adr-0090-support-the-four-newest-versions-of-python) | Support the four newest versions of Python | accepted |
| [0091](#adr-0091-sign-release-tags-with-an-ecdsa-p-384-key) | Sign release tags with an ECDSA P-384 key | accepted |
| [0092](#adr-0092-extract-once-per-file) | Extract once per file | accepted |
| [0093](#adr-0093-measure-p1-and-p5-against-cryptography) | Measure P1 and P5 against `cryptography` | accepted |

---

## ADR-0001: Build the cryptographic core on `cryptography`, using STREAM

**Status:** accepted

**Context.** Three viable shapes existed: a thin shell over `age`/pyrage, Google Tink's
`StreamingAEAD`, or our own composition of standard primitives.

**Decision.** Our own file format and chunk framing, built on `cryptography`'s AES-GCM and
HKDF, using the published STREAM construction for segmentation.

**Why not `age`/pyrage.** The best security story available — zero original cryptography,
and interoperability with the `age` CLI for free. But its X25519 identity model distorts
the ergonomics exactly at key custody, which is the heart of this library, and it rules out
a custom AAD, which is how `context` binding works. It also adds a native wheel.

**Why not Tink.** Audited, with keysets and rotation built in. But it imports Tink's
conceptual weight — keysets, templates, primitives — against our primary requirement, which
is simplicity. The product would become "an easier way to use Tink", and that is a
different product.

**Consequences.** We invent no cryptography, but **the chunk framing is our code**. A
subtle bug there is our bug, and it is the largest risk in the project. Mitigated by frozen
vectors, the adversarial suite, 100 % coverage on `stream.py`, and a public review before
1.0 ([security.md § 4.1](security.md#41-the-accepted-risk)).

## ADR-0002: One custody seam, two modes

**Status:** accepted — amended by [ADR-0026](#adr-0026-the-library-draws-every-data-key-key-sources-only-wrap-and-unwrap)
(the seam becomes wrap/unwrap) and [ADR-0028](#adr-0028-a-typed-bounded-custody-record-replaces-the-fixed-80-byte-block)
(a third mode, external custody)

**Context.** Two products want this library: an ordinary backend where the server must read
user files, and a product where the user holds the key and the server cannot. Serving both
usually means two libraries, or one library with two code paths.

**Decision.** One `KeySource` protocol with two methods. `EnvKey` wraps the data key into
the header; `CallerHeld` returns it in the `Receipt` and persists nothing. The `key=`
argument in the `Vault` constructor is the only difference between the modes.

**Consequences.** The core has one path. Third-party KMS support is two functions and no
changes to us — which is also why bundled providers are out of scope. The Django adapter
supports KEK custody only, and says so at system-check time.

## ADR-0003: Streaming-first and synchronous

**Status:** accepted — amended by [ADR-0032](#adr-0032-pull-style-readers-vaultsealed-and-vaultunsealed-seekable-when-the-source-is)
(pull-style readers beside the push API)

**Context.** The defect that started this project was `.read()` on a whole file.

**Decision.** The primary API takes streams and processes them in 64 KiB segments with
constant memory. `seal_bytes`/`unseal_bytes` exist as sugar and are documented as O(n).

**Consequences.** The memory ceiling disappears, and "constant memory" becomes a tested
invariant rather than a claim ([tests.md § 5](tests.md#5-layer-4--constant-memory-as-a-tested-invariant)).
The price is the streaming trust boundary ([security.md § 6](security.md#6-the-streaming-trust-boundary)),
which is inherent to every streaming AEAD and is mitigated by `unseal_to_path`.

## ADR-0004: A fixed-size 94-byte header

**Status:** superseded by [ADR-0028](#adr-0028-a-typed-bounded-custody-record-replaces-the-fixed-80-byte-block)
(2026-10-18) — a fixed 73-byte core followed by a bounded, length-declared custody record

**Decision.** No length fields, no TLV, no optional sections. Every file starts with the
same 94 bytes in the same order.

**Consequences.** Rotation becomes an in-place 80-byte write, so a 10 TB bucket rotates in
minutes. Parsing has no allocation-driven attack surface. `aegis inspect` is a single read.
The cost is no extensibility inside v1 — which is the point: extension means a new version
byte ([file-format.md § 8](file-format.md#8-changing-this-format)).

## ADR-0005: `context` is hashed into the AAD, never stored

**Status:** accepted

**Decision.** The canonical encoding of `context` is hashed; only the hash enters the AAD.
The context itself is never written to the file.

**Consequences.** The blob leaks no `user_id` to whoever obtains the bucket. In exchange,
when the context does not match, the library cannot report what it expected — security
beating ergonomics, knowingly. And the caller must keep the context reproducible for the
life of the blob, which makes "bind only to immutable fields" a documented rule rather than
advice ([usage.md § 4.1](usage.md#41-three-rules)).

## ADR-0006: No compression

**Status:** accepted

**Decision.** Aegis never compresses. Callers who want it compress before sealing.

**Why.** Compressing before encrypting leaks plaintext through ciphertext length — the
CRIME/BREACH class of attack. A library cannot know whether the caller's data and threat
model make that acceptable, and a default that is sometimes a vulnerability is not a
default.

## ADR-0007: No async API in 1.0

**Status:** accepted

**Decision.** Synchronous only.

**Why.** Encryption is CPU-bound; `async` buys nothing on its own. Adding it would double
the public surface and the test matrix for no throughput gain. Callers who need parallelism
run whole `seal` calls in a thread or process pool.

**Revisit if.** Someone demonstrates a real workload where an async file object cannot be
bridged with `asyncio.to_thread` at acceptable cost.

## ADR-0008: Collapse indistinguishable failures into one error

**Status:** accepted — amended by [ADR-0027](#adr-0027-a-per-file-salt-drives-the-key-schedule-and-the-header-commits-to-the-key)
(key commitment makes a wrong key distinguishable: `KeyMismatch`),
[ADR-0030](#adr-0030-how-a-reader-classifies-truncation-and-when-a-final-chunk-may-be-empty)
(when `TruncatedFile` is provable) and
[ADR-0074](#adr-0074-bind-each-file-to-its-context-in-the-header) (the context tag makes a wrong
context distinguishable: `ContextMismatch`)

**Context.** AES-GCM raises the same `InvalidTag` for a wrong key, a wrong context and a
flipped bit. A friendlier-looking API would expose `WrongKeyError` and `WrongContextError`.

**Decision.** One `UnsealFailed`, whose message names all three possibilities. Only failures
that are *genuinely* distinguishable get their own class: `UnknownKek` (decided by
comparing `kek_id`, before any decryption) and `TruncatedFile` (decided by our own
final-chunk marker).

**Why.** Guessing which of the three it was would send the developer to debug the wrong
thing. Being honest about not knowing is more useful than being specific and wrong.

## ADR-0009: MIT license

**Status:** accepted — supersedes the Apache-2.0 recommendation in `initial-spec.md` § 13

**Context.** `initial-spec.md` recommended Apache-2.0 for its explicit patent grant, with MIT
as the simplicity alternative. The repository ships MIT.

**Decision.** MIT, as already committed in [`LICENSE`](../LICENSE).

**Consequences.** Maximum adoption friction removed; no explicit patent grant. Acceptable
for a library composing published, unencumbered primitives. Changing it later requires the
consent of every contributor, so it is settled now rather than at 1.0.

## ADR-0010: 64 KiB chunks

**Status:** accepted

**Decision.** 65536 bytes of plaintext per chunk, fixed by the suite byte, not configurable.

**Why this size.** Overhead is 16/65536 = 0.024 %, negligible. Memory per operation stays
in the tens of kilobytes. The 32-bit counter yields a 256 TiB per-file ceiling, far beyond
any real file. Smaller chunks raise overhead and syscall count; larger ones raise the memory
floor for no gain.

**Why not configurable.** A configurable chunk size is a knob whose only effect is to let
users choose worse values and to multiply the test matrix. A future need is a new suite
byte.

## ADR-0011: `kek_id` is derived, never configured

**Status:** accepted — scoped by [ADR-0028](#adr-0028-a-typed-bounded-custody-record-replaces-the-fixed-80-byte-block):
it is the `key_id` of local-KEK custody; external key sources choose their own

**Decision.** `kek_id = SHA256(b"aegis-kek-id\x00" ‖ kek)[:16]`.

**Consequences.** The "I configured the wrong key id" class of error cannot exist. Rotation
is self-describing: a reader finds the right KEK by fingerprint, or fails with `UnknownKek`
before touching the AEAD. The price is 16 bytes of cleartext metadata revealing *which* key
sealed the file — accepted in exchange for cheap rotation.

## ADR-0012: No legacy format reader

**Status:** accepted

**Decision.** Aegis reads Aegis files. There is no importer for any other library's format
and no reader for a pre-1.0 shape.

**Why.** There is no production user data to preserve. Every byte of compatibility code is
attack surface and a permanent maintenance obligation.

## ADR-0013: Freeze the format at milestone M4

**Status:** accepted; amended by [ADR-0074](#adr-0074-bind-each-file-to-its-context-in-the-header), which
replaces the frozen version before any release

**Decision.** The frozen vectors are generated once, at M4, after `format`, `context` and
`stream` are complete and reviewed, and before the CLI, the Django adapter or any public
release. After that point the format is immutable and `tests/vectors/v1.json` is read-only
forever.

**Consequences.** Everything that changes bytes — [Q5](architecture.md#16-open-questions)
on domain separation, the package name in the HKDF `info` string
([Q6](architecture.md#16-open-questions)), the context encoding — must be settled **before**
M4. Afterwards each is a new format version. There is deliberately no `--update-vectors`
flag ([tests.md § 3](tests.md#3-layer-1--frozen-vectors-kat)).

## ADR-0014: Chunk AAD covers the immutable header core only

**Status:** superseded by [ADR-0028](#adr-0028-a-typed-bounded-custody-record-replaces-the-fixed-80-byte-block)
(2026-10-18). The principle survives — the chunk AAD covers exactly the header bytes rotation
never touches — but those bytes are now the 73-byte core of ADR-0028. Originally: accepted
(2026-09-14), resolving a contradiction in `initial-spec.md`; the AAD hashing below was amended
by [ADR-0019](#adr-0019-domain-separated-aad-hashes) (labels added)

**Context.** `initial-spec.md` § 6 specifies `aad = sha256(header) ‖ sha256(canonical_context)`
over the whole 94-byte header, *and* § 6.1 specifies rotation as rewriting `kek_id`, `salt` and
`wrapped_dek` in that header without touching file contents. These are mutually exclusive:
changing any header byte changes `sha256(header)`, which invalidates the tag of **every chunk
in the file**. As specified, the first rotation would destroy every file.

**Decision.** The chunk AAD covers only the header bytes that rotation never touches:

```
header_core = header[0:7] ‖ header[87:94]     # magic, version, suite, flags, nonce_prefix
aad         = SHA256(header_core) ‖ SHA256(canonical_context)
```

**Why this is safe.** The custody block stays fully authenticated by other means: `kek_id` and
`flags` are in the DEK-wrap AAD, `salt` is an HKDF input so a wrong salt yields a wrong
wrapping key, and `wrapped_dek` carries its own GCM tag. Every header byte is therefore either
inside an AAD, an input to a KDF, covered by a tag, or required to be zero ([file-format.md §
4.4](file-format.md#44-every-header-byte-is-authenticated)). All the properties claimed in
`initial-spec.md` § 6.1 survive, including cross-file header transplantation failing —
`nonce_prefix` is in the core.

**Alternatives considered.**
- *Keep the whole-header AAD and drop rotation.* Rotation is a headline feature and the
  reason for the fixed-size header; dropping it costs more than it saves.
- *Keep the whole-header AAD and make rotation rewrite the body.* Turns a minutes-long
  operation on a 10 TB bucket into a multi-day re-encryption. Defeats the design.
- *Exclude `flags` from the core too*, preserving the `initial-spec.md` § 6.1 "convert
  caller-held to KEK custody by rewriting the header" bonus. Rejected: that conversion is
  not a 1.0 feature, and leaving a byte outside every AAD to enable it is a worse trade
  than losing it.

**Consequences.** The "fixed-size bonus" in `initial-spec.md` § 6.1 is withdrawn. Rotation
writes 80 bytes (offsets 7–86), not 94. The rotation test asserts `after[0:7] == before[0:7]`
and `after[87:] == before[87:]`.

## ADR-0015: KEKs in environment variables are base64

**Status:** accepted (2026-09-14) — fills a gap in `initial-spec.md`; extended by
[ADR-0029](#adr-0029-local-key-sources-envkey-filekey-and-byteskey-with-an-entropy-floor) to key
files and an entropy floor

**Context.** `initial-spec.md` § 8 requires `EnvKey` to validate that each KEK is "exactly 32
bytes", but an environment variable holds text. The encoding was never specified, and it is
the first thing every user encounters.

**Decision.** Strict standard base64 with padding — 44 characters for 32 bytes. Anything
else raises `ConfigurationError` at construction, with a message showing exactly how to
generate a valid key. Add an `aegis keygen` command so the developer never has to invent
the incantation.

**Why not also accept hex.** 44-character base64 and 64-character hex are distinguishable,
so accepting both is unambiguous — but two ways to write a key means two ways to write it
in a runbook, two ways to make a typo, and a documentation branch on the very first page.
One canonical form.

**Why not raw bytes with a `latin-1` round-trip.** Environment variables are not
binary-safe across platforms and shells. Not worth the class of bug.

## ADR-0016: A zero-length plaintext still produces one chunk

**Status:** accepted (2026-09-14) — fills a gap in `initial-spec.md`;
[ADR-0030](#adr-0030-how-a-reader-classifies-truncation-and-when-a-final-chunk-may-be-empty) adds the
reader's half: an empty final chunk is valid only when it is the only chunk

**Decision.** `number_of_chunks = max(1, ceil(len(plaintext) / 65536))`. An empty file is a
94-byte header followed by one chunk holding 0 bytes of ciphertext and a 16-byte tag.

**Why.** With zero chunks, an empty file would be a bare header — byte-identical to a file
truncated immediately after its header. "Header only" must not be a valid container, or
truncation resistance has a hole at the one place it is easiest to exploit.

## ADR-0017: Strict header validation (reserved bits and custody zeros)

**Status:** superseded by [ADR-0028](#adr-0028-a-typed-bounded-custody-record-replaces-the-fixed-80-byte-block)
(2026-10-18): the `flags` byte became the `custody` byte, and strictness moved to its rules —
exact lengths, zero padding, no unknown values. Originally: accepted (2026-09-14), filling a gap
in `initial-spec.md`

**Decision.** Readers reject, with `MalformedHeader`: any non-zero reserved bit in `flags`;
a non-zero custody block when `flags` bit 0 indicates caller-held custody.

**Why.** Be strict in what you accept. Rejecting reserved bits keeps them genuinely
available for a future version instead of silently in use. Requiring zeros in the unused
custody block removes a 640-bit covert channel and makes the format canonical, which is what
lets a frozen vector pin the exact bytes of a whole container.

**Consequences.** Two negative vectors, and a mutation case in the adversarial suite.

## ADR-0018: Distribute as `aegis-voynan`, import as `aegis`

**Status:** accepted (2026-09-14) — resolves [Q6](architecture.md#16-open-questions);
erratum: a pending publisher does **not** reserve the name, see
[Q18](architecture.md#16-open-questions)

**Context.** The PyPI name `aegis` is taken by an unrelated project (an aiohttp
authentication library, last released in 2020). The project's branding is already built
around "Aegis".

**Decision.** Only the PyPI *distribution* name changes: `pip install aegis-voynan`.
Everything else stays `aegis` — the import package (`import aegis`), the CLI command, the
`AegisError` hierarchy, the `aegis.contrib.django` module, and every string inside the file
format (magic `AEG\x00`, the HKDF `info` and `kek_id` labels).

**Why.** The file format and the public API are what users depend on; the distribution name
only appears in `pip install` and in dependency lists. A split distribution/import name has
wide precedent (`pillow` → `PIL`, `beautifulsoup4` → `bs4`, `pyyaml` → `yaml`).

**Alternatives considered.**
- *Rename the whole project* (`strongroom`, `lacre`, …). Free in the format until M4, but
  discards the existing branding.
- *Also rename the import package* to avoid the collision below. Rejected: `import aegis` is
  the branding developers see in code.

**Consequences.**
- **Import collision.** The unrelated `aegis` distribution also installs a top-level
  `aegis/` package. Installing both in one environment makes them overwrite each other.
  Accepted as unlikely (different domain, unmaintained); documented in
  [usage.md § 1](usage.md#1-install).
- Install commands and extras read `aegis-voynan[django]`, `aegis-voynan[cli]`.
- The name must be registered on PyPI early (a placeholder release, or trusted publishing
  configured as a pending publisher) so it cannot be squatted before 1.0.

## ADR-0019: Domain-separated AAD hashes

**Status:** accepted (2026-09-14) — resolves [Q5](architecture.md#16-open-questions); amends
the AAD formula of [ADR-0014](#adr-0014-chunk-aad-covers-the-immutable-header-core-only). The
labels stand; the `header_core` they hash is the 73-byte core of
[ADR-0028](#adr-0028-a-typed-bounded-custody-record-replaces-the-fixed-80-byte-block)

**Context.** The chunk AAD was `SHA256(header_core) ‖ SHA256(canonical_context)`: two bare
hashes. Every other hash and KDF in the format already carries a label (`kek_id` uses
`b"aegis-kek-id\x00"`, the wrap HKDF uses `info=b"aegis-dek-wrap-v1"`). A bare
`SHA256(canonical_context)` is also byte-identical to a hash a consumer might compute of the
same bytes for an unrelated purpose (a cache key, a log field).

**Decision.**

```
aad = SHA256(b"aegis-hdr-v1\x00" ‖ header_core) ‖ SHA256(b"aegis-ctx-v1\x00" ‖ canonical_context)
```

Labels are ASCII, carry the format version, and end in `\x00` — the same convention as the
`kek_id` label — so no label is a prefix of another label followed by data. ADR-0014's
choice of *which* header bytes enter the AAD is unchanged; only the hashing is amended.

**Why.** Defence in depth, not a fix: no attack on the unlabelled form is known (the header
core starts with `AEG\x00`, which as a context length prefix would need a ~1 GiB key, and the
two hashes occupy fixed positions). The cost is ~13 bytes hashed once per file. Labels tie
every digest to one role and one format version, so a future v2 input can never be read as
a v1 input, and the construction is uniform for the M8 public review.

**Alternatives considered.**
- *Leave the hashes bare.* Free, but the one unlabelled derivation in the format, and
  impossible to change after M4 without a new format version.
- *Labels without the `\x00` terminator.* Works with fixed-length labels, but breaks the
  convention already set by `kek_id` for no gain.

**Consequences.** Must land before the vectors freeze at M4. `context.py` exposes the
labelled hash; the KAT vectors pin both labels.

## ADR-0020: `context` is required but may be empty

**Status:** accepted (2026-09-14) — resolves [Q3](architecture.md#16-open-questions)

**Context.** `initial-spec.md` § 5.2 says `context` is mandatory, but its § 5.1 example calls
`vault.seal(src, dst)` with none.

**Decision.** `context` is a required keyword argument of `seal`, `unseal`, `seal_bytes`,
`unseal_bytes` and `unseal_to_path`. `context={}` is legal and canonicalizes to the empty
byte string (so its hash is `SHA256(b"aegis-ctx-v1\x00")`). `context=None` raises
`UsageError`.

**Why.** Some payloads genuinely have no record to bind to. Making the caller type `{}`
keeps that choice deliberate and visible in code review, instead of an omission.

**Alternatives considered.**
- *Forbid empty contexts.* Pushes callers to invent a meaningless constant, which binds to
  nothing and hides the decision.
- *Make `context` optional, defaulting to `{}`.* Turns the library's central safety feature
  into something a developer can forget.

**Consequences.** A frozen vector with an empty context; a unit test that `None` and a
missing argument both fail.

## ADR-0021: The CLI is built on `click`

**Status:** accepted (2026-10-18) — `initial-spec.md` left "`click` (or `typer`)" open

**Decision.** The `[cli]` extra depends on `click>=8.1`, and nothing else.

**Why.** `click` has no runtime dependencies. `typer` adds `rich`, `shellingham` and
`annotated-doc`. The CLI has five commands, an exit-code contract and binary standard
streams; explicit `click` code expresses all three directly. Fewer packages in the install
of a security tool is a supply-chain property.

**Alternatives considered.** *`typer`* — nicer declarations, three more dependencies.
*`argparse`* — zero dependencies, but binary-stream handling, help formatting and testing
through `CliRunner` would be rebuilt by hand.

**Consequences.** `import aegis` must never import `click`
([performance.md](performance.md) P12). Details: [stack.md § 4.1](stack.md#41-cli--click).

## ADR-0022: Hatchling as the build backend

**Status:** accepted (2026-10-18) — the roadmap left "Hatchling or PDM backend" open

**Decision.** `pyproject.toml` (PEP 621) with Hatchling, and no `setup.py`. The wheel target
names the `aegis` package explicitly, because the distribution name `aegis-voynan` does not
match the directory.

**Why.** Maintained by the PyPA, one line of configuration for this layout, and it does not
imply a workflow tool: `uv build` and `python -m build` produce the same wheel
([ADR-0024](#adr-0024-uv-for-development-and-ci)).

**Alternatives considered.** *PDM backend* — equally capable, but it pulls the project toward
PDM conventions. *setuptools* — works, with more configuration surface and legacy options to
avoid.

**Consequences.** [stack.md § 5](stack.md#5-packaging) holds the reference `pyproject.toml`.

## ADR-0023: Python floor follows CPython's support window

**Status:** accepted (2026-10-18) — amends [product.md § 6](product.md#6-compatibility-promise);
resolves [Q44](architecture.md#16-open-questions)

**Context.** The documents promise "3.10+ at 1.0, SPEC 0 style". CPython 3.10 reaches end of
life on 2026-10-31, before any Aegis release. Strict SPEC 0 would put the floor at 3.13 by
1.0, excluding Debian 12 (3.11) and many Django 5.2 LTS deployments. 3.14 is missing from
the CI matrix.

**Decision.** Each release supports every CPython version that still receives security fixes
on its release date: **3.11–3.14** for a 1.0 before 2027-10-31. Dropping a version stays a
minor release, announced one release ahead.

**Why.** A security library should not advertise an interpreter that no longer gets security
fixes. CPython's own window is predictable and published, and it is wider than SPEC 0 for
the backend deployments Aegis targets.

**Alternatives considered.** *Keep 3.10* — end-of-life on release day. *Strict SPEC 0* —
drops still-supported interpreters that the target users run.

**Consequences.** On acceptance: `requires-python = ">=3.11"`; product.md § 6,
architecture.md § 14 and tests.md § 9 move to 3.11–3.14.

## ADR-0024: `uv` for development and CI

**Status:** accepted (2026-09-14) — floor job amended by [ADR-0040](#adr-0040-the-floor-job-installs-the-published-floors-not-the-lock)

**Context.** The documents described `venv` + `pip` for contributors, development tools
pinned with `==` inside a `[dev]` extra, and a CI job for the oldest supported
`cryptography` without saying how to install it.

**Decision.**
- `uv` manages contributor environments and CI: `uv sync --all-extras`, `uv run …`.
- `uv.lock` is committed. CI runs `uv sync --locked`.
- Development tools move from the `[dev]` extra to a PEP 735 `dev` dependency group, with
  floors in `pyproject.toml` and exact versions in the lockfile.
- The dependency-floor job is `uv sync --resolution lowest-direct`.
- CI installs interpreters with `uv python install`.
- Unchanged: Hatchling stays the build backend (`uv build` invokes it), and publishing stays
  `pypa/gh-action-pypi-publish` with trusted publishing and attestations.

**Why.**
- A lockfile gives contributors and CI the same tool versions, which a set of `==` pins in an
  extra did not cover transitively.
- An extra is published metadata. `pip install "aegis-voynan[dev]"` would have installed our
  linters into a user's environment; a dependency group never leaves the repository.
- `--resolution lowest-direct` turns "we test the floor" from a promise into one flag.
- Users are unaffected: the published wheel has no trace of `uv`.

**Alternatives considered.**
- *`venv` + `pip`, `==` pins* — no lockfile, no transitive reproducibility, no built-in
  lowest-resolution run.
- *Poetry / PDM* — equivalent locking, non-standard or tool-specific metadata history, and
  no Python installation management.
- *`uv_build` as backend* — couples the build to the workflow tool for no gain on a
  pure-Python package.

**Consequences.** `contributing.md` § 1, `roadmap.md` M0 and `tests.md` § 9 describe the `uv`
commands. pip 25.1+ remains a working, unlocked alternative (`--group dev`).

## ADR-0025: The package lives in `src/`

**Status:** accepted (2026-09-22)

**Context.** The documents placed the package at the repository root, as `aegis/`.
[contributing.md § 9](contributing.md#9-releasing) requires the frozen vectors to pass
against the built wheel, not only the source tree, and performance P12 and P13 measure what
`import aegis` loads and costs.

**Decision.**
- The package lives in `src/aegis/`.
- Configuration that takes a path names `src/aegis`: Hatchling's `packages`, `mypy`'s `files`,
  `ruff`'s per-file ignores, `CODEOWNERS`.
- pytest runs with `--import-mode=importlib`.
- Prose keeps naming library files relative to the package (`aegis/__init__.py`, `stream.py`).

**Why.**
- With the package at the root, anything that puts the working directory on `sys.path`
  (`python -m pytest`, a REPL, a script) imports the source tree instead of the installed
  package. A wheel missing a file (`py.typed`, a sub-package) then still passes its tests.
  Under `src/`, the package is importable only once installed: editable in development, the
  built wheel in the release job.
- P12 and P13 then measure the import a user performs, not one that happens to find a
  checkout.
- It is the layout `uv init --lib` generates and the one pytest's documentation recommends.

**Alternatives considered.**
- *Flat layout (`aegis/` at the root)*: one directory fewer, and `python -m aegis.cli` runs
  from a checkout without installing. But the guarantee above would depend on how each
  contributor happens to invoke pytest.
- *Modules directly in `src/`, without `aegis/`*: `src/` is the directory on `sys.path`, not a
  package, so the directory inside it is the import name. The modules would install as
  top-level `errors`, `format`, `stream`, `keys`, and `import aegis` would not exist.
  Renaming `src/` to `aegis/` at build time (Hatchling's `sources`) fixes only the wheel:
  `mypy`, pytest, coverage and editors would still see a top-level `stream` module instead of
  `aegis.stream`.

**Consequences.**
- Nothing changes day to day: `uv sync` installs the project in editable mode.
- `importlib` mode lets two layers share a test basename (`tests/unit/test_format.py`,
  `tests/property/test_format.py`). Test modules cannot import one another, so shared helpers
  live in `conftest.py`.
- Paths change in [structure.md](structure.md), architecture.md § 2.1 and
  [stack.md §§ 5, 6](stack.md#5-packaging).

## ADR-0026: The library draws every data key; key sources only wrap and unwrap

**Status:** accepted (2026-10-18) — resolves [Q27](architecture.md#16-open-questions) and
[Q12](architecture.md#16-open-questions); amends [ADR-0002](#adr-0002-one-custody-seam-two-modes);
amended by [ADR-0076](#adr-0076-check-a-new-wrap-before-it-replaces-the-old-one)

**Context.** The custody seam was `provision() -> (dek, CustodyBlock)` and
`recover(block, caller_key) -> dek`: the key source chose the data key. Nonce uniqueness rested
on that key being new for every file, with only a 56-bit random nonce prefix behind it. A
third-party source that caches data keys — a common way to save KMS calls and money — would
reuse a DEK across files. With *n* files under one DEK, the chance of a nonce collision is about
n²/2⁵⁷: one in 144 000 at a million files, against the 2⁻³² that NIST SP 800-38D sets for random
nonces. In GCM a collision leaks the XOR of two plaintexts and the authentication key.
Separately, `CustodyBlock` was a dataclass no outside code could import, so the "two functions"
extension story did not type-check (Q12).

**Decision.**
- `vault.py` draws the DEK with `os.urandom(32)` for every seal. No key source, bundled or
  third-party, generates or chooses one.
- External custody goes through a `KeySource` protocol over plain bytes:
  ```python
  class KeySource(Protocol):
      key_id: bytes    # 16 bytes, not all zero: the key wrap() uses now
      capacity: int    # the largest payload wrap() returns; fixed for the source
      def wrap(self, dek: bytes, aad: bytes) -> bytes: ...
      def unwrap(self, key_id: bytes, payload: bytes, aad: bytes) -> bytes: ...
  ```
  `unwrap` raises `UnknownKek` for a key id it does not manage and `KeyMismatch` for a payload
  that does not authenticate (a KMS "invalid ciphertext" answer); operational errors (network,
  permissions) propagate unchanged. The library checks every DEK it gets back — 32 bytes, and
  the header's key commitment ([ADR-0027](#adr-0027-a-per-file-salt-drives-the-key-schedule-and-the-header-commits-to-the-key)).
- Local-KEK custody (`EnvKey`, `FileKey`, `BytesKey`, [ADR-0029](#adr-0029-local-key-sources-envkey-filekey-and-byteskey-with-an-entropy-floor))
  is implemented by the library itself, so its wrap is specified byte for byte in
  [file-format.md](file-format.md). `CallerHeld()` stays a marker for caller custody.
- `aegis` exports `KeySource`. There is no `CustodyBlock`: the protocol needs no import from us at
  runtime, which is what [architecture.md § 11](architecture.md#11-typing) promised.

**Why.** Freshness by construction instead of by convention: the property the nonce argument
needs is enforced in the one module that draws randomness. Wrap/unwrap is also the shape of
every KMS API (Encrypt/Decrypt, wrapKey/unwrapKey), so an adapter is a thin translation and never
sees the body's keys, nonces or AAD.

**Alternatives considered.**
- *Keep `provision()` and document "return a fresh key".* A rule third parties must remember is
  not a guarantee.
- *Rely on ADR-0027 alone.* A per-file salt makes a repeated DEK harmless for nonces, but a source
  that chooses the DEK can still pin or leak it. Both measures are cheap; both are taken.

**Consequences.** `keys.py` no longer draws randomness; `os.urandom` appears in `vault.py` only.
A KMS adapter is two methods and two attributes. Q12 is resolved by removing the type it was
about.

## ADR-0027: A per-file salt drives the key schedule, and the header commits to the key

**Amendment (2026-12-12).** [ADR-0043](#adr-0043-bind-the-local-wrapping-key-to-the-header-core)
supersedes the local wrap derivation below. The three DEK-derived outputs retain their original definitions.

**Status:** accepted (2026-10-18) — resolves [Q32](architecture.md#16-open-questions) and the
format half of [Q27](architecture.md#16-open-questions); amends
[ADR-0008](#adr-0008-collapse-indistinguishable-failures-into-one-error); the header layout is in
[ADR-0028](#adr-0028-a-typed-bounded-custody-record-replaces-the-fixed-80-byte-block)

**Context.** The body was encrypted directly under the DEK, with a random 7-byte nonce prefix
stored in the header. Two weaknesses followed. Nonce uniqueness depended entirely on DEK
freshness (Q27). And AES-GCM is not key-committing: one ciphertext can be built to decrypt
validly under two keys (Albertini et al., *How to Abuse and Fix Authenticated Encryption Without
Key Commitment*, USENIX Security 2022). Established formats derive a per-file key from a random
salt instead:
- age: `HKDF-SHA-256(file key, 16-byte nonce, "payload")`.
- Tink's AES-GCM-HKDF streaming: `HKDF(key, salt, associated data)`.
- The AWS Encryption SDK's committing suites: a 256-bit random message ID as HKDF salt, plus a
  32-byte key commitment stored in the header.

**Decision.**
```
salt         = 32 random bytes per file                                         (header)
body_key     = HKDF-SHA256(ikm=DEK, salt=salt, info="aegis-body-key-v1",     L=32)
nonce_prefix = HKDF-SHA256(ikm=DEK, salt=salt, info="aegis-nonce-prefix-v1", L=7)
commitment   = HKDF-SHA256(ikm=DEK, salt=salt, info="aegis-commitment-v1",   L=32)  (header)
```
- Readers recompute `commitment` and compare it, in constant time, before decrypting a single
  chunk. A mismatch raises the new `KeyMismatch`, a subclass of `UnsealFailed`.
- The chunk nonce keeps its layout (`nonce_prefix ‖ counter ‖ last_flag`); the prefix is derived,
  no longer stored.
- The local DEK wrap derives its key from the same salt:
  `HKDF-SHA256(ikm=KEK, salt=salt, info="aegis-dek-wrap-v1")`.

**Why.**
- *Nonces.* A repeated DEK still yields a different body key and prefix in every file, so nonce
  uniqueness rests on a 256-bit salt (birthday bound 2¹²⁸), not on anyone's diligence.
- *Commitment.* Two DEKs with the same commitment would need an HMAC-SHA256 collision. The body
  key comes from the same extract, and the chunk AAD covers the commitment, so a header pins
  exactly one key.
- *Errors.* With the key verified up front, a wrong key becomes distinguishable from a wrong
  context. ADR-0008's rule — a class of its own only for what is genuinely distinguishable — now
  gives `KeyMismatch` a class, and a failing chunk no longer lists "wrong key" among its causes.
- *Multi-key hardening.* The derived prefix is secret and different in every file, the way TLS
  1.3 randomizes per-connection nonces.
- *Cost.* Three HKDF derivations and one comparison per file, in microseconds; nothing per chunk.

**Alternatives considered.**
- *A dedicated committing AEAD construction.* New to this project; the KDF commitment is the
  deployed, reviewed pattern.
- *Keep a stored random prefix as well, as Tink does.* Redundant once the key is unique per file.
- *Commit through a header MAC, as age does.* Equivalent strength, but needs a second key and a
  MAC over bytes that rotation rewrites.

**Consequences.** The header gains a 32-byte salt and a 32-byte commitment and loses the 7-byte
nonce prefix (ADR-0028). One new error class. The frozen vectors pin the three derived values.

## ADR-0028: A typed, bounded custody record replaces the fixed 80-byte block

**Status:** accepted (2026-10-18) — resolves [Q29](architecture.md#16-open-questions) and
[Q25](architecture.md#16-open-questions); supersedes [ADR-0004](#adr-0004-a-fixed-size-94-byte-header),
[ADR-0014](#adr-0014-chunk-aad-covers-the-immutable-header-core-only) (its header core) and
[ADR-0017](#adr-0017-strict-header-validation-reserved-bits-and-custody-zeros); core amended by
[ADR-0074](#adr-0074-bind-each-file-to-its-context-in-the-header)

**Context.** The header was a fixed 94 bytes, with an 80-byte custody block (`kek_id` 16, `salt`
16, `wrapped_dek` 48) whose meaning was the local-KEK wrap. Forty-eight bytes hold a 32-byte key
and its tag and nothing else:
- any AES-GCM wrap with a random IV needs at least 60 bytes;
- a KMS wrap also carries key and version identifiers;
- an RSA wrap from an HSM or Azure Key Vault is 256–512 bytes.

Nothing in the header said which kind of custody a file used. "Implement `KeySource` over your
KMS" ([product.md § 5](product.md#5-how-it-compares)) could only be done by re-implementing Aegis'
own wrap around the KMS.

**Decision.** The header is a fixed 73-byte core followed by a custody record whose length the
core declares:
```
core (immutable; inside every chunk's AAD)
  magic 4 · version 1 · suite 1 · custody 1 · salt 32 · commitment 32 · custody_len 2
custody record (custody_len bytes; rewritten by rotation)
  key_id 16 · payload_len 2 · payload · zero padding
```
- `custody` is `0x00` caller-held (no record, `custody_len = 0`), `0x01` local KEK
  (`custody_len = 66`, `payload_len = 48`), or `0x02` external (`19 ≤ custody_len ≤ 4096`, payload
  opaque to the format, padding zero).
- The record is bound to the core. Local wraps use `SHA256("aegis-custody-v1\x00" ‖ core) ‖
  key_id` as AAD; external sources receive the same digest and should bind it.
- Readers reject with `MalformedHeader` an unknown custody byte, a `custody_len` or `payload_len`
  outside these rules, non-zero padding, and an all-zero `key_id`.

**Why.**
- *KMS fits.* Any wrap up to 4 KiB, identifiers included, fits without a format change, so an
  `aegis-kms-aws` package becomes possible after 1.0.
- *Rotation stays in place.* `custody_len` is in the immutable core and a source's capacity is
  fixed, so re-wrapping writes the same number of bytes at the same offset.
- *Strictness survives.* The length is authenticated, padding must be zero, and every field has
  exactly one valid encoding. Allocation is bounded at 4 096 bytes and checked before reading.
- *Size.* Caller-held files shrink to a 73-byte header; local-KEK headers grow to 139 bytes.

**Alternatives considered.**
- *A fixed custody area of 256 or 640 bytes.* The simplest parse, but 170–570 wasted bytes in
  every local-KEK file, and still too small for some wraps.
- *A TLV header.* Flexible, with an unbounded parser surface — what ADR-0004 rightly refused.
- *Drop the KMS promise from 1.0.* Honest, but the strongest custody option would then need a
  format v2.
- *Detached custody, with the record stored in a database row.* Useful for the Django adapter
  and expressible later on top of the caller-held layout; see [dev/v2-django.md](dev/v2-django.md).

**Consequences.**
- Moving a file to another custody kind, or to a source with a different capacity, changes the
  core and needs a re-seal. Rotation within a kind stays in place.
- `inspect` reads the core, then the record.
- The negative vectors gain one case per rule, which closes Q25.

## ADR-0029: Local key sources: `EnvKey`, `FileKey` and `BytesKey`, with an entropy floor

**Status:** accepted (2026-10-18) — resolves [Q28](architecture.md#16-open-questions),
[Q33](architecture.md#16-open-questions) and [Q37](architecture.md#16-open-questions); extends
[ADR-0015](#adr-0015-keks-in-environment-variables-are-base64)

**Context.**
- *`EnvKey` was the only bundled source.*
  - The environment is inherited by every child process: `subprocess` passes it on unless
    `env=` is given. Apps that store files are the ones that run ImageMagick, ffmpeg or a virus
    scanner.
  - It is readable through `/proc/<pid>/environ` by anything that can read the process's files,
    so a path-traversal bug yields the KEK without code execution. proc(5) documents that this
    file holds the *initial* environment, so deleting the variable at runtime does not remove it.
- *security.md recommended "a secret manager"*, whose SDK hands the application bytes, not an
  environment variable.
- *usage.md told caller-held users to "derive a key with Argon2id and pass it as the caller
  key".* That was impossible, since `seal` generates the caller key. Had it been possible, one
  derived key would have encrypted every file directly.

**Decision.**
- Three local-KEK sources, with one signature and one behaviour:
  ```python
  EnvKey("AEGIS_MASTER_KEY")                 # base64 in an environment variable
  FileKey("/run/secrets/aegis_master_key")   # base64 in a file: Docker, Kubernetes, systemd secrets
  BytesKey(kek)                              # 32 bytes from a secret manager, a KDF or a test
  # each also takes primary=…, previous=[…] for rotation
  ```
- `FileKey` reads strict base64 ([ADR-0015](#adr-0015-keks-in-environment-variables-are-base64))
  and tolerates one trailing `\n` or `\r\n`. All three read their keys once, at construction.
- Every KEK is checked at construction: 32 bytes, no duplicates, and an entropy floor. A KEK is
  rejected if every byte is printable ASCII or if fewer than 16 byte values are distinct. A key
  from a CSPRNG trips this with probability below 2 × 10⁻¹⁴; a base64-encoded passphrase trips it
  every time. The failure is a `ConfigurationError` that shows how to generate a key.
- A password-derived key is a **KEK**: `BytesKey(argon2id(password, salt))` wraps a fresh DEK per
  file. A caller key is never reused as a DEK.

**Why.**
- *Files over environment.* A mounted secret is not inherited by child processes and is not
  copied into crash reports or orchestrator manifests. It is the documented secret channel of
  Docker, Kubernetes and systemd.
- *Bytes for everything else.* Secret-manager SDKs and test fixtures produce bytes. Making them
  write a base64 environment variable first would be a regression in both safety and ease.
- *The entropy floor* catches, at startup, the one mistake a length check cannot.

**Alternatives considered.**
- *Scrub the variable from `os.environ` after reading.* It stops inheritance but not
  `/proc/<pid>/environ`, and it breaks re-exec (autoreloaders) and re-construction.
- *One class with `from_env`/`from_file` constructors.* Equivalent, and it renames a documented
  API for no gain.

**Consequences.** Three public names instead of one. [security.md § 5](security.md#5-key-management)
ranks them: external custody first, then `FileKey` or `BytesKey`, then `EnvKey`. The CLI gains
`--key-file` ([ADR-0036](#adr-0036-inspect-and-the-cli-contract)).

## ADR-0030: How a reader classifies truncation, and when a final chunk may be empty

**Status:** accepted (2026-10-18) — resolves [Q30](architecture.md#16-open-questions) and
[Q31](architecture.md#16-open-questions); amends [ADR-0008](#adr-0008-collapse-indistinguishable-failures-into-one-error)
and [ADR-0016](#adr-0016-a-zero-length-plaintext-still-produces-one-chunk)

**Context.**
- *The closing rule never ran.* The unsealing loop decrypted the final block only with
  `last=True`, so its rule — "a stream that ends after a chunk marked last=False raises
  TruncatedFile" — was unreachable.
- *Docs promised more than the spec delivered.* As specified, `TruncatedFile` came out only for a
  bare header or a 1–15-byte remainder. A cut at a chunk boundary or inside a chunk raised
  `UnsealFailed`, while tests.md and security.md promised `TruncatedFile` at any offset.
- *Two encodings of one plaintext.* The writer never emits an empty final chunk after a full
  one, but the reader accepted it.

**Decision.** A reader classifies the end of the body as follows:

| Final block | Outcome |
|---|---|
| none — the body is empty | `TruncatedFile` |
| 1–15 bytes | `TruncatedFile` — no chunk is shorter than 16 bytes |
| 65 552 bytes that fail as final but authenticate as non-final | `TruncatedFile` — cut at a chunk boundary; that chunk is not emitted |
| anything else that fails | `UnsealFailed` — a cut inside a chunk is indistinguishable from corruption |
| a final chunk with 0 plaintext bytes at counter > 0 | `UnsealFailed` — non-canonical |

A final chunk may be empty only when the whole plaintext is empty. This is age's rule ("MUST NOT
be empty unless the whole payload is empty").

**Why.** Every `TruncatedFile` above is something the reader proves, not guesses. The retry costs
one extra GCM operation, only on a failing file, and gives an attacker one extra forgery attempt
at 2⁻¹²⁸. Calling a cut inside a chunk `TruncatedFile` would be exactly the guess ADR-0008
forbids. Tink's specification gives the same warning: do not let users confuse end of file with a
decryption error.

**Consequences.** Seekable readers apply the same table to the last chunk when they open
([ADR-0032](#adr-0032-pull-style-readers-vaultsealed-and-vaultunsealed-seekable-when-the-source-is)).
The negative vectors gain a boundary truncation and an empty trailing chunk. The adversarial
suite expects `TruncatedFile` only where this table promises it, and `UnsealFailed` or
`TruncatedFile` elsewhere.

## ADR-0031: The stream I/O contract: full segments, full writes, blocking streams

**Status:** accepted (2026-10-18) — resolves [Q36](architecture.md#16-open-questions)

**Context.** Sealing said "for each 65536-byte segment", and the API accepts sockets, pipes and
raw streams. Python's `io` documentation says:
- `RawIOBase.read` returns fewer bytes than asked whenever the system call does, and `None` when
  the stream is non-blocking;
- for `BufferedIOBase.read`, "less than size bytes being returned does not imply that EOF is
  imminent";
- `RawIOBase.write` may write fewer bytes than it is given.

An implementation that treats each `read()` result as a segment writes short non-final chunks.
The reader expects 65 552-byte chunks, so such a file never opens again — and every test used
`BytesIO`, which never reads short.

**Decision.**
- Segment boundaries are byte counts. A writer fills every segment to exactly 65 536 bytes,
  looping over short reads; only end of stream ends a segment early.
- Every write loops until all bytes are accepted.
- The following raise `UsageError`: `None` from `read` or `write` (a non-blocking stream), a
  `read` that returns more bytes than asked, and a non-`bytes` result (a text stream).
- The property tests seal from a source that returns random short reads, single bytes included,
  into a sink that accepts partial writes, and compare the result with a `BytesIO` run.

**Consequences.** A few lines in `stream.py`'s I/O helpers and one property test. Silently
producing unreadable files is ruled out by construction.

## ADR-0032: Pull-style readers: `Vault.sealed` and `Vault.unsealed`, seekable when the source is

**Status:** accepted (2026-10-18) — resolves [Q38](architecture.md#16-open-questions) and
[Q40](architecture.md#16-open-questions); amends [ADR-0003](#adr-0003-streaming-first-and-synchronous);
amended by [ADR-0070](#adr-0070-read-one-block-ahead)

**Context.**
- *Push-only API, pull-based consumers.* `seal(src, dst)` writes into a stream the caller owns,
  but most consumers pull: Django's `Storage.save` and `FileResponse`, boto3's `upload_fileobj`,
  Starlette's `StreamingResponse`.
- *Bridging was costly.* Joining push to pull takes a thread and a pipe, or a temporary copy, and
  the dogfood rule keeps adapters out of `stream.py`'s iterators.
- *No random access.* The format already allows it — fixed chunk size, nonce computable from the
  index — but nothing exposed it. HTTP Range requests, media seeking and libraries that seek
  (`zipfile`, Pillow, PDF readers) had to decrypt whole files first.

**Decision.**
```python
reader = vault.sealed(src, context=…)              # read() returns the sealed container
receipt = reader.receipt                            # once the reader has been read to the end

reader = vault.unsealed(src, context=…, key=None)   # read() returns plaintext
reader.size                                         # authenticated size if src is seekable, else None
```
- Both are binary `io.RawIOBase` readers with `read`, `readinto`, `chunks(size=65536)` and `close`.
  Each holds at most one segment, is not thread-safe, and owns its source: closing the reader
  closes the source, as `io` wrappers do.
- `chunks()` yields up to 64 KiB at a time and closes the reader when it is exhausted or
  abandoned, so it can go straight into a streaming response.
- Readers have no `name` attribute. Frameworks derive `Content-Length` from a file's name, and the
  ciphertext's size would be wrong.
- `unsealed` parses the header, recovers the key and checks the commitment when called, so
  `UnknownKek`, `KeyMismatch` and format errors surface before the first read.
- When `src` is seekable, `unsealed` locates and authenticates the **final chunk at open**
  ([ADR-0030](#adr-0030-how-a-reader-classifies-truncation-and-when-a-final-chunk-may-be-empty)'s
  table). Its `size` is then authenticated, and truncation is detected before any byte is
  returned. The reader supports `seek` and `tell`, and a read decrypts only the chunks it covers.
- When `src` is not seekable, the reader is forward-only and keeps the streaming trust boundary of
  [security.md § 6](security.md#6-the-streaming-trust-boundary).

**Why.** A file-like object is the interface most of Python accepts, and an iterator is one call
away (`chunks()`). Seekable sources lose the trust boundary entirely, for the price of one extra
chunk at open. Tink's specification allows random access on the same principle: never confuse
end of file with a decryption error.

**Alternatives considered.**
- *Iterators only.* Easy to stream into HTTP, awkward for every API that wants `read()`.
- *An async API.* [ADR-0007](#adr-0007-no-async-api-in-10) holds: an async server can hand one
  chunk read at a time to a thread ([usage.md § 10](usage.md#10-django-and-other-web-frameworks)),
  and the Django adapter will ship that bridge ([dev/v2-django.md](dev/v2-django.md)).

**Consequences.** A new module, `readers.py`, on top of `stream.py`'s chunk primitives, which take
an explicit index and `last` flag. The memory invariants (P3) and a random-access property test
cover both readers.

## ADR-0033: Context values must have an exactly accepted type

**Status:** accepted (2026-10-18) — resolves [Q45](architecture.md#16-open-questions)

**Context.** The canonical encoding accepts `str`, `bytes`, `int`, `bool` and `None`, and rejects
`Enum`. But `IntEnum` and `IntFlag` are `int`s, and `StrEnum` and Django's `SafeString` are `str`s,
so an `isinstance` check would accept them silently — and a subclass can change how it encodes.
Moving from `isinstance` to exact checks after 1.0 would turn working contexts into errors.

**Decision.**
- Keys must be exactly `str`. Values must be exactly `str`, `bytes`, `int`, `bool` or `None`,
  checked with `type(v) is …`, `bool` before `int`.
- Subclasses, `bytearray` and `memoryview` raise `UsageError`, naming the type and the conversion
  to write (`int(v)`, `str(v)`, `bytes(v)`).
- The context itself may be any `Mapping`.

**Why.** The encoding is a cryptographic input that must reproduce for years. It should depend on
values, not on class hierarchies. "The library never guesses"
([file-format.md § 5](file-format.md#5-canonical-serialization-of-context)) applies to types as
much as to floats.

**Consequences.** One rule in `context.py`, and a table of rejected subclasses in the unit tests.

## ADR-0034: The Django adapter moves to V2

**Status:** accepted (2026-10-18) — moves [Q4, Q16, Q39, Q41 and Q42](architecture.md#16-open-questions)
to [dev/v2-django.md](dev/v2-django.md)

**Context.** The adapter carried two open questions: Q4 (unsaved instances) and Q16 (how the
field gets its vault). The review of 2026-10-18 added structural ones:
- bridging Django's pull-based storage and responses (Q38, now solved in the core);
- ASGI materialising synchronous iterators (Q39) — Django's documentation says such an iterator
  "must be fully-consumed, which defeats the purpose";
- a default context that binds only to the owner (Q41);
- storage names, `FieldFile.url`, an authorized decrypting view, and migrating existing plaintext
  files (Q42).

Each needs design, tests against several Django versions and storage backends, and a security
review of its own.

**Decision.** 1.0 ships no `aegis.contrib.django` and no `[django]` extra. Milestone M7 leaves the
1.0 path. The adapter is planned in [dev/v2-django.md](dev/v2-django.md), which records the decisions
already taken and the questions still open. 1.0 documents how to use the core from Django with
the public readers ([usage.md § 10](usage.md#10-django-and-other-web-frameworks)).

**Why.** The core's guarantees do not depend on the adapter, and the adapter depends on core APIs
— readers, seekable decryption, `inspect` — that only exist from M3. Building it after 1.0 lets it
dogfood a frozen, reviewed core instead of steering it.

**Consequences.** A smaller 1.0: no Django in the CI matrix, the stack or the dependency surface.
"V2" names a product phase, not a format version. The adapter is additive, so under SemVer it can
ship as a 1.x minor release.

## ADR-0035: Rotation: write path, torn-write journal, public calls, recursive runs

**Status:** accepted (2026-10-18) — resolves [Q8, Q9, Q11, Q15 and Q43](architecture.md#16-open-questions);
amended by [ADR-0077](#adr-0077-keep-recovery-evidence-and-sync-to-the-medium)

**Context.** Rotation was specified as one 80-byte `pwrite` per file. That left five gaps:
- `pwrite` does not exist on Windows (Q8).
- A power loss mid-write could leave a half-old, half-new custody block that opens under neither
  key (Q9).
- No public call existed for the CLI to dogfood (Q11).
- Recursive runs over mixed directories were undefined (Q15).
- Throughput was advertised per terabyte (Q43).

**Decision.**
- **Calls.**
  - `vault.rotate(path) -> RotationResult` rewrites a local file in place.
  - `vault.rewrap(src, dst) -> RotationResult` streams a container to a new destination with the
    custody record re-wrapped and the body copied byte for byte, never decrypted. This is the
    rotation path for object stores, which cannot overwrite part of an object.
  - `RotationResult` carries `outcome` (`rotated`, `already_current`, `skipped_caller_held`) and
    `recovered` (a leftover journal was applied first).
- **Write path (Q8).** `os.pwrite` where it exists. Elsewhere, open `r+b`, seek to offset 73 and
  issue one write. `fsync` in both cases.
- **Torn writes (Q9, option 3).**
  1. Before overwriting, write a journal `<file>.aegis-rotate` = `"aegis-rotate-v1\x00" ‖
     u16be(custody_len) ‖ old record ‖ SHA-256 of the preceding bytes`. Create it exclusively and
     `fsync` it and, on POSIX, its directory.
  2. Write the new record, `fsync` the file, delete the journal.
  3. Every rotation first looks for a leftover journal:
     - a bad checksum means the file was never touched, so the journal is deleted;
     - otherwise the record that opens under a configured key and passes the commitment check is
       kept, whether it is the one on disk or the journaled one, and restored if needed.
- **Checks before writing.** Rotation recovers the DEK and verifies the commitment first.
  `UnknownKek` and `KeyMismatch` leave the file untouched. A source whose capacity no longer
  matches the file's `custody_len` gets `UsageError`: re-seal instead.
- **Recursive runs (Q15).**
  - Caller-held files, non-Aegis files and, from the CLI, external-custody files each get one
    report line and do not fail the run.
  - Per-file errors are reported and the run continues; a summary ends the output.
  - The exit code is 0 when nothing failed, otherwise the first failure's code; `--fail-fast`
    stops at that failure.
- **Claims (Q43).** Rotation cost is per file — a few `fsync`s each — not per terabyte. The "10 TB
  in minutes" lines are withdrawn.

**Why.** Option 3 keeps the format strict — no second, possibly torn record that readers would
have to tolerate — and costs nothing outside rotation. `rewrap` gives object stores the same
"never re-encrypt the body" property without pretending objects can be edited in place.

**Alternatives considered.** Option 1 (document and accept) moves the risk to users. Option 2
(rewrite whole files) is `rewrap`, kept for object stores, where it is the only choice. Option 4
(two custody records in the format) would make readers accept a record that does not
authenticate.

**Consequences.**
- P7 counts the I/O on the target file and names the journal separately.
- A reader that races the record write may fail once and succeed on retry;
  [usage.md § 8](usage.md#8-rotating-your-master-key) says so.

## ADR-0036: `inspect` and the CLI contract

**Status:** accepted (2026-10-18) — resolves [Q10, Q13, Q14 and Q24](architecture.md#16-open-questions)

**Context.** The CLI had no public call behind `aegis inspect` (Q10). It also had no way to
receive keys without exposing them on argv or a standard stream (Q13), could express only `str`
and `int` contexts (Q14), and printed size-derived numbers as if they were authenticated (Q24).

**Decision.**
- **`aegis.inspect(src) -> FileInfo` (Q10, Q24).**
  - Fields: `version`, `suite`, `custody`, `key_id` (or `None`), `header_size`, and the
    size-derived `container_size`, `chunks`, `plaintext_size` and `size_consistent`.
  - It never takes a key and never decrypts. A seekable source is measured; a non-seekable one is
    read to its end without decryption.
  - Derived numbers are labelled unauthenticated wherever they are shown. An impossible size — a
    body of 0–15 bytes, or a remainder of 1–15 bytes — sets `size_consistent=False`.
- **Keys (Q13).**
  - `--key-env NAME` (default `AEGIS_MASTER_KEY`) or `--key-file PATH` selects the primary KEK;
    `--previous-env NAME` and `--previous-file PATH` may repeat.
  - Caller-held: `seal --caller-held --key-out PATH`, where the file is created exclusively with
    mode `0600` on POSIX, and `unseal --key-in PATH`.
  - Key bytes never appear on argv or on a standard stream.
- **Context (Q14).** `--context k=v` (`str`), `--context-int k=v`, `--context-hex k=HEX`
  (`bytes`), `--context-bool k=true|false` and `--context-null k` cover every type the library
  accepts.
- **External custody.** The CLI cannot hold a `KeySource`. It inspects such files, and `rotate`
  reports them as skipped.

**Consequences.** [architecture.md § 12](architecture.md#12-the-cli) and
[usage.md § 9](usage.md#9-cli) carry the full contract. Exit codes are unchanged; `KeyMismatch`
exits 1 like every `UnsealFailed`.

## ADR-0037: Smaller resolutions

**Status:** accepted (2026-10-18) — resolves [Q7, Q17–Q23, Q26 and Q46](architecture.md#16-open-questions)

| Q | Decision |
|---|---|
| Q7 | `Receipt.key_id` ships in 1.0: the 16-byte id of the key that wrapped the DEK, `None` when caller-held. |
| Q17 | `.hypothesis/` is git-ignored. Every failure Hypothesis finds is pinned as an explicit `@example(...)` on the property it broke. |
| Q18 | M0 configures the pending trusted publisher and immediately publishes a `0.0.0` placeholder through `release.yml`; that is what reserves the name, and it proves the publishing path. |
| Q19 | Review of [file-format.md](file-format.md) is requested now — after this revision, before M2. Review of `stream.py` and `envelope.py` is requested when M2 closes. "Format review feedback triaged" gates M4; M8 stays the final pass. |
| Q20 | Header errors follow the bytes that actually arrive. An empty stream or a magic mismatch is `NotAnAegisFile`; a matching prefix that ends early is `MalformedHeader`. Version and suite are checked as soon as their bytes exist, before the rest of the header is required. |
| Q21 | `unseal_to_path` writes a temporary file in the destination directory (mode `0600`), `fsync`s it, `os.replace`s it, then `fsync`s the directory on POSIX. Windows cannot sync a directory; there, the rename is as durable as the filesystem makes it, and the documentation says so. |
| Q22 | `MAX_CHUNKS = 2**32` lives in `stream.py` and is checked before each nonce in both directions. The writer raises `UsageError` (input larger than 256 TiB); the reader raises `UnsealFailed`. Tests lower it through a parameter. |
| Q23 | Every unseal entry point canonicalizes `context` and checks the call's custody arguments before reading a byte. |
| Q26 | Custody mismatches raise before any decryption. `UsageError`: a caller-held file opened by a server-custody vault, a server-custody file opened by `CallerHeld()`, `key=` passed to a server-custody vault, `CallerHeld()` without `key=`. `UnknownKek`, with `file_custody` set: a local-KEK file opened through a `KeySource`, or the reverse. |
| Q46 | `seal_bytes` on a `CallerHeld()` vault raises `UsageError`: it returns only the blob, so the key would be lost. Caller-held sealing goes through `seal` or `sealed`, whose `Receipt` carries the key. |

## ADR-0038: One maintainer: crypto review is written, not enforced at merge

**Status:** accepted (2026-10-19) — replaces the two-approval rule of
[contributing.md § 7](contributing.md#7-reviewing) for as long as the project has one maintainer

**Context.** [contributing.md § 7](contributing.md#7-reviewing) required two approvals, one from a
maintainer, on every change to `stream.py`, `envelope.py`, `format.py`, `keys.py`, `readers.py`,
`rotate.py` or the format. M0 was to enforce this with `CODEOWNERS` and a ruleset. GitHub counts
an approval only from someone with write access, and never counts the author's own. A pull
request by the maintainer would therefore need two other people with write access. Aegis is a
solo project. An academic advisor validates its direction but does not review pull requests.
Enforced as written, the rule would block every crypto change from M1 on.

**Decision.** While Aegis has one maintainer:

- The `main` ruleset requires a pull request, the `ci-ok` status check, linear history, and no
  force pushes or deletion. It requires **no approvals**.
- A pull request that touches a crypto path carries, in its description, the author's written
  answers to the six questions of [contributing.md § 7](contributing.md#7-reviewing).
- The independent reads that milestones already require stay required, done by someone other
  than the author and named in the pull request. These are the M2 line-by-line read of
  `stream.py` and `envelope.py` against `file-format.md`, and the M4 hand-check of the vectors.
  The reader is a public reviewer recruited through Q19, or anyone else willing to do it.
- The public review of [security.md § 4.1](security.md#41-the-accepted-risk) (Q19, and the M8
  final pass) remains a release blocker. It is the project's second pair of eyes.
- `CODEOWNERS` is still committed, naming the maintainer on the crypto paths. When a second
  person with write access joins, the ruleset gains required approvals and code-owner review on
  those paths, and a new ADR supersedes this one.
- [security.md § 10](security.md#10-audit-status) says, in plain words, that crypto changes are
  merged without a second approval.

**Why.** A required review that can never be satisfied is not a control. It gets bypassed, and a
bypass that becomes routine hides the one that matters. Written answers to fixed questions force
the author to check what a reviewer would check. Independent reads at the points where the format
and the construction are fixed put a second person where a mistake would be permanent. Saying so
in `security.md` keeps the guarantee honest.

**Consequences.** A crypto bug can reach `main` with only its author having read it. The
frozen vectors, the adversarial suite, the 100 % branch gates and the pre-freeze public review
are what catch it before a release. M2 and M4 cannot close until someone other than the author
has done their read.

**Rejected.**
- *Keep two approvals.* This needs two other people with write access, and the project has none.
- *Count the author as one of two.* This needs one other person with write access, and there is
  none either.
- *Require approvals and bypass them as admin.* This turns the rule into a formality that is
  broken on every crypto pull request.
- *Give write access to a reviewer who does not review.* This would satisfy the check without
  doing the review.

## ADR-0039: Milestone specs and plans are local working files

**Status:** accepted (2026-10-19) — reverses the "committed" part of the workflow rules of
2026-10-18

**Context.** The workflow rules of 2026-10-18 had each milestone's spec go to `docs/dev/specs/`
and its plans to `docs/dev/plans/`, committed with the work they describe. The first spec and
plan, for M0, showed what they are in practice. They are working scaffolding for the
superpowers skills: step-by-step commands, pinned SHAs, checklists ticked during execution,
drafts revised in conversation. They are not documentation a contributor or user reads.

**Decision.** Specs go to `docs/dev/superpowers/specs/YYYY-MM-DD-mN-<topic>-design.md` and plans
to `docs/dev/superpowers/plans/YYYY-MM-DD-mN-<k>-<topic>.md`. `docs/dev/superpowers/` is
git-ignored, like `docs/dev/notes.md` and `docs/dev/diary/`. The gates do not change: a spec and
its plans are still written with superpowers and approved by the author before any code.

**Why.** Everything a spec decides that outlives its milestone already has to reach the
normative documents. A new or changed decision becomes an ADR, and every affected document is
edited in the same change. Committing the spec as well would keep a second, non-normative copy
of those decisions that drifts from the documents. The plans' value ends when their milestone
closes.

**Consequences.**
- The repository's history shows the decisions (ADRs, document edits) and the evidence (the
  failing and passing outputs quoted in each pull request), not the working drafts.
- A spec decision that never reaches an ADR or a document is lost when the local files are.
  Closing a milestone therefore includes checking that every decision of its spec has landed.
- No committed document links to a spec or a plan.

**Rejected.** *Commit them in `docs/dev/specs/` and `docs/dev/plans/`* (the previous rule):
non-normative duplicates of the documents. *Keep them outside the repository:* the superpowers
skills and the rules expect a stable path inside it.

## ADR-0040: The floor job installs the published floors, not the lock

**Status:** accepted (2026-10-26) — amends the floor-job line of
[ADR-0024](#adr-0024-uv-for-development-and-ci)

**Context.** ADR-0024 made the dependency-floor job `uv sync --resolution lowest-direct`. `uv`
resolves one lock for the project and every dependency group together, so a requirement of a
development tool constrains the runtime dependencies inside it. While M0's CI was being built
(2026-10-26), `mutmut 3.8.0` was found to require `click>=8.4.2`. `uv sync --resolution
lowest-direct` therefore installed `click 8.4.2`, while the published metadata promises
`click>=8.1`. The job would have tested a floor that users are not given, and passed.

**Decision.**
- A `test` dependency group holds only what the suite itself runs: `pytest`, `hypothesis` and
  `mypy`. The `dev` group includes it (`{ include-group = "test" }`), so `uv sync` is unchanged.
- The floor job runs `uv venv`, then
  `uv pip install --resolution lowest-direct -e ".[cli]" --group test`, and prints the
  `cryptography` and `click` versions it got before running the suite. `uv pip install`
  resolves only the requirements it is given, as a user's `pip install "aegis-voynan[cli]"`
  does, with the lock out of the picture.
- Every other CI job still runs `uv sync --locked`.

**Why.** Verified in a scratch copy on 2026-10-26: `uv sync --resolution lowest-direct` gave
`cryptography 44.0.0` and `click 8.4.2`. The `uv pip` form gave `cryptography 44.0.0`,
`click 8.1.0`, `pytest 9.1.1`, `hypothesis 6.168.0` and `mypy 2.3.1`, and passed. A floor
test whose result depends on which linters we happen to use is not a floor test.

**Consequences.**
- The test tools also run at their declared floors in that job. A floor that breaks the suite
  is raised in `pyproject.toml`, like any other.
- A new tool the suite needs at run time joins `test`, not just `dev`. Otherwise the floor job
  fails, and that failure is what reminds us.

**Rejected.** *Keep `uv sync --resolution lowest-direct`:* it measures the lock, not the
metadata. *Raise the `click` floor to 8.4.2:* it would impose a linter's requirement on users.
*`[tool.uv] conflicts` between the CLI extra and `mutmut`:* it forks the lock to work around a
problem that `uv pip` does not have. *Hard-code the floors in the workflow:* they would drift
from `pyproject.toml`.

---

## ADR-0041: Keep public document paths and trace tested contracts

**Status:** accepted (2026-12-10)

**Context.** The published package and disclosure policy link to specific sections of
the format and security documentation. Review comments and milestone plans also cite
the consolidated decision log. The Voynan documentation scaffold groups material by
topic and can map a documented acceptance criterion to the pytest test that verifies it.

**Decision.** Keep the public documents and their anchors in place. Add topic indexes
for the library's readers, and use the scaffold's milestone briefs, acceptance criteria
and pytest markers to trace implemented behaviour. Start with the existing M0 suite.

**Why.** A reviewer can follow an old citation to the original text and use the
[testing guide](testing/trace-check.md) to find the evidence for a tested contract.

**Consequences.** The matrix is generated locally from the briefs, criteria and markers.
The consolidated ADRs remain addressable through this log. Moving each record into a
separate scaffold file would require maintaining compatibility for existing section links.

---

## ADR-0042: Parse exactly one header

**Status:** accepted (2026-12-11)

**Context.** [ADR-0028](#adr-0028-a-typed-bounded-custody-record-replaces-the-fixed-80-byte-block)
defines the boundary between header and body. The internal parser also needs a rule for a
buffer that crosses that boundary. Both inspection and rotation must leave the body unread
([P7 and P9](performance.md#3-objectives)).

**Decision.** `Header.from_bytes(data)` accepts exactly the 73-byte core and the
`custody_len` bytes it declares. After the early checks of
[file-format.md § 6.2](file-format.md#62-unsealing), a short or oversized header buffer
raises `MalformedHeader`. The caller handles I/O and can validate the core separately
before requesting the record.

**Why.** A parser that accepts a header prefix and reports a consumed length also works
on a complete file in memory. It can hide an accidental overread if the caller discards
the remainder. Requiring an exact buffer makes that mistake visible on a forward-only source.

**Consequences.** A reader keeps body bytes for chunk processing. The parser never sees
them on a correct call. A valid header alone says nothing about the presence or validity
of the body. The v1 bytes, public API and error precedence stay unchanged. See
[the read flow](architecture.md#52-unseal) and [the parser tests](tests.md#7-unit-tests-worth-naming).

---

## ADR-0043: Bind the local wrapping key to the header core

**Status:** accepted (2026-12-12). Amends the local wrap in
[ADR-0027](#adr-0027-a-per-file-salt-drives-the-key-schedule-and-the-header-commits-to-the-key).

**Context.** Format review finding A1 identified a difference between sealing and rotation.
Sealing draws a fresh salt. Rotation and rewrap read the salt from an existing header.
Two input files can therefore carry the same salt and different committed DEKs. With the
original derivation, wrapping both under the same destination KEK would use the same GCM
key and nonce for different plaintexts.

**Decision.** For local custody, derive the 32-byte wrapping key with HKDF-SHA256 from
the KEK and the file salt. Set `info` to `b"aegis-dek-wrap-v1" ‖ custody_aad`, where
`custody_aad = SHA256(b"aegis-custody-v1\x00" ‖ header_core)`. Append the raw 32-byte
digest directly to the ASCII label. Local wrap and unwrap use the same derivation.
The GCM nonce is twelve zero bytes and its associated data is `custody_aad ‖ kek_id`.
[Format § 3.3](file-format.md#33-local-kek-custody-custody--0x01)

**Why.** The core includes the DEK commitment. Even with a repeated salt, different
committed DEKs give different derivation inputs, subject to collision resistance.
Rewrapping a verified DEK under the same KEK and core reproduces identical GCM inputs.
Reusing the digest already computed for custody adds no stored field. A nonce-misuse-resistant
AEAD would introduce another primitive and backend support requirement.
[HKDF context binding, RFC 5869 § 3.2](https://www.rfc-editor.org/rfc/rfc5869.html#section-3.2)
and [GCM IV uniqueness, NIST SP 800-38D § 8](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf)

**Consequences.** The 48-byte local payload changes before the M4 freeze. The local
record occupies 66 bytes under version and suite `0x01`. M2 will pin the revised wrap
bytes for two distinct committed DEKs under a common salt and KEK. M4 will freeze the
full container vectors. This amendment applies only to local custody.

---

## ADR-0044: Defer further public format review requests

**Status:** accepted (2026-12-12). Amends the pre-M2 timing of Q19 in ADR-0037.

**Context.** The maintainer reported that the public posts had received no replies.
The independent agent reviewed the v1 format specification at `fcf4f57` on
2026-10-19. Its report covers the format design. A1 led to ADR-0043.

**Decision.** Defer further public format review requests indefinitely. Proceed
with M2 using the collected agent review, the accepted decisions and the normative
format. No external reply or renewed solicitation is a prerequisite for implementation.

**Consequences.** Keep the remaining format findings in the M4 triage. The review
predates the crypto modules. Record their implementation review separately under
ADR-0038 and retain the published release review requirements.

---

## ADR-0045: Reject invalid write counts

**Status:** accepted (2026-12-12) in the M2 stream plan. Clarifies ADR-0031.

**Context.** ADR-0031 requires writers to drain partial writes and treats
`None` as a stream error. A sink can also report zero progress or a count
larger than the buffer it received.

**Decision.** For each nonempty write, advance by the integer count returned
only when it is in the range `1..remaining`. Raise `UsageError` otherwise.

**Why and consequences.** Retrying zero can loop forever. Accepting an excessive
count can silently drop bytes. Positive partial writes still drain the entire
buffer. The rule concerns the caller's I/O contract and changes no v1 byte.
[Stream criteria](stories/US-008-authenticated-stream.md)

---

## ADR-0046: Export `RotationResult` at M3

**Status:** accepted (2026-12-13) during M3 spec review.

**Context.** M3 delivers the top-level names in the [public API](architecture.md#22-the-public-api).
That list includes the frozen result of rotation, whose file operations belong to M5.

**Decision.** M3 exports `aegis.RotationResult` with the `outcome` and `recovered`
fields defined by [ADR-0035](#adr-0035-rotation-write-path-torn-write-journal-public-calls-recursive-runs).
M5 implements `Vault.rotate` and `Vault.rewrap` and returns that record from both.

**Why and consequences.** Publishing the type in M3 lets callers import it and lets
the M3 package tests verify the public names. M5 can then test the actual outcomes
and journal recovery against the existing type. Deferring the type would leave the
M3 exports incomplete. Bringing the operations forward would move rotation ahead of
the M4 format freeze. [Roadmap](roadmap.md)

---

## ADR-0047: Define inspection, provider and reader results

**Status:** accepted (2026-12-13) during M3 plan review; amended by
[ADR-0076](#adr-0076-check-a-new-wrap-before-it-replaces-the-old-one)

**Context.** The v1 format defines possible file lengths, the external record and
how to verify a key. The Python interface also needs to represent missing results
and identify which party can correct a failed call.

**Decision.**

- [Inspection](usage.md#35-inspection) preserves the observed header and container
  lengths. For impossible body lengths, `FileInfo.size_consistent` is false and
  both `chunks` and `plaintext_size` are `None`. This includes a tag-only final
  chunk after a full chunk, a missing or short tag and a count above the v1 limit.
- [External custody](architecture.md#6-the-custody-seam) requires a 16-byte,
  nonzero key ID, integer capacity from 1 through 4,078 and callable `wrap` and
  `unwrap` methods. Invalid configuration raises `ConfigurationError`. A wrap
  must return bytes of length 1 through capacity. Otherwise Aegis raises
  `UsageError` before emitting a header. A recovered value other than 32 bytes
  raises `KeyMismatch(reason="unwrap")`. A 32-byte key that fails commitment
  raises `KeyMismatch(reason="commitment")`. Provider exceptions propagate.
- [Reader receipts](usage.md#34-the-readers) are available only after a successful
  read through EOF. Before that, including after early close, `receipt` is `None`.

**Why.** Zero is a legitimate plaintext size. Guessing a count from invalid
geometry would make an impossible container look plausible. Configuration and
wrap errors call for the application to fix its source. An invalid recovered key
must stop decryption before the body. Publishing a partial receipt would let an
abandoned operation look complete.

**Consequences.** Callers check for missing values. The alternatives of raising on
impossible lengths, treating provider outages as authentication failures and
raising on access to an unfinished receipt would lose useful inspection data,
hide operational failures or complicate ordinary reader state checks. These
choices leave the wire format and the M4 review of A2 and A3 unchanged.

---

## ADR-0048: Keep input and output streams independent

**Status:** accepted (2026-12-13) during M3 implementation review.

**Context.** Sealing writes a header before reading the plaintext. Using the
same stream for both arguments can therefore overwrite the input. Unsealing
into the input stream can append plaintext to a sealed container. A separate
question arises when an unsealed reader fails its final check at open.

**Decision.** `seal` and `unseal` reject `src is dst` with `UsageError` before any
I/O or random draws. Callers provide independent streams and retain ownership.
For pull operations, ownership passes to the reader only on successful open.
Closing or abandoning `chunks()` closes the reader even before the first read.
[Reader contract](#adr-0032-pull-style-readers-vaultsealed-and-vaultunsealed-seekable-when-the-source-is)

**Why.** A check by identity works on files, pipes and application streams.
Relying on callers alone risks silent data loss. Buffering the whole input to
permit in-place use would violate the memory contract. An unsuccessful open
must leave a caller-owned stream usable regardless of the point of failure.

**Consequences.** Different objects can still refer to the same storage.
The caller must prevent that aliasing. On a failed open the stream remains
open, but the caller may need to reposition it. See [usage](usage.md#34-the-readers).

---

## ADR-0049: Verify the wrapping key identified by the external record

**Status.** Accepted 2026-12-15 during M4 triage of finding A2. Amended by
[ADR-0076](#adr-0076-check-a-new-wrap-before-it-replaces-the-old-one).

**Context.** An external source advertises its current wrapping key through
`source.key_id`. Existing files may name an earlier key that the same provider
still manages. The core commits to the file's DEK. The mutable record describes
how to recover it. [Provider protocol](#adr-0026-the-library-draws-every-data-key-key-sources-only-wrap-and-unwrap)
and [custody record](#adr-0028-a-typed-bounded-custody-record-replaces-the-fixed-80-byte-block)

**Decision.** On open, Aegis passes the file's key ID, exact payload and custody
AAD to the provider. The provider must unwrap under the key named by that ID or
verify that the backend used that key before returning the DEK. The provider
defines which opaque representations it accepts for that key. Aegis checks the
record structure, recovered DEK length and commitment. The recommendation to
bind the core-derived AAD when the backend supports it also applies to previous
keys. [Format § 3.4](file-format.md#34-external-custody-custody--0x02)
and [provider errors](#adr-0047-define-inspection-provider-and-reader-results)

**Why.** The provider owns the mapping between file IDs and backend keys. Including
the ID in the external AAD would change the inputs passed to existing providers.
Adding a MAC would change the record layout. Either approach would still require
the provider to select the intended backend key.

**Consequences.** Aegis can reproduce the external record given the provider's
ID, capacity and returned payload. An implementation that needs a unique payload
encoding must specify it in the provider contract. Rotation may report a record
as current only after verified key selection, successful unwrap and commitment
validation. [Header validation](file-format.md#44-header-integrity-by-custody-mode)
and [rotation](file-format.md#64-rotation)

---

## ADR-0050: Classify a short tail after checking the preceding block

**Status.** Accepted at M4 for finding A3. Amends the EOF diagnosis in
[ADR-0030](#adr-0030-how-a-reader-classifies-truncation-and-when-a-final-chunk-may-be-empty).

**Context.** Sequential reading already authenticates a full block as non-final when
another byte follows. Seekable open used the length alone to classify a short tail.

**Decision.** An entire body shorter than a tag gives `TruncatedFile`. For a remainder
of 1–15 bytes after one or more full blocks, check the preceding block as non-final.
Successful authentication gives `TruncatedFile`. Failed authentication gives
`UnsealFailed`, including when the block was a valid final block. Check the chunk
limit before performing this diagnostic. [Random access](file-format.md#63-random-access)

**Why.** The extra authentication is needed only on a failing input. Requiring an
always-short final block would change the encoded size of valid exact multiples.

**Consequences.** For these endings and an otherwise valid prefix, seekable open and
sequential reading now agree on the exact exception. Valid seekable open still
authenticates one chunk. Sequential output may already include an authenticated prefix.

---

## ADR-0051: Retain suite 01 for the v1 reference vectors

**Status.** Accepted in M4 review triage, 2026-12-15. Its answer to A4 is amended by
[ADR-0074](#adr-0074-bind-each-file-to-its-context-in-the-header).

**Context.** A1 changed local key derivation in ADR-0043. ADR-0049 resolved
external custody (A2), and ADR-0050 resolved EOF classification (A3). The
remaining findings concern what an implementation can promise interoperably.

**Decision.** For A4 the commitment identifies the DEK and the chunk AAD binds
the caller's context. For A5 document sealing authority per custody mode and the
absence of sender identification. For A6 use UTF-8 byte ordering, a fixed external
test capacity and a private fixed-input writer. Keep the 32-byte salt, the exact
v1 KEK ID label and 16-byte tags. The file's original capacity bounds rotation,
and applications must coordinate concurrent readers of an in-place rewrite.

**Why.** A separate context commitment would change the immutable core. Switching
to a different streaming construction would change the suite, framing and errors.
The approved v1 contract calls for the existing encoding and key schedule.

**Consequences.** The vectors must exercise the ordering of supplementary Unicode
characters, full final chunks, external padding and local wrapping under ADR-0043.
A future version defines its own labels. [V1 format](file-format.md)

---

## ADR-0052: Accept the M4 vector review

**Status.** Accepted by the maintainer on 2026-12-19. Amends the M4 vector-review
clause of [ADR-0038](#adr-0038-one-maintainer-crypto-review-is-written-not-enforced-at-merge).

**Context.** ADR-0038 called for another person to check the v1 reference against
the format. Kaio Vinícios is the sole human reviewer for this validation. He reported
three AI reviews of the candidate and authorized closure on that basis.

**Decision.** Accept the maintainer's sign-off supported by those three reviews for
the v1 reference in commit `7eed2ec`. The [review record](dev/m4-vector-review.md)
identifies the human reviewer, the models and review method he reported, the SHA-256
of the exact JSON, and the independent byte comparison.

**Why.** The maintainer takes responsibility for accepting the reference. Recording
the reviewers' roles and the artifact digest lets contributors identify who approved
the bytes and reproduce the compatibility checks.

**Consequences.** The M4 validation step is closed. Cite the review record in the
freeze PR. The M2 implementation review, the M4 hosted matrix and the M8 public
review follow their respective [roadmap criteria](roadmap.md).

---

## ADR-0053: Always emit a complete copy on successful rewrap

**Status.** Accepted during M5 design review, 2026-12-19. Clarifies
[ADR-0035](#adr-0035-rotation-write-path-torn-write-journal-public-calls-recursive-runs).

**Context.** A file may already use the primary key or have no custody record.
The in-place operation has nothing to overwrite. A streaming caller still
needs to know whether it can publish the destination.

**Decision.** On success, `Vault.rewrap(src, dst)` writes the entire container
to a separate caller-owned stream. For `already_current` and `skipped_caller_held`
it copies every byte unchanged. For `rotated` only the custody record changes.
It always returns `recovered=False`. Reject identical stream objects before
I/O and finish header and custody checks before output. Leave both streams
open. [Stream ownership](#adr-0048-keep-input-and-output-streams-independent)

**Why.** Leaving the destination untouched would save a copy but could cause
callers to publish an empty object. A forward-only source has already yielded
its header when the outcome becomes known.

**Consequences.** Budget one pass for every successful call. Publication belongs
to the caller. A late I/O error may leave partial output. Copying the ciphertext
provides no assurance about body integrity. The v1 layout and the zero-write
behaviour of a fresh in-place no-op are unchanged. [Usage](usage.md#8-rotating-your-master-key)

---

## ADR-0054: Reconcile interrupted rotation before a new write

**Status.** Accepted during M5 design review, 2026-12-19. Clarifies
[ADR-0035](#adr-0035-rotation-write-path-torn-write-journal-public-calls-recursive-runs).
Amended by [ADR-0077](#adr-0077-keep-recovery-evidence-and-sync-to-the-medium).

**Context.** A crash can leave a journal alongside an intact old record, a torn
record or an already durable replacement. In the last case both records may open.

**Decision.** Callers serialize changes to the same file and reserve its
`.aegis-rotate` sibling. After checking the journal, prefer a verified on-disk
record. If only the saved record verifies against the immutable core, restore
it and sync the target before proceeding. Verification includes key selection,
unwrap and commitment. If neither verifies, keep the target and valid journal
and report the failure. Propagate operational errors. Keep the journal on
a short target write or failed target sync.

**Why.** Always restoring the old record could undo a completed rotation.
Trusting the on-disk record without verification would miss a torn write.
Exclusive journal creation alone cannot distinguish an active writer from a
crashed one.

**Consequences.** Successful reconciliation of a valid journal sets
`recovered=True`, even if only cleanup was needed. Discarding a bad checksum
does not set the flag. The outcome describes the rotation after recovery.
Applications still coordinate readers that need a consistent snapshot.
[Rotation](file-format.md#64-rotation) and [concurrency](architecture.md#8-concurrency)

---

## ADR-0055: Place rotation below the vault

**Status.** Accepted during M5 design review, 2026-12-19.

**Context.** The original module map put `vault.py` and `rotate.py` side by
side. The public methods and the [result type](#adr-0046-export-rotationresult-at-m3)
belong to the vault, while rotation needs some of the same operations as sealing
and opening.

**Decision.** Place `rotate.py` immediately below `vault.py`. The vault passes
the needed custody and stream operations down and constructs `RotationResult`.
Rotation owns the copy, journal and in-place write. It never imports the vault.

**Why.** A peer import would violate the layering rule. Duplicating provider
validation could let opening and rotation disagree about the same record.

**Consequences.** Keep the public exports unchanged. Test the permitted edge
and reject the reverse import. [Module map](architecture.md#2-module-map)
and [dependency diagram](diagrams.md#2-inside-the-package)

---

## ADR-0056: Diagnose an unusable rotation journal

**Status.** Accepted for M5, 2026-12-19. Clarifies
[ADR-0054](#adr-0054-reconcile-interrupted-rotation-before-a-new-write). Amended by
[ADR-0077](#adr-0077-keep-recovery-evidence-and-sync-to-the-medium).

**Context.** A crash can leave a partial journal. A complete journal can also
conflict with the core, or the two candidate records can fail in different ways.

**Decision.** Discard an incomplete journal or a failed checksum at the
reserved path. Only read a regular file within the v1 limit of 4,146 bytes.
Reject any other entry, or a checksum-valid journal with a wrong label,
empty record or inconsistent length, with `UsageError(field="path", reason="journal")`.
Preserve both files in these cases. If neither record verifies, retain both
and report the original on-disk error. Propagate operational failures immediately.

**Why.** Reporting the last verification failure would mask the file's own
diagnostic. Deleting a conflicting but complete journal could destroy evidence
needed to recover another file. The checksum detects incomplete writes and
cannot authorize restoration.

**Consequences.** Resolve a journal conflict before retrying. Keep both
keys available. The [v1 container](file-format.md#64-rotation) is unchanged.

---

## ADR-0057: Assess M5 on its own acceptance criteria

**Status.** Accepted by the maintainer on 2026-12-20.

**Context.** The working checklist put M5 after formal closure of M4. The
implementation and accepted [v1 reference](dev/m4-vector-review.md) are
available, while formal closure of M2, M3 and M4 is deferred.

**Decision.** Close M5 once its [roadmap criteria](roadmap.md#m5--rotatepy)
are demonstrated, including body identity on all three platforms. Keep the
three earlier milestones open with their existing criteria.

**Why.** Waiting for every earlier sign-off would delay the rotation work
despite the availability of the implementation and reference it depends on.
Closing the earlier milestones together would obscure the pending human review.

**Consequences.** This exception applies only to M5. The independent
implementation review and size criterion for M2 remain open. The
[M4 vector review](#adr-0052-accept-the-m4-vector-review), the dependencies
of later milestones and the release gates retain their existing scope.

---

## ADR-0058: Develop and assess M6 on its own acceptance criteria

**Status.** Accepted by the maintainer on 2026-12-20.

**Context.** The [checklist](dev/v1-todo.md#2-status) required formal M3
closure before M6. The [public API passed its CI matrix](dev/v1-todo.md#m3--keyspy-vaultpy-readerspy-infopy),
the [v1 reference](dev/m4-vector-review.md) is committed and
[rotation passed on all three platforms](dev/v1-todo.md#m5--rotatepy).
[ADR-0057](#adr-0057-assess-m5-on-its-own-acceptance-criteria) applies only to M5.

**Decision.** Allow development of the CLI while M2, M3 and M4 remain open.
Close M6 only when its own [roadmap criteria](roadmap.md#m6--cli) have been
demonstrated. Keep the [public API boundary](architecture.md#3-layering-rules)
and the [frozen reference](#adr-0013-freeze-the-format-at-milestone-m4) in force.

**Why.** Waiting for formal M3 closure would delay exercising the available
API through the CLI. Closing M2–M4 together would obscure the outstanding
independent human read and module-size criterion at M2.

**Consequences.** This exception applies only to M6. Its specification and
each implementation plan still require author approval. Earlier milestones
retain their criteria and closure order. M8 still depends on M0–M6, and all
release gates remain in force.

---

## ADR-0059: Keep CLI key operations on public classes

**Status.** Accepted by the maintainer during M6 design on 2026-12-20.
Extends [ADR-0036](#adr-0036-inspect-and-the-cli-contract).

**Context.** The CLI needs a fresh master key, a single local key ring
that can combine environment and file sources, and a way to read a
caller-held data key. M3 exposes no public operation for these tasks.
The [layering rules](architecture.md#3-layering-rules) require adapters
to use the public API. Only the vault draws randomness and only the key
module reads key files and the environment.

**Decision.** Add three methods to existing public classes for M6.

- `Vault.generate_kek()` generates a fresh 32-byte local KEK in `vault.py`.
  The CLI applies the [standard base64 encoding](#adr-0015-keks-in-environment-variables-are-base64)
  for `keygen`.
- `BytesKey.from_sources(...)` combines configured local sources in
  `keys.py`. Preserve the selected primary and enforce the
  [local key rules](#adr-0029-local-key-sources-envkey-filekey-and-byteskey-with-an-entropy-floor)
  across all sources.
- `CallerHeld.read_key(path)` reads a caller-held DEK in `keys.py`.
  The `--key-out` file contains exactly the 32 bytes of
  [`Receipt.key`](usage.md#53-the-caller-holds-the-key). Read those bytes
  unchanged for `--key-in`, including any final byte that happens to be LF.

**Why.** Free functions would expand the package export list. Direct
environment reads or private imports in the adapter would bypass the
boundaries the CLI is meant to exercise. Base64 for the caller key would
give a DEK the same file representation as a local KEK.

**Consequences.** The 23 top-level exports stay fixed. Python callers can
use the same operations without installing the CLI. Exclusive creation
and POSIX mode `0600` still apply to `--key-out`. The separate key file
changes no byte of the v1 container.

---

## ADR-0060: Report operational I/O failures with exit code 6

**Status.** Accepted by the maintainer during M6 design on 2026-12-20.
Extends the exit-code table of [ADR-0036](#adr-0036-inspect-and-the-cli-contract).

**Context.** File access, writes and synchronization can fail during an
otherwise valid invocation. The [rotation recovery rules](#adr-0054-reconcile-interrupted-rotation-before-a-new-write)
propagate operational errors. A [recursive run](#adr-0035-rotation-write-path-torn-write-journal-public-calls-recursive-runs)
must return the first failure's code, including when that failure is an I/O error.

**Decision.** Map operational I/O failures reaching the CLI to exit code
`6`. Preserve codes `0` through `5` and the existing Python exceptions.
For example, a missing configured KEK file still raises `ConfigurationError`
and exits `5`. A failed target sync exits `6`.

**Why.** Reusing `2` would tell scripts that a valid command was misused.
Reusing `1` would conflate a storage failure with an authentication failure.

**Consequences.** Include code `6` in subprocess tests and first-failure
ordering checks. A sync failure can occur after a file has changed.
Follow the [path output](usage.md#32-and-one-safety-helper) and
[rotation recovery](usage.md#8-rotating-your-master-key) rules before retrying.

---

## ADR-0061: Create sealed output exclusively

**Status.** Accepted by the maintainer during M6 design on 2026-12-20.

**Context.** [ADR-0048](#adr-0048-keep-input-and-output-streams-independent)
requires independent streams. Sealing can write a header before it reads
plaintext. Opening an existing destination for writing could destroy its
contents, including the input when two paths refer to the same file.

**Decision.** When `aegis seal` receives an output path, create the file
exclusively. Refuse an existing destination with exit code `2` before
reading the input. Keep `--force` specific to `keygen`.

**Why.** Staging output and replacing the destination on success would
still allow an unintended overwrite. Exclusive creation also covers a file
that appears between argument validation and creation.

**Consequences.** This rule applies to paths the CLI opens for sealing.
The shell controls redirection. The exclusive caller-key rule in
[ADR-0036](#adr-0036-inspect-and-the-cli-contract) still holds.
For `unseal` to a path, use the existing
[`unseal_to_path` replacement contract](usage.md#32-and-one-safety-helper).

---

## ADR-0062: Measure seekable inputs through the public inspection API

**Status.** Accepted by the maintainer during M6 design on 2026-12-20.
Amends the size measurement in [P9](performance.md#3-objectives)
under the [exact objective rules](performance.md#8-changing-an-objective).

**Context.** P9 specified `stat` for the CLI. The [public inspection API](architecture.md#54-inspection)
measures a seekable input by seeking to its end. Both the API and CLI
must leave the body unread on such inputs.

**Decision.** Use `aegis.inspect` and its seek-to-end measurement for
seekable inputs. Read exactly `73 + custody_len` bytes for a valid header
and perform zero decryptions. On a pipe, count bytes to EOF. All reported
sizes remain unauthenticated.

**Why.** A separate `stat` path in the CLI would duplicate a measurement
already supplied by `FileInfo` and would depend on filesystem metadata
that some seekable streams lack.

**Consequences.** P9 retains its exact read and decryption counts. Check
the command with a key that is absent from the environment, and count I/O
separately. The Python inspection behaviour and v1 bytes stay unchanged.

---

## ADR-0063: Define the three key methods

**Status.** Accepted with the M6 design on 2026-12-20. Completes
[ADR-0059](#adr-0059-keep-cli-key-operations-on-public-classes).

**Context.** A new KEK must work with the existing [local validation](architecture.md#61-local-keks).
Configured sources can carry previous keys of their own. A caller-held
DEK has a different job and a different file representation.

**Decision.** `Vault.generate_kek() -> bytes` returns 32 bytes accepted
by `BytesKey`. Retry a draw rejected by the entropy floor.
`BytesKey.from_sources(primary, previous=()) -> BytesKey` accepts configured
`EnvKey`, `FileKey` and `BytesKey` instances. Combine their snapshots in
source order, retaining all keys. Only the first source's primary becomes
the combined primary. Reject duplicates across the entire ring.
`CallerHeld.read_key(path) -> bytes` takes an exact 32-byte file, raises
`UsageError` on any other length and propagates file I/O failures.

**Why.** Reloading sources could undo the startup snapshot. Keeping only
each primary could strand older files. A DEK needs no KEK entropy check
or text conversion. The vault checks its commitment on open.

**Consequences.** The CLI can use mixed sources without reading key bytes
out of a configured object. A bad caller-file length exits 2, an incorrect
32-byte DEK exits 1 on open and an operational read error exits 6.

---

## ADR-0064: Interpret CLI paths and context

**Status.** Accepted with the M6 design on 2026-12-20. Clarifies
[the CLI contract](#adr-0036-inspect-and-the-cli-contract).

**Context.** [Architecture § 12](architecture.md#12-the-cli) permits
`aegis seal < in > out`. The [Python API](#adr-0020-context-is-required-but-may-be-empty)
requires an explicit context. A shell invocation can supply the same
context name more than once or combine incompatible custody options.

**Decision.** For `seal` and `unseal`, input and output paths are optional.
`inspect` takes an optional input. An omitted path or `-` selects a standard
data stream. Reject `-` for key paths. Supply `context={}` to the vault
when the CLI receives no context options. Split assignments on the first
`=`. Return 2 for duplicate context names across all types, malformed values,
conflicting custody options, incomplete option pairs, `--fail-fast` without
`--recursive` or non-TTY `keygen` without `--force`.

**Why.** Keeping the last value could silently change what a file binds
to. Splitting at every separator would lose part of a string value.
Requiring an extra flag for empty context would break the documented pipe.

**Consequences.** Scripts can combine named files and pipes. An empty
context binds no record identity. The Python keyword stays mandatory.

---

## ADR-0065: Protect sealed output and caller keys

**Status.** Accepted with the M6 design on 2026-12-20. Extends
[exclusive output creation](#adr-0061-create-sealed-output-exclusively). Amended by
[ADR-0078](#adr-0078-save-the-callers-key-before-the-container).

**Context.** A [caller-held seal](usage.md#53-the-caller-holds-the-key)
can emit ciphertext before the receipt makes the DEK available. A later
key write may fail. Input, output and key paths may name the same file.

**Decision.** Reject known aliases between input and output and between
data and key paths. Reserve all requested named seal outputs before
reading plaintext. An existing key output exits 2. On failure remove only
unfinished outputs this invocation created. A named ciphertext remains
unfinished until its requested key file has been written successfully.
Preserve a complete key if ciphertext may already have been delivered.

**Why.** Discovering a key path conflict at EOF could leave the user
with unusable ciphertext. Unconditional cleanup could destroy an older
file or the only key for bytes already delivered.

**Consequences.** The CLI cannot retract stdout or guarantee atomic
publication of a pair of files. Check the exit code before accepting
either output. Named plaintext still uses [authenticated replacement](usage.md#32-and-one-safety-helper).

---

## ADR-0066: Traverse rotation trees in a defined order

**Status.** Accepted with the M6 design on 2026-12-20. Completes
[recursive rotation](#adr-0035-rotation-write-path-torn-write-journal-public-calls-recursive-runs).

**Context.** The return code depends on the first failure. Directory
entries may include links, special files or [recovery journals](#adr-0054-reconcile-interrupted-rotation-before-a-new-write).

**Decision.** For `rotate --recursive`, sort entries by name in each
directory and visit them depth first. Rotate regular files. Report and
skip symbolic links and special files without following them. Reserve
`*.aegis-rotate` for the vault and exclude journals from targets. Apply
the same first-failure policy to traversal errors and file failures.
Count outcomes and failures in the summary even after `--fail-fast`.

**Why.** Filesystem enumeration order can vary. Following links can leave
the selected tree. Treating a journal as a target could interfere with
recovery or report a file that the vault has already removed.

**Consequences.** The processed prefix is reproducible for an unchanged
tree. Let `Vault.rotate` reconcile interrupted writes before classifying
the record. Callers still [coordinate writers](architecture.md#8-concurrency).

---

## ADR-0067: Accept the M2 implementation review

**Status.** Accepted by the maintainer on 2026-12-23. Supersedes only the M2
second-person review clause of [ADR-0038](#adr-0038-one-maintainer-crypto-review-is-written-not-enforced-at-merge).

**Context.** ADR-0038 required another person to read `envelope.py` and
`stream.py` against [file-format.md](file-format.md). The exception for the
[M4 vectors](#adr-0052-accept-the-m4-vector-review) covered only those vectors.
Kaio Vinícios reviewed the M2 implementation himself and reported reviews
by three external AI agents.

**Decision.** Accept the maintainer's sign-off supported by those three
reviews for M2. The [review record](dev/m2-implementation-review.md)
identifies the sole human reviewer, the agents and the source snapshot
at closure.

**Why.** The maintainer took responsibility for this implementation review
and chose to close it without waiting for a second human reader. Recording
the reviewers' roles makes the scope of that decision explicit.

**Consequences.** The M2 review is closed. The [module-size criterion](roadmap.md#m2--envelopepy-and-streampy)
remains open. The six written review questions for crypto changes and the
[M8 public review](roadmap.md#m8--documentation-and-public-review) still apply.

---

## ADR-0068: Set reviewability limits for cryptographic modules

**Status.** Accepted by the maintainer on 2026-12-24. Replaces the M2
one-screen criterion and resolves the size question left open in
[ADR-0067](#adr-0067-accept-the-m2-implementation-review).

**Context.** The goal is for a cryptographer to review `envelope.py` and
`stream.py` together in one sitting, with a target of one hour. Screen size,
font and editor layout change how much of a file is visible. At `c3e0637`,
`stream.py` spans 176 lines and its longest function spans 32.

**Decision.** Apply these inclusive limits to both modules after formatting.

| Measure | Limit | Counting rule |
| --- | ---: | --- |
| Physical lines per module | 200 | Count all lines, including imports, comments and blank lines. |
| Physical lines per function or method | 40 | Count from the `def` or `async def` line through the last statement, inclusive, including the signature and docstring. |
| Cyclomatic complexity per function or method | 10 | Use the project's Ruff C901 check. |

Keep 100% line and branch coverage for each module, acyclic imports and
the [module responsibilities](architecture.md#2-module-map). Review every
expansion of responsibility even when all three measures pass. The one-hour
target guides human review. It is not a timed acceptance test.

**Why.** Separate limits reveal both file growth and concentration of logic
in one function. The chosen bounds leave room for explicit types and error
handling. They are project maintenance limits. Security still depends on the
tests and the [review policy](contributing.md#7-reviewing).

**Alternatives considered.** Moving the blocking I/O helpers solely to shorten
`stream.py` would split the reading path across more files. Granting a one-time
exception would leave future contributors without a reproducible rule.

**Consequences.** Check line counts during [change review](contributing.md#3-the-rules-that-are-not-negotiable).
CI checks complexity, import boundaries and coverage. Reassess the design if
a change exceeds a limit. The [M8 public review](roadmap.md#m8--documentation-and-public-review)
remains a release requirement.

---

## ADR-0069: Raise the `cryptography` floor to 50.0

**Status.** Accepted by the maintainer on 2026-12-26. Replaces the `>=44.0`
floor of [stack.md § 3.2](stack.md#32-cryptography). Its remarks on P11 are amended by
[ADR-0071](#adr-0071-measure-p11-against-cryptography).

**Context.** [architecture.md § 8](architecture.md#8-concurrency) recommends a
thread pool for whole seals, and [P11](performance.md#3-objectives) sets a
target for it. Neither can hold unless AES-GCM releases the GIL.
`cryptography` does so from 50.0.0, for inputs of 2,048 bytes or more
([PR 15361](https://github.com/pyca/cryptography/pull/15361)). On an Apple M1,
raw AES-GCM on four threads ran at 1.00–1.01× the speed of one from 44.0.0 to
49.0.0, and at 2.90–3.08× from 50.0.0 to 51.0.1
([measurements](performance.md#m8-measurements)).

**Decision.** Publish `cryptography>=50.0`, without a ceiling. The Python
floor stays at 3.11.

**Why.** Below 50.0 no change in Aegis can make threads encrypt in parallel.
On 2026-12-26 OSV also listed seven advisories for 44.0.0, two of them in the
bundled OpenSSL, and none for 50.0.0.

**What the floor does not settle.** Releasing the GIL is necessary for P11,
not sufficient. Four whole seals at 50.0.0 still run at 0.92× the speed of
one, because the Python work around each chunk holds the GIL. P11 stays open.

The absence of an advisory does not make 50.0.0 current either. It bundles
OpenSSL 4.0.1. The wheels of 50.0.1 and 50.0.2 moved to OpenSSL 4.0.2 and
4.0.3, both security releases. None of the fixes listed for them names
AES-GCM, HKDF or SHA-256, the only primitives Aegis uses, so the floor does
not follow them. This reads the raise policy of [stack.md § 3.2](stack.md#32-cryptography)
as covering the OpenSSL fixes that affect those primitives. A new installation resolves to the latest version, and
applications that pin should pin the latest too.

**Alternatives considered.** Keeping 44.0 and documenting the difference
leaves the behaviour to whichever version an application happens to pin.
Raising to 50.0.2 or 51.0 would exclude more pinned applications without a
change that Aegis can observe.

**Consequences.** An application that pins `cryptography` below 50.0 cannot
install Aegis. `cryptography` 49.0.0 removed support for Intel Macs and 32-bit
Windows, wheels included. On those platforms `pip` falls back to a source
build that needs Rust and OpenSSL and that upstream no longer supports. The
[README](../README.md#try-the-checkout) says so beside the install command.

---

## ADR-0070: Read one block ahead

**Status.** Accepted by the maintainer on 2026-12-26. Amends the one-segment
limit of [ADR-0032](#adr-0032-pull-style-readers-vaultsealed-and-vaultunsealed-seekable-when-the-source-is)
for forward-only bodies and changes [P10](performance.md#3-objectives). Its remarks on
P11 are amended by [ADR-0071](#adr-0071-measure-p11-against-cryptography).

**Context.** The writer must know whether a segment is the last before it
encrypts it, and the reader needs the same fact to choose the nonce. Both
probed one byte after each full block and carried it into the next one. That
cost an extra read and two copies per chunk, and each chunk also built a new
`AESGCM`. On an Apple M1 sealing reached 55 % and opening 60 % of raw AES-GCM
throughput, against the 75 % of P1.

**Decision.** Hold the current block and read the next full one before
processing it. An empty next block makes the current one final. A short block
already proves the end of the input, so nothing more is read. Build one cipher
per body, and use a read that returns exactly the bytes asked for without
copying it.

**Why.** Sealing rises to 81 % and opening to 82 %. Four whole seals in threads
go from 0.98× to 1.48× the speed of one in the same session
([measurements](performance.md#m8-measurements)).
The v1 bytes and the public API do not change, and memory stays within the
limits of P3 and P4. P11 still misses 2× and stays open.

**Alternatives considered.**
- *Look ahead only when sealing.* Opening stayed near 66 % in the design trials.
- *Fill a reused buffer with `readinto`.* It bypasses sources that override only
  `read`, and a reused buffer can change under a destination that keeps a
  reference to it.

**Consequences.**
- Opening consumes up to two blocks before it emits the first plaintext, and
  sealing two segments before it writes the first ciphertext block. From then on
  the output stays one full block behind the input, until the input ends. On a
  slow pipe, 70,000 bytes followed by a pause now produce only the header, where
  the first block went out after 65,537 bytes before. The header is still
  written before any plaintext is read.
- Up to two input blocks are held at once. The processed one is released before
  its output is handed over. A paused `unsealed` reader on a forward-only source
  therefore holds about 129 KiB, where it held 65 KiB before. A paused `sealed`
  reader stays at 130 KiB and a seekable `unsealed` reader at 65 KiB.
- If the source fails during the look-ahead, the current block is withheld. A
  connection lost in the third block now delivers one block instead of two.
- If a block is damaged and the source also fails inside the next one, the
  caller now gets the error of the source instead of `UnsealFailed`, because the
  read comes first. Nothing unauthenticated is delivered in either case.
- The final flag, which alone reveals a cut file, now follows from the
  look-ahead. An independent suite checks it for every length and read pattern
  it covers ([US-008.AC8](stories/US-008-authenticated-stream.md)).

---

## ADR-0071: Measure P11 against `cryptography`

**Status.** Accepted by the maintainer on 2026-12-26. Replaces the P11 target of
[performance.md § 3](performance.md#3-objectives) and amends the remarks on P11 in
[ADR-0069](#adr-0069-raise-the-cryptography-floor-to-500) and
[ADR-0070](#adr-0070-read-one-block-ahead).

**Context.** P11 asked four whole seals in threads to run at 2× the speed of one,
on at least four physical cores. Two facts make it unusable as a release check:

- `cryptography` alone does not reach it. A loop that reads, encrypts and writes
  the same data gave medians of up to 1.79× on an Apple M1. Each 64 KiB chunk
  returns to Python, and the threads then wait for the GIL.
- Neither reference runner has four physical cores. The
  [hosted runs](performance.md#hosted-evidence) reported two on `ubuntu-latest` and three on
  `macos-latest`.

**Decision.** P11 passes when four whole seals in `ThreadPoolExecutor(4)` deliver
at least 75 % of the aggregate throughput of `cryptography` alone on the same job,
in the same run. The verdict is the median of the per-round ratios. The number of
physical cores is recorded and no longer required. The benchmark still reports the
speedups of both, and they decide nothing.

**Why.** The ratio measures what Aegis adds, which is what Aegis can fix. The host
and the interpreter affect both sides of a round. 75 % is the limit P1 already
uses for the same reason.

**Alternatives considered.**
- *A fixed speedup of 1.6×.* It describes a good run on an M1. Aegis reached it in one
  of eleven exploratory runs and in 2 of 12 runs of the benchmark, so it would block
  releases without a defect in Aegis.
- *The ratio and a speedup of at least 1.2×.* It would also catch threads that stop
  helping, but busy hosts fall below it, and the hosted runners are shared.
- *Processes instead of threads.* They scale better and stay the advice for
  throughput. They would not show whether Aegis holds the GIL for too long.

**Consequences.**
- Aegis promises no absolute speedup from threads.
- The reference is not an upper bound. With one thread Aegis sometimes ran faster
  than it, so a ratio near 100 % does not mean that Aegis adds no work.
- The reference allocates each output, as a seal does. A loop that reuses one buffer
  with `encrypt_into` can be faster, and against it Aegis may fall below 75 %.
- The margin can be small. Local runs of the benchmark gave 75.3 % to 93.7 %. The
  reference runners gave 87.3 % and 74.5 % before
  [ADR-0072](#adr-0072-make-each-block-cheaper-without-moving-a-check), and 91.3 % and 89.5 %
  after it ([hosted evidence](performance.md#hosted-evidence)). The second macOS host was also
  about twice as fast, so the change does not explain all of that gain.

---

## ADR-0072: Make each block cheaper without moving a check

**Status.** Accepted by the maintainer on 2026-12-27. The later
[hosted run](performance.md#hosted-evidence) gave 75.3 % sealing and 77.4 % opening on Ubuntu,
where this text estimates 76 %.

**Context.** The first [hosted run](https://github.com/Voynan/aegis/actions/runs/52135459608)
of the current benchmarks missed [P1](performance.md#3-objectives). On
`ubuntu-latest` both directions gave 74.1 % against the target of 75 %, with
every sample between 73.2 % and 75.2 %. That is about 0.15 µs too much per
64 KiB block. On an Apple M1 the Python calls around the cipher cost about
0.9 µs per block.

**Decision.** Keep every check of `stream.py`, and every function except the
private `_read_ahead`. Make the common case of each one cheaper:

- A read that returns the full size at once is returned before a buffer exists.
- A write hands over the `bytes` itself, and a view only after a partial write.
- The final flag uses two constants, and the chunk limit two comparisons.
- Each iterator tests for a short block itself, without a helper call.

The final flag still comes from `last=not ahead`. There is still one cipher call
per block and one cipher per body.

**Why.** P1 rises by 2.3 to 2.7 points on the M1, in both directions, at the lock
and at the floor ([measurements](performance.md#m8-measurements)). The v1 bytes,
the errors and the public API do not change.

**Alternatives considered.**
- *One flat loop.* A sketch saved about 0.15 µs more by copying the nonce and the limit
  into the loop. The seekable reader needs its own copy, so both rules would live
  in two places.
- *`encrypt_into` with a reused buffer.* The buffer could change under a
  destination that keeps a reference to it.
- *A lower P1.* It would hide a cost that Aegis can remove.

**Consequences.**
- A destination receives `bytes` instead of a read-only `memoryview`. Both are
  immutable. After a partial write it receives a view of the rest, as before. A
  destination that takes a block in several pieces gains nothing. `write_all` alone
  then costs up to 4 % more than before, at most 0.3 µs per block in the cases measured.
- On Ubuntu the same gain would give about 76 %. This is an estimate, and only
  the next hosted run can confirm it.
- The limit is close there. A loop that uses `cryptography` alone to read, encrypt
  and write would reach about 80 % by the same measure.

---

## ADR-0073: Release 1.0 on three AI reviews and the maintainer's own

**Status.** Accepted by the maintainer on 2026-12-27. Supersedes the M8 public review
clause of [ADR-0038](#adr-0038-one-maintainer-crypto-review-is-written-not-enforced-at-merge).

**Context.** 1.0 waited for a public review of `stream.py`, `envelope.py` and the
format. The earlier public requests received no replies
([ADR-0044](#adr-0044-defer-further-public-format-review-requests)). One outside
comment, on pull request 39, covered part of that scope.

**Decision.** These reviews replace the public one before 1.0.0:

- Three AI models review the release separately, with the
  [same prompt](dev/v1-review-prompt.md): Claude Opus 5.6, GPT 6.3 Astra and Grok 4.7. Each
  runs at the highest reasoning effort available to the maintainer. None reads the report of
  another. The [review record](dev/m8-public-review.md) gives the effort of each run.
- The maintainer reviews the code and the three reports, and answers every finding in
  writing. An open finding that touches the format still blocks the release.
- After 1.0.0, two senior engineers whom the maintainer knows validate the project.
  Corrections ship as 1.0.1 and later patch releases.

A finding that may be a vulnerability stays out of the public repository until it is fixed.

**Why.** A requirement that depends on strangers answering can hold the release for ever.
This one can be met, and its evidence can be checked.

**Consequences.**
- No person outside the project will have reviewed 1.0.0. The README and
  [security.md § 10](security.md#10-audit-status) say so, and call the reviews AI reviews.
- AI models can share blind spots. The same model families reviewed M2 and M4, and Claude
  helped to write the code.
- A patch release cannot repair the format. A mistake in the bytes that the engineers find
  after 1.0.0 needs a new format version, and files from 1.0.0 must stay readable
  ([file-format.md § 8](file-format.md#8-changing-this-format)).

**Alternatives considered.**
- *Keep the public review as a blocker.* It has no date and no one committed to it.
- *Have the engineers review before 1.0.0, or a release candidate.* A format mistake would
  then cost nothing to repair. The maintainer chose to publish first.

---

## ADR-0074: Bind each file to its context in the header

**Status.** Accepted by the maintainer on 2026-12-27. Amends
[ADR-0008](#adr-0008-collapse-indistinguishable-failures-into-one-error),
[ADR-0013](#adr-0013-freeze-the-format-at-milestone-m4),
[ADR-0028](#adr-0028-a-typed-bounded-custody-record-replaces-the-fixed-80-byte-block) and
[ADR-0051](#adr-0051-retain-suite-01-for-the-v1-reference-vectors).

**Context.** In version 1 only the chunks authenticated the context, under keys that derive from the
data key. Nothing in the header named a context. Whoever learned the DEK of one file could keep its
header, encrypt a body for any other context, and the file opened there. With a leaked old KEK, one
old copy of a file was enough, even after rotation. [security.md § 2](security.md#2-guarantees)
promised that a DEK compromises exactly one file, and that was false. ADR-0051 had seen the missing
context commitment and kept the approved layout. The final review showed the attack.

**Decision.** Format version 2 adds 32 bytes to the immutable core:

```
context_tag = HKDF-SHA256(ikm=DEK, salt=salt, info=b"aegis-context-v2" ‖ context_hash, length=32)
```

- The core grows from 73 to 105 bytes. Every versioned label ends in `-v2`. The cipher, the chunks,
  the custody modes, the suite byte and the rotation journal stay the same.
- A reader compares the tag in constant time after the commitment and before any chunk. A mismatch
  raises the new `ContextMismatch`, a subclass of `UnsealFailed`.
- Version 1 has no reader and raises `UnsupportedVersion`. No release wrote it, and
  [ADR-0012](#adr-0012-no-legacy-format-reader) already excludes such readers.
- `tests/vectors/v1.json` stays frozen, as proof that version 1 is refused. The version 2 vectors
  stay a candidate outside that directory until the second review ends, and are then frozen.

**Why.** The wrap of the DEK already authenticates the core. A tag inside the core therefore gives the
wrapped key to one context, and rotation, which does not know the context, needs no change. Before
1.0 the change costs nothing to users. Afterwards it would need a second reader for ever.

**Consequences.**
- Each file is 32 bytes longer, and each seal and open derives one more key.
- A wrong context has its own error. In a caller-held file, a damaged tag gives the same error,
  because nothing wraps the key there.
- Whoever holds a file's DEK can still replace its content under the same context. A key source
  that ignores `aad` leaves its files open to the old attack. So does caller-held custody once the
  file's key leaks, because no wrap authenticates the tag there.
- Every version 1 container that a checkout wrote before this change must be sealed again.

**Alternatives considered.**
- *Mix the context into the commitment.* It costs no bytes, but rotation could not verify a key
  without the context, and a wrong key would look like a wrong context.
- *Authenticate the context only in the wrap.* No stored tag, but rotation would need the context of
  every file.
- *Keep the bytes and correct the promise.* The library would keep a known weakness that only a new
  version could remove.

---

## ADR-0075: Redact keys in every frame

**Status.** Accepted by the maintainer on 2026-12-27.

**Context.** Error trackers such as Sentry record the local variables of every frame by default.
Aegis redacted the `repr()` of its own objects, but its functions held keys as plain `bytes`. The
final review measured 20 failing calls: 18 exposed a master key, a data key, a body key or a
caller's key, in 22 variables. A duplicate key at startup was enough.

**Decision.** `envelope.Secret` is a private subclass of `bytes` whose `repr()` and `str()` are
`<redacted>`.

- A key becomes a `Secret` where it enters Aegis: constructors, arguments, key files, environment
  variables, results of `unwrap()`, derived keys and random draws.
- It becomes plain `bytes` again where it leaves: `Receipt.key`, `CallerHeld.read_key()`,
  `Vault.generate_kek()` and the `dek` that a key source receives.
- A value passed where Aegis expects a key source, a variable name or a path may be the key itself.
  It becomes empty or renders as `<redacted>` before anything can fail.
- `readinto()` keeps only a view of the caller's buffer. Python hands it memory that is not cleared,
  and a freed key can be in it.
- A test walks the frames of 56 failing calls, chained exceptions and the standard library included,
  and fails if a local variable or an exception shows a key.

**Why.** The redaction travels with the value, so a new function is safe without its author thinking
of it. The cipher, HKDF and constant-time comparison accept the subclass unchanged.

**Consequences.**
- `Secret + bytes` and slices return plain `bytes`. Code that cuts or joins a key must wrap the
  result again, and the test covers the places that do.
- Anything that reads the memory of the process still finds the keys. This protects reports, not
  the host.
- Plaintext, the caller's own variables and a custom key source stay visible: its frames, and its
  `repr()` in frames of Aegis. `CallerHeld.read_key()` reports the path that it could not open.
  [security.md § 7](security.md#7-secret-hygiene-in-the-library) shows how to turn off captured
  variables.
- The error for a missing variable or an unreadable key file does not show the name in Aegis's
  frames. The line of the caller's code in the report does.

**Alternatives considered.**
- *Raise only from frames that hold no key.* It must be repeated on every failing path, and any
  later edit can undo it.
- *Only document the setting of the error tracker.* The default would stay unsafe.

---

## ADR-0076: Check a new wrap before it replaces the old one

**Status.** Accepted by the maintainer on 2026-12-27. Amends
[ADR-0026](#adr-0026-the-library-draws-every-data-key-key-sources-only-wrap-and-unwrap),
[ADR-0047](#adr-0047-define-inspection-provider-and-reader-results) and
[ADR-0049](#adr-0049-verify-the-wrapping-key-identified-by-the-external-record).

**Context.** Rotation wrote the answer of `wrap()` over the old record after a check of its length
only. A source that answered with a payload that does not open destroyed the file. The header named
the key that `source.key_id` showed just before the call. If the service changed its current key
between the two, the header named a key that cannot open the file.

**Decision.**
- `KeySource.wrap(dek, aad)` returns `(key_id, payload)`, where `key_id` names the key it used.
  A result that is not such a pair raises `UsageError(field="payload", reason="invalid_wrap")`.
- `rotate` and `rewrap` open the new record and check the commitment before they write. They refuse
  a record under the key ID of the old one. A record that fails raises the same `UsageError`, and
  the old record stays, after any recovery from a journal. An operational error of the source reaches the caller unchanged.
- `seal` does not open what it wrapped. [usage.md § 5.2](usage.md#52-your-kms-holds-the-key) has a
  check that every source should pass, at startup or, for a service that may not unwrap, at
  deployment.
- A source must authenticate `aad` wherever its service can.

**Why.** The old record is the only one known to open. The DEK is in memory at that point, so the
check needs one call and no new state.

**Consequences.**
- The protocol changes. No release had the old one.
- Rotation needs the permission to unwrap with the new key, and makes one more call per rotated file.
- A sealing service can work without the permission to unwrap.

**Alternatives considered.**
- *Read `key_id` again after `wrap()`.* It misses a service that changes the key behind a fixed ID.
- *Forbid a change of key during the life of a source.* Nothing can enforce it.
- *Check every seal too.* A service that only seals may lack the permission, and the source of the
  data still exists.

---

## ADR-0077: Keep recovery evidence and sync to the medium

**Status.** Accepted by the maintainer on 2026-12-27. Amends
[ADR-0035](#adr-0035-rotation-write-path-torn-write-journal-public-calls-recursive-runs),
[ADR-0054](#adr-0054-reconcile-interrupted-rotation-before-a-new-write) and
[ADR-0056](#adr-0056-diagnose-an-unusable-rotation-journal).

**Context.** Four paths could lose data or recovery evidence:
- `rotate` deleted a damaged journal before it looked at the record on disk.
- Through a symbolic link, the journal was beside the link, and a retry through the real path did not
  find it.
- `Path()` drops a final `/` or `/.`, so `rotate("t/")` changed the file `t`.
- On macOS, `fsync` leaves data in the drive's cache, which a power cut can lose.

**Decision.**
- A damaged journal is deleted only after the record on disk opens. Beside a caller-held file, which
  has no record, it stays.
- `rotate` resolves a link in the last part of the path first. The journal is always beside the real
  file.
- `rotate` and `unseal_to_path` refuse a path that names a directory by its spelling, before they read.
- On macOS both use `F_FULLFSYNC`. They use `fsync` where the volume does not support it, and never
  after a real I/O error.
- The temporary file of `unseal_to_path` is named `.aegis-<random>.tmp`, so that a leftover can be
  recognized.

**Why.** Each rule removes a way to lose data and costs nothing on the usual path, except the sync on
macOS, which is the price of durability there.

**Consequences.**
- On macOS each rotated file and each `unseal_to_path` takes longer.
  [performance.md § 5](performance.md#5-how-it-is-measured) has the measurement.
- A killed process can still leave a temporary file with plaintext. Nothing can prevent it, so the
  documents tell the user to look for it.
- `unseal_to_path` still replaces a link instead of following it. Following it would let whoever can
  write in the directory choose where the plaintext goes.

**Alternatives considered.**
- *Keep `fsync` on macOS and document it.* The call promises a file that survives a power cut.
- *Delete leftovers automatically.* Aegis cannot tell them from the files of another live process.

---

## ADR-0078: Save the caller's key before the container

**Status.** Accepted by the maintainer on 2026-12-27. Amends
[ADR-0065](#adr-0065-protect-sealed-output-and-caller-keys).

**Context.** `aegis seal --caller-held` wrote the key file after the last encrypted byte. A process
killed in between, or a full disk, left a delivered container and an empty key file. That file can
never be opened. `Vault.sealed()` had the same gap: its receipt, with the key, exists only at the end.

**Decision.** `SealedReader.key` gives the data key once the first byte of the container was read.
The command reads that byte, writes the key, syncs and closes the key file, and only then sends the
container.

| Failure | Result |
| --- | --- |
| The key cannot be saved | Nothing was delivered. No output remains |
| Later, and the container goes to standard output | The complete key stays |
| Later, and the container has a name | Both unfinished files are removed |
| Only closing the finished container fails | The container is removed. The key stays |
| The process is killed after the first byte left | The key is complete on disk |

**Why.** The key is the only part that nobody can make again. A key without a container costs nothing.

**Consequences.**
- One more public property. It is `None` before the first byte and in the other custody modes.
- A web service can save the key before its response starts.
- A process that is killed can leave a key file whose container was never finished.
- A kill while the container goes to a named file leaves both files, the container incomplete.
- The command holds the key file open while it seals to a named file. Some file systems give the
  number of a file that was moved away to the next new file. The cleanup would then remove the key
  of another seal.

**Alternatives considered.**
- *Reserve 32 bytes in the key file first.* It covers a full disk, but not a killed process.
- *Let the caller choose the data key.* It would allow one key for two files
  ([ADR-0026](#adr-0026-the-library-draws-every-data-key-key-sources-only-wrap-and-unwrap)).

---

## ADR-0079: Settle the public contract of 1.0

**Status.** Accepted by the maintainer on 2026-12-27.

**Context.** From 1.0.0 on, a breaking change needs a new major version. Some parts were public by
accident. Result classes accepted positional arguments, so a new field could change what a call
means. The signatures asked for `BinaryIO`, so mypy rejected an unsealed reader as the source of a new
seal, which the documents recommend. Nothing said whether a message text may change.

**Decision.** These are stable in every 1.x version:
- the names that `aegis` exports and the signatures of their public methods. A stream never needs
  more methods than it needs today;
- the error classes with their attributes, and each `field` and `reason`. New reasons may appear;
- the constructors of `KeyMismatch` and `UnknownKek`, which a key source calls;
- the fields of `Receipt`, `FileInfo` and `RotationResult`, and the values of `outcome`. New fields
  may appear, with a default;
- the commands, their arguments and options, the default `AEGIS_MASTER_KEY` and the exit codes;
- the two key files: base64 text for a master key, 32 raw bytes for a caller's key;
- the lines of `aegis rotate`: the results and the summary on standard output, and the `failed` lines
  on standard error.

These may change in any version:
- the text of errors and of the command's other diagnostics;
- the output of `aegis inspect`, which is for people. `aegis.inspect()` gives programs the same facts;
- the `repr()` of every object;
- every name that `aegis` does not export, including modules without an underscore.

Result classes accept keyword arguments only. Only `Vault` creates `SealedReader` and
`UnsealedReader`. Public methods accept any object with the `read` or `write` that Aegis uses, and
convert the type once.

**Why.** Programs need the class and the reason. People need texts that can improve.

**Consequences.**
- Code that builds a result by position, for example in a test, must name the fields.
- The two stream protocols have private names, but they cannot ask for more in 1.x. A caller's type
  checker compares each stream with them.

**Alternatives considered.**
- *Export the protocols.* No caller needs their names to pass a stream.
- *Freeze the texts.* Every clearer message would be a breaking change.

---

## ADR-0080: Keep keys in objects that hold no readable bytes

**Status.** Accepted by the maintainer on 2026-12-30. Supersedes the key type of
[ADR-0075](#adr-0075-redact-keys-in-every-frame). The rest of that decision stays.

**Context.** ADR-0075 made a key a subclass of `bytes` that hides its `repr()` and `str()`. That is
enough for a tracker that calls one of the two, such as Sentry. Others read the content of every
`bytes` or `str` object, subclasses included. The second review gave the 56 failing calls of the test
to real trackers with their default settings: Rollbar 1.5.0 showed a key in 45, Elastic APM 6.26.3 in
9 and Raygun 8.0.0 in 4. The test missed it because it looked only at `repr()`. A key inside a list,
a tuple or a dictionary that was passed as a key source was shown too.

**Decision.**
- `envelope.Secret` is no longer a `bytes` object. It keeps the value inside a function and gives it
  only to `bytes()`. The private type for names and paths works the same way.
- The library calls `bytes()` on a key only inside the expression that hands it to `cryptography`, to
  a function of the standard library written in C, or to the caller. It does not store the result in a
  variable. `generate_kek()` holds the new key that it returns. The command holds the key of
  `--key-in`, and catches its own errors.
- A reader keeps a finished receipt inside a function too, because `Receipt.key` is plain `bytes`.
- Only a value that can be a key source stays in a variable of a constructor. Everything else is
  dropped before the check that refuses it.
- Keys go through `binascii` and not through `base64`, whose functions are written in Python and
  have frames of their own.
- The test looks for a key in the content of bytes and text, in containers and in the attributes of
  Aegis objects, and no longer only in the `repr()`. It walks 71 failing calls.

**Why.** A tracker can only send what it can read. No setting and no list of tracker names is needed.

**Consequences.**
- With Rollbar 1.5.0, Elastic APM 6.26.3, Raygun 8.0.0, and Sentry 2.78.0 and 3.1.0, none of the 71
  calls shows a key. No other tracker was run.
- A tool that calls `bytes()` on unknown objects, or that opens the closure of a function, still finds
  a key. So does anything that reads the memory of the process.
- Public values do not change. `Receipt.key`, `SealedReader.key`, `CallerHeld.read_key()`,
  `Vault.generate_kek()` and the `dek` of a key source are plain `bytes`.
- A small file costs about 1 µs more to seal and to open.

**Alternatives considered.**
- *Wrap the key only where a call can fail.* Each new line could undo it.
- *Encrypt or mask the bytes in memory.* The mask would be in the same report.
- *Document the settings of each tracker.* The default would stay unsafe. The documents do name them,
  because plaintext and the caller's own variables stay visible.

---

## ADR-0081: Open the wrapped key before sealing

**Status.** Accepted by the maintainer on 2026-12-30. Amends the third point of
[ADR-0076](#adr-0076-check-a-new-wrap-before-it-replaces-the-old-one).

**Context.** With an external key source, `seal` wrote whatever `wrap()` returned and reported
success. A source with a defect, for example one that wraps another key or loses part of the payload,
gave files that nobody can open. The user learns it when the plaintext is already gone. ADR-0076
closed this for rotation and left it open for sealing, because a service that only seals may lack
the permission to unwrap.

**Decision.**
- `seal`, `sealed` and `seal_bytes` open the new record and check the commitment before the first
  byte is written and before the plaintext is read. A record that does not open raises
  `UsageError(field="payload", reason="invalid_wrap")`, as in rotation.
- `Vault(key=source, check_wraps=False)` turns the check off for sealing. Rotation always checks,
  because it replaces a record that works.
- An operational error of `unwrap()`, such as a missing permission, reaches the caller unchanged.
  Nothing has been written.
- The option does nothing for local and caller-held keys. Aegis makes those wraps itself.

**Why.** A sealed file that cannot open is lost data, and the caller has no reason to suspect it. The
check costs one call to the service per file. Whoever cannot pay it says so in one place.

**Consequences.**
- A service without the permission to unwrap fails at its first seal until it sets the option. That
  is before 1.0, and the error comes before any data moves.
- Each external seal makes two calls instead of one.
- With `check_wraps=False`, run the check of
  [usage.md § 5.2](usage.md#52-your-kms-holds-the-key) where the permission exists.

**Alternatives considered.**
- *Off by default.* The people who need it most would not know that it exists.
- *Only the documented startup check.* A source can break after startup, and nobody has to run it.
- *Check only the first seal of a vault.* The answer of one call says nothing about the next.

---

## ADR-0082: Delete only journals, and report reserved names

**Status.** Accepted by the maintainer on 2026-12-30. Amends
[ADR-0056](#adr-0056-diagnose-an-unusable-rotation-journal),
[ADR-0066](#adr-0066-traverse-rotation-trees-in-a-defined-order) and
[ADR-0079](#adr-0079-settle-the-public-contract-of-10).

**Context.** Rotation owns the name `<file>.aegis-rotate`. Any file of at most 4,146 bytes with that
name whose checksum failed was treated as a damaged journal and deleted, whatever it held. A recursive
run skipped every such name without a line or a count, also a container that somebody had named so.
The user read a clean summary and could retire the old key.

**Decision.**
- A damaged journal is one that a crash can leave: its first 16 bytes are the start of the label,
  followed by zeros if the label is not complete. Rotation deletes it once the record on disk opens,
  as before. Any other content raises `UsageError(field="path", reason="journal")`, and nothing
  changes.
- A caller-held file has no record, so no journal can belong to it. Rotation does not read the file
  beside it and skips it as before.
- `aegis seal` refuses an output or a `--key-out` file whose name ends in `.aegis-rotate`, in any
  letter case, with `UsageError(field="dst", reason="reserved")`.
- A recursive run prints a `skipped_journal` line for each reserved name that is still there when the
  run reaches it, and counts it in the summary after `skipped_special`. The journal of a file that was
  just rotated is gone by then and gives no line.

**Why.** Rotation must never delete what it did not write, and a summary must not hide what it skipped.

**Consequences.**
- The summary has one more field. This is possible only before 1.0.
- A journal whose first block holds old data of the disk is no longer deleted. The user has to remove it.
- A file beside such a journal, or beside any other file under the reserved name, fails with code 2, even
  if it is already under the primary key. In a recursive run, a `skipped_journal` line for the name follows.
- An empty file under the reserved name, or one that starts with 16 zero bytes, looks like a journal after
  a crash. Rotation still deletes it.
- `aegis rotate` on one file that has a reserved name still works, as the library does.

**Alternatives considered.**
- *Rotate containers with a reserved name.* The run cannot tell a journal that another process is
  using from a file of the user without reading each one.
- *Report the skip without a count.* Scripts read the summary.

---

## ADR-0083: Sync every file that the command creates

**Status.** Accepted by the maintainer on 2026-12-30. Extends
[ADR-0077](#adr-0077-keep-recovery-evidence-and-sync-to-the-medium) to the command.

**Context.** `aegis unseal`, `rotate` and the caller's key file were synced. A new master key and a
sealed container were not. After a power cut a few seconds later, files could need a key that never
reached the disk. A deleted journal could also come back and undo a rotation that had reported
success.

**Decision.**
- `keygen` and `seal` sync their output before they succeed, if it is a regular file. This includes
  standard output that the shell redirects. `seal` also syncs the directory of a named container.
- `rotate` syncs the file of `--key-file` and its directory before it changes the first file.
- Rotation syncs the directory after it deletes a journal.
- Where the system refuses a sync, because of a permission or a volume that cannot do it, the command
  goes on. This holds for the directory of a container and for the key file of a rotation. An I/O error
  always fails the command with 6.
- A read-only volume counts as a refusal only on macOS, where `F_FULLFSYNC` fails on each one. Linux
  syncs a file on such a volume without an error. It reports `EROFS` when the volume
  [became read-only after an error](https://github.com/torvalds/linux/blob/master/fs/sync.c), and then
  the key may not be on the disk.
- On Windows, the key file is opened for writing, without changing it. The system refuses to sync a file
  that is open only for reading. A key file with the read-only attribute is not synced there.

**Why.** The command says that it is done, and the user acts on it: they delete the plaintext or the old
key.

**Consequences.**
- On macOS each sync takes some milliseconds, because `F_FULLFSYNC` waits for the medium.
- A container whose sync fails is removed, like one that cannot be closed. The caller's key stays.
- If only the directory sync fails, the finished container stays and the exit code is 6.
- A sync does not replace a copy. [usage.md § 9](usage.md#9-cli) asks for a second copy of a new key.

**Alternatives considered.**
- *Leave it to the user's `sync`.* Nobody runs it, and nothing said that it was needed.
- *Sync in the library's `seal`.* The caller owns the stream there, and it may not be a file.

---

## ADR-0084: Give damaged files an exit code of their own

**Status.** Accepted by the maintainer on 2026-12-30. Amends
[ADR-0036](#adr-0036-inspect-and-the-cli-contract),
[ADR-0060](#adr-0060-report-operational-io-failures-with-exit-code-6),
[ADR-0063](#adr-0063-define-the-three-key-methods) and
[ADR-0079](#adr-0079-settle-the-public-contract-of-10).

**Context.** Exit code 1 meant that a file did not authenticate. Python also exits with 1 when a program
stops with an exception, for example when the installation of `cryptography` is broken. A script that
sorts files by exit code would report every one of them as damaged.

**Decision.** `UnsealFailed` and its subclasses exit with 7. Aegis never exits with 1 on its own. The
other codes stay the same.

**Why.** A damaged file and a broken installation need opposite reactions.

**Consequences.** Scripts that test for 1 must test for 7. No release had the old code.

**Alternatives considered.**
- *Catch every exception and exit with another code.* The project forbids a blanket handler
  ([ADR-0060](#adr-0060-report-operational-io-failures-with-exit-code-6)), and an error at import
  would still give 1.

---

## ADR-0085: Count the partial second review by GPT

**Status.** Accepted by the maintainer on 2026-12-30. Amends
[ADR-0073](#adr-0073-release-10-on-three-ai-reviews-and-the-maintainers-own).

**Context.** ADR-0073 asks for three AI reviews before 1.0.0. In the second round, the filter of OpenAI
stopped GPT 6.3 Astra twice. It ran after the maintainer added a statement of purpose and authorisation to
the start message, and it still declined the attacks that the prompt asks for. Its report says: "Do not
count it as a complete adversarial sign-off under ADR-0073." It advised to publish the format after
corrections to its text, and not to publish the release.

**Decision.** Against the advice of the report, the review counts as the third one. Its limits and its
verdict are in the [review record](dev/m8-public-review.md#second-round). Each of its findings has an answer
there. Claude Opus 5.6 and Grok 4.7 made every attack of
the prompt.

**Why.** The part that it did is evidence of its own. It wrote a decoder from the format text that matches
every vector, and it found eleven points. Another run would meet the same filter.

**Consequences.**
- Two models tried the attacks in the second round, and not three.
- The corrections came after the reviews. No external model has read the corrected code, only one
  Claude agent for each plan.
- Whoever reads the record sees which part is missing.

**Alternatives considered.**
- *Replace GPT with another model.* No other model of this class was available to the maintainer.
- *Wait until the model accepts the task.* It has no date.

---

## ADR-0086: Accept and freeze the version 2 vectors

**Status.** Accepted by the maintainer on 2026-12-30.

**Context.** [ADR-0074](#adr-0074-bind-each-file-to-its-context-in-the-header) kept the version 2 vectors as a
candidate until the second review ended. That review found nothing that changes the bytes of the format. It asked for
cases at the limits of the external record and of the context values, and the candidate got three. A last check then
broke a decoder one rule at a time, and showed that several wrong decoders passed all 35 rejections.

**Decision.** `tests/vectors/v2.json` is frozen, with the SHA-256 in the [review record](dev/m8-vector-review.md).
The maintainer accepts the 18 cases, the 35 rejections and the long file that three AI models read, and also the
three cases and the 25 rejections that came after them. The maintainer confirms that no private report about the
format is open.

**Why.** The promise of the library is that a file of today opens in later versions. Only bytes that can no longer
change give that promise a test. In the second round two models attacked this format and three wrote a decoder
for it, and none asked for other bytes.

**Consequences.**
- A change to a field, an offset, a label, the chunk size or the encoding of the context needs format version 3 and
  a new file. The guard of `ci.yml` refuses every change to the frozen files and their generators.
- A case that the file lacks can still come later, in a new file, as long as it follows the same rules.
- If the maintainer's final review finds a flaw in the format, 1.0.0 needs version 3 too.
- `release.yml` replays both files against the built wheel.

**Alternatives considered.**
- *Freeze after the maintainer's final review of the release*
  ([ADR-0073](#adr-0073-release-10-on-three-ai-reviews-and-the-maintainers-own)). A finding in the format would then
  cost no version number. The maintainer chose to review last, when the bytes no longer move.
- *Freeze only what the reviewers read.* Decoders without the limits of the external record, or that call every
  damaged end a cut file, would pass.

---

## ADR-0087: Load only the modules that an import needs

**Status.** Accepted by the maintainer on 2026-12-30.

**Context.** Two [hosted runs](performance.md#hosted-evidence) in a row missed
[P13](performance.md#3-objectives) on `macos-latest`, the last one with 54.8 ms against 50 ms. The hosts were slow, and the
code had not become slower. But the release candidate has to pass on whatever host it gets. A third of the
import went to two modules of the standard library. `logging` only served to give the `aegis` logger a
`NullHandler`, and Aegis writes no log record. `tempfile` serves `unseal_to_path` alone.

**Decision.**
- Aegis does not import `logging`. It has no handler on the `aegis` logger and writes no records.
- `unseal_to_path` imports `tempfile` when it is called, after it hides the caller's key.

**Why.** On an Apple M1 with CPython 3.14.7, the median of 60 imports falls from 38.2 to 25.2 ms. `cryptography`
alone takes 7.8 ms of that.

**Consequences.**
- The first call of `unseal_to_path` in a process takes about 7 ms more. Many programs have already loaded `tempfile`.
- An application sees no difference in its logs, because there were no records before.
- A test fails when the import loads one of the two modules again, and another when Aegis writes a record.
- If Aegis ever writes records, it needs the `NullHandler` again and a new decision about what they may contain.

**Alternatives considered.**
- *Raise the target.* The import would stay slow for everyone, and a slower host could still miss it.
- *Delay only `tempfile`.* The import takes 31.6 ms. That leaves less margin on a slow host, to keep a handler that does
  nothing.
- *Write the temporary file without `tempfile`.* Aegis would have to choose names and permissions safely by itself.

---

## ADR-0088: Count a benchmark run only on a host of normal speed

**Status.** Accepted by the maintainer on 2026-12-31. Changes the rule "one run decides" of
[performance.md § 5](performance.md#5-how-it-is-measured).

**Context.** GitHub gives `macos-latest` hosts of very different speeds. P2, P5, P8 and P13 have
absolute targets, so the host can decide the verdict. Each run also times the import of `cryptography` alone, without any
code of Aegis:

| macOS run | `cryptography` alone | `import aegis` | Slowest p99 of P5 | Verdict |
| --- | ---: | ---: | ---: | --- |
| 2026-12-27, `6216ac5` | 9.5 ms | 33.1 ms | 30.5 µs | all met |
| 2026-12-28, `ac511a1` | 21.3 ms | 77.2 ms | 201.9 µs | P5 and P13 missed |
| 2026-12-30, `9605093` | 17.3 ms | 54.8 ms | 177.7 µs | P13 missed |
| 2026-12-30, `5a285ff` | 25.6 ms | 63.2 ms | 467.5 µs | P5 and P13 missed |

The last run came after [ADR-0087](#adr-0087-load-only-the-modules-that-an-import-needs), which made the import a
third faster on one machine. On `ubuntu-latest` the reference took between 9.6 and 13.1 ms, and every one of these runs passed.

**Decision.** A run counts on a reference runner only when the median import of `cryptography` alone takes at most
15 ms there. `bench.json` says so in `valid_host`.

- The first run of a commit on such a host decides every benchmark objective for that runner, pass or miss.
- A run on a slower host decides nothing, also when it meets every target. Start that runner again.
- Record each run of a release candidate, with its reference, also those that do not count.

No target changes.

**Why.** The targets describe the code on a normal machine. The rule looks only at a number that Aegis cannot
influence, and it was fixed before the release candidate exists, so nobody can repeat a run until Aegis looks good.

**Consequences.**
- A release candidate can need several runs. One of these four macOS runs would count.
- The limit rests on few runs. If no macOS host meets it for a long time, it needs a new decision, and not an
  exception.
- A host can pass the limit and still disturb a later measurement. That miss counts.
- The runs before this decision keep the verdicts of their day.

**Alternatives considered.**
- *Make P13 a ratio to the import of `cryptography`*, as [ADR-0071](#adr-0071-measure-p11-against-cryptography) did for
  P11. It would need no repeated runs, but it changes a target and leaves the p99 of P5 to the host.
- *Raise the targets on macOS.* They would then describe the slowest host of GitHub, and hide a real loss of speed.
- *Use a machine of our own.* It gives steady numbers, but nobody else could repeat them.

---

## ADR-0089: Keep the core symmetric and leave ML-KEM to key sources

**Status.** Accepted by the maintainer on 2026-12-31.

**Context.** Large institutions ask projects to replace classical algorithms by post-quantum ones, because a large
quantum computer could break RSA and elliptic curves. Data that is copied today can be opened then. In the final
review the maintainer asked which algorithms of Aegis this concerns, and what the new ones would cost.

- Aegis uses AES-256-GCM, HKDF-SHA256 and SHA-256, all symmetric. NIST "does not expect to need to transition
  away from these standards" ([NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final), October 2026, § 2.1.3).
- NIST moved its dates for public-key algorithms forward on 2026-12-30
  ([transition timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines)). Elliptic curves below 384 bits are deprecated
  now and disallowed after 2027. RSA from 2048 bits is deprecated after 2028, and planned to be disallowed after 2032.
  An external key source can use these algorithms, and then its wraps are at risk.
- ML-KEM (FIPS 203) is the post-quantum replacement for the exchange of keys. `cryptography` 51.0.1 includes it.

**Decision.** The core of Aegis stays symmetric. Format version 2 and suite `0x01` do not change. Whoever needs a
public key uses an external key source with ML-KEM. Aegis does not include one in 1.0.
[security.md § 4.2](security.md#42-quantum-computers) tells users which parts are affected.

**Why.** Replacing AES-256 would cost speed and a new format, against a threat that it already withstands. The
weak point is a key source with RSA or an elliptic curve, and the interface for key sources already allows a
better one. In a trial, ML-KEM-768 and ML-KEM-1024 worked with the frozen format. They add about 1.1 and
1.6 KB to a file.

**Consequences.**
- A source with RSA keeps working, and the documents warn about it.
- The capacity of a file is fixed when it is sealed. A source that may move to ML-KEM-1024 has to declare at least
  1,616 bytes from the start, or its files must be sealed again.
- The trial is not a test of the suite. A package with an ML-KEM source needs its own tests and review.

**Alternatives considered.**
- *Include an ML-KEM source in 1.0.* It would delay the release and make another public interface permanent.
- *A hybrid suite in the format.* The local master key is symmetric, so there is no public key to protect.
- *Say nothing.* The question will come, and a user with an RSA key would not learn of the risk.

---

## ADR-0090: Support the four newest versions of Python

**Status.** Accepted by the maintainer on 2026-12-31. Supersedes
[ADR-0023](#adr-0023-python-floor-follows-cpythons-support-window).

**Context.** ADR-0023 promised every CPython version that still receives security fixes, and named 3.11–3.14 for 1.0.
CPython 3.15.0 came out on 2026-10-09, so the rule now gives five versions. `pip` already installs Aegis on 3.15,
because `requires-python` has no upper limit, and CI never tested it. A fifth version adds three jobs to every run,
one of them on macOS, where GitHub often has no free runner.

**Decision.** Each minor release supports the four newest CPython versions that are final on its date. For 1.0 they
are **3.12 to 3.15**. Patch releases keep the range of their minor release. `requires-python` is the oldest supported
version. Dropping a version stays a minor release, announced one release ahead. The announcement comes first: until a
release has made it, the oldest version stays, even if there are five for a while.

**Why.** The newest Python is what many people get when they install one today, so it has to be tested. Four versions keep
CI at its present size, and all four receive security fixes for almost two years more. It is easier to accept an
older version later than to withdraw one after 1.0.

**Consequences.**
- Aegis does not install on 3.11, which receives security fixes until 2027-10-31 and is the system Python of
  Debian 12. Those users need a newer Python.
- `pip` skips a release that does not fit and takes an older one that does. The empty `0.0.0` accepts 3.11, so it
  has to be yanked on PyPI before 1.0.0. Then `pip` stops with an error that names the version of Python.
- On 2026-12-31 all 2,375 tests passed on macOS with 3.12.15 and 3.15.0, and with the oldest allowed
  dependencies on 3.12. The hosted matrix covers Linux and Windows.
- The lint rule `UP047` asks for the generic syntax of 3.12 in four functions, one of them in `keys.py`. It is ignored in
  1.0, because reviewed code keeps its form.
- Benchmarks stay on 3.14, to compare with the earlier runs.

**Alternatives considered.**
- *Five versions.* It keeps the promise of ADR-0023 and makes every run longer.
- *Keep 3.11 installable and test it on Linux only.* No new job, but a weaker promise than for the other versions.
- *Leave 3.15 out.* `pip` would still install Aegis on it, untested.

---

## ADR-0091: Sign release tags with an ECDSA P-384 key

**Status.** Accepted by the maintainer on 2026-12-31.

**Context.** `release.yml` publishes only from a tag whose signature GitHub reports as verified. The tag `v0.0.0` was
signed with an Ed25519 key that is used for nothing else. On 2026-12-30 NIST deprecated elliptic curves below 384 bits, Ed25519
among them, and disallows them after 2027 ([transition timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines)).
Curves from 384 bits and RSA from 2048 bits are deprecated after 2028, and planned to be disallowed after 2032.

**Decision.** From 1.0.0, an ECDSA P-384 key in SSH format signs the tags. It is used only for Aegis and has a passphrase, and
only the maintainer holds it. The Ed25519 key signs nothing more. It stays registered on GitHub, so that
`v0.0.0` keeps its mark.

**Why.** [security.md § 4.2](security.md#42-quantum-computers) shows these dates to users, so the project follows them too.
The key can then sign the 1.x releases for years without another change. GitHub also
[recommends P-384 for new SSH keys](https://github.com/github/docs/commit/fc210608) since 2026-12-09. This is not an answer to
a present danger: nobody can forge an Ed25519 signature today, and the dates bind US federal agencies.

**Consequences.**
- GitHub does not document which curves it verifies in a signature. A commit signed with the new key must show as verified
  on the branch of the release pull request, before the merge. On `main` it cannot, because a rebase merge drops
  signatures. If GitHub does not verify it, the key becomes RSA with 4096 bits, by a new decision.
- `release.yml` accepts any signature that GitHub verifies, so the maintainer checks the key of the tag before the push
  ([contributing.md § 9](contributing.md#9-releasing)).
- The attestations on PyPI use a key that Sigstore chooses. Aegis cannot change it.
- A lost key or passphrase costs no release. The maintainer registers another one.

**Alternatives considered.**
- *Keep Ed25519 until 2028.* Nothing to do now, and the same change later, between two patch releases.
- *RSA with 4096 bits.* The same dates, with longer keys and signatures.
- *A post-quantum key (ML-DSA).* OpenSSH has one, but GitHub does not document it for signatures.

---

## ADR-0092: Extract once per file

**Status.** Accepted by the maintainer on 2026-12-31.

**Context.** HKDF has two steps: extract, which turns the data key and the salt into one intermediate key, and expand,
which turns that key into an output. Aegis needs four outputs per file and called the complete HKDF for each one, so it
extracted four times with the same input. [stack.md § 3.2](stack.md#32-cryptography) accepted that cost while P5 had a
margin. The corrections of the reviews used the margin up, and the first candidate for 1.0.0 missed P5.

**Decision.**
- `envelope.schedule(dek, salt, digest)` extracts once and expands four times. It returns the body key, the nonce prefix, the
  commitment and the context tag.
- The intermediate key exists only inside `envelope.py`, in a `Secret`
  ([ADR-0080](#adr-0080-keep-keys-in-objects-that-hold-no-readable-bytes)). No other module receives it.
- Rotation calls `envelope.commitment(dek, salt)`, because it never opens the body.

**Why.** [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) defines HKDF as these two steps, and
[file-format.md § 3.2](file-format.md#32-per-file-key-schedule-and-commitment) already says that one extraction is equivalent.
Every byte of a file stays the same, and so do the checks, their order and the errors. A property test compares each output with a
complete HKDF, and the frozen vectors pass unchanged.

**Consequences.**
- On an Apple M1, sealing and opening 1 KiB take about 27 µs instead of 29.5 µs. Rewrapping it takes about 35 µs instead of 46 µs.
- The intermediate key gives every key of the file, so it is as secret as the data key. The test of
  [US-013](stories/US-013-public-contract.md) looks for it in the report of a derivation that fails while sealing, opening and
  rotating.
- Rotation no longer has the body key in memory.
- The context hash is computed before the commitment is checked, not after. The commitment is still compared first, so a wrong key
  is never reported as a wrong context.

**Alternatives considered.**
- *Give the intermediate key to the callers.* It has the type and the length of a data key, and one used in place of the other gives
  wrong keys without an error.
- *Keep four extractions and only loosen P5.* It leaves a cost that brings nothing.

---

## ADR-0093: Measure P1 and P5 against `cryptography`

**Status.** Accepted by the maintainer on 2026-12-31. Replaces the targets of P1 and P5 in
[performance.md § 3](performance.md#3-objectives). In [ADR-0071](#adr-0071-measure-p11-against-cryptography), P1 no longer
uses the limit of 75 %.

**Context.** The first candidate for 1.0.0 met every objective on macOS and missed P1 and P5 on Ubuntu, on a host that counts
([hosted evidence](performance.md#hosted-evidence)).

- P1 compared a whole call with a cipher that neither reads nor writes. The result depends on how fast the processor
  encrypts compared with how fast it copies memory. When sealing, `cryptography` alone, with the same read and write, reached 80 % to
  91 % of the raw cipher on three AMD processors, and 69.4 % on the Intel one. Aegis cannot be faster than that.
- P5 was a time. The same code sealed in 23 µs on one Ubuntu host and in 17 µs on another.

**Decision.**
- P1 passes when `seal` and `unseal` each deliver at least 80 % of the throughput of `cryptography` alone on the same job.
- P5 passes when `seal_bytes` and `unseal_bytes` of 1 KiB each run at 40 % or more of the speed of `cryptography` alone writing
  or opening the same container, when the p99 of `cryptography` is at least 30 % of the p99 of Aegis, and when p50 ≤ 100 µs.
- The 80 % and the 40 % apply to the median of the ratios of neighbouring runs, with the two sides swapped every other time. The
  30 % compares the two p99 values, because the slowest calls of the two sides are not neighbours.
- A missed objective on a host that counts is never measured again to get another result. A new start stays only for a host that
  does not count, or that never came.

**Why.** The ratio shows what Aegis adds, which is what Aegis can fix. In three runs of the same code on the slow
cores of an Apple M1, the median time to open 1 KiB varied between 139 and 213 µs, and the ratio between 40.9 % and 41.1 %. The ratio also shows a loss that a fast host
hides: the corrections of the reviews took P5 from 58 % to 47 % on the fast cores.

40 % is lower than 80 % because a call on 1 KiB is mostly fixed work. Aegis checks its arguments and every header field, returns
typed errors, and keeps keys out of error reports. The reference does none of that.

**Consequences.**
- The time limit on the p50 is a safety limit. A regression appears in the ratio first.
- Aegis promises no p99 in microseconds. The report still gives it, next to the p99 of the reference.
- 80 % and 40 % were proposed before the runs that confirmed them, with a rule of at least 3 points of margin on every host that
  counts. The smallest margins were 9.9 and 4.3 points ([hosted evidence](performance.md#hosted-evidence)). The 30 % was chosen
  after those runs, 10.7 points below the lowest result, so the first run of the next candidate is its first independent test.
- The ratio to the raw cipher stays in the report, so that new runs compare with the old ones.
- The reference of P5 repeats the format in a few lines. The format is frozen, and a test compares the two.

**Alternatives considered.**
- *Keep 75 % of the raw cipher.* A release would depend on which processor the runner gets.
- *Only raise the limit of P5, to 60 µs.* The next slower host misses it, and a faster one hides a loss.
- *Keep a p99 of 200 µs.* An exploratory run missed it on a macOS host that counts, where `cryptography` alone had peaks of six times its
  own median. On the hosts that count the p99 varied from 25 to 262 µs, and its ratio from 40.7 % to 66.5 %.
- *Run a missed objective again.* The 21 samples of P1 on the Intel host were all between 63.8 % and 66.1 % when sealing. Only another processor
  would pass, and a real loss would pass with it.

---

## Adding a decision

Open a PR that appends an ADR here and links it from the table. Keep the shape: **Context,
Decision, Why, Consequences**, and name the alternatives you rejected — the rejected options
are the part a future reader needs. An ADR is never edited after it is accepted; it is
superseded by a new one that says so.
