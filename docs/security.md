# Security

What Aegis defends against, what it does not, and how to report a problem.

The honest paragraph first, because a developer who is not a cryptographer needs someone to
state it plainly:

> **Aegis protects against a database dump and a storage bucket leak. It does not protect
> against a server compromised at runtime** — in that scenario the KEK is in process memory.
> For that threat you need client-side end-to-end encryption, which Aegis does not do.

---

## 1. Threat model

**Assets:** the plaintext of sealed files, and the key material that opens them.

**In scope.** An adversary who obtains any subset of:

| The adversary gets | Aegis' claim |
|---|---|
| The storage bucket / disk / backup of sealed files | Learns the exact length of each plaintext, the file count, and each file's custody mode and key id — nothing about content. |
| A database dump containing blobs and metadata | Same. Blobs contain no context, no user id, no plaintext-derived value. |
| Both of the above, plus write access | Cannot forge, alter, reorder or truncate content without detection: every such change raises. **Can** delete files, and can substitute another genuine blob sealed under an equal context — see § 3. |
| One user's blob, wanting it opened as another user | Fails when the context names the user: the header and every chunk are bound to the context. |
| The data key of one file, wanting a file for another context | Fails with local and external custody: the wrapped key belongs to one context, and changing that needs the KEK or the right to wrap. An external source must authenticate `aad`, and with a public-key wrap everyone who has the public key can wrap. A leaked caller-held key gives no such protection: see § 3. |
| Unlimited files sealed under one key | No degradation: every file has its own 256-bit salt, body key and nonce prefix. |
| A key source that repeats data keys | Cannot cause nonce reuse. Aegis draws every DEK itself, and the per-file salt would keep body keys distinct even if a DEK repeated. |
| A ciphertext crafted to decrypt under two keys | Rejected: the header commits to exactly one key, checked before the body. |

**Assumed of the environment.** `os.urandom` is a sound CSPRNG; the `cryptography` package
and its OpenSSL are correct; the host is not actively executing attacker code while Aegis
runs.

## 2. Guarantees

| Property | Mechanism |
|---|---|
| **Confidentiality** at rest | AES-256-GCM under a per-file body key, derived from a per-file DEK and a per-file salt |
| **Integrity and authenticity** | Each chunk tag binds its content to the immutable core and the caller's context. Aegis checks the custody record's structure. In external custody the provider verifies the identified wrapping key and validates its opaque payload. [Format § 4.4](file-format.md#44-header-integrity-by-custody-mode) |
| **Key commitment** | A 32-byte HKDF commitment in the header, checked in constant time before any chunk: a header opens under exactly one DEK |
| **Binding to a record** | A 32-byte context tag in the header, checked in constant time before any chunk. The wrap authenticates it, except in a caller-held file, which has none. The context is also in the associated data of every chunk. [Format § 3.6](file-format.md#36-the-context-tag) |
| **Order and completeness** | Chunk counter in the nonce; final-chunk flag in the nonce |
| **Truncation detection** | A body shorter than a tag or a missing final block after an authenticated non-final block raises `TruncatedFile`. Extra bytes after a full final block give `UnsealFailed`. [EOF rules](file-format.md#62-unsealing) |
| **Key separation** | The KEK only wraps DEKs; a DEK only seeds its file's key schedule |
| **Blast-radius containment** | Per-file data key, bound to one context: compromising one file's DEK compromises exactly that file. The limits, one of them for caller-held files, are in § 3 |
| **Nonce uniqueness** | Body key and nonce prefix derived per file from the DEK and a 256-bit salt; DEKs are drawn by Aegis, never by a key source |
| **Forward compatibility** | Magic, version and suite checked first; unknown values raise rather than guess |

A reader releases only authenticated plaintext. If a later chunk fails, a streaming
destination may already hold the authenticated prefix. An external provider can accept
equivalent encodings of a wrap for the same key. Each accepted encoding must recover the
DEK committed in the core before the reader authenticates the body.
[Adversarial tests](tests.md#42-the-adversarial-suite) and [streaming guarantees](#6-the-streaming-trust-boundary)

## 3. What Aegis does not defend against

Stated plainly, because a security library that is vague about its limits is worse than
none.

- **A compromised running server.** The KEK, or access to the KMS, is in the process whenever the
  application can read files. Code execution on that host beats Aegis. Nothing at rest can fix
  this.
- **A memory-dump adversary.** Python `bytes` are immutable and the interpreter copies freely; we
  do not claim to zeroize key material and would be lying if we did.
- **Traffic and size analysis.** The stored size reveals the exact length of the plaintext. If the
  length is sensitive, pad before sealing.
- **Metadata.** Filenames, paths, timestamps, row counts and access patterns are yours to
  protect. `key_id` and the custody mode are deliberately in cleartext.
- **A file whose data key leaked.** Whoever holds a file's DEK can read it and can replace its
  content under the same context. An external key source that ignores `aad` also lets them make
  files for other contexts. A caller-held file has no wrap, so whoever knows its key
  can also build another file, with any content, that opens under another context. The original file
  still opens only under its own.
- **Origin.** The commitment identifies the DEK. The header and each chunk authenticate the context.
  A caller with the DEK can create a caller-held file. A local KEK holder or a party
  permitted to wrap under the external key can create files in those modes. Authenticating
  a file supplies no individual sender identity.
- **Substitution and rollback.** Aegis authenticates a blob under its key and context;
  it cannot know whether it is the *current* blob for that context. An attacker with write
  access can put back an older version sealed under the same context, or swap two files whose
  contexts are equal — two documents of one user, when the context names only the user.

  The remedy is in the context: include an identifier that changes with every upload or version,
  such as `{"document_id": …, "revision": …}`, and keep it in your database
  ([usage.md § 4](usage.md#4-context-the-one-thing-to-get-right)).
- **A malicious or coerced operator.** Whoever holds the KEK can read every file. Use caller-held
  custody if the server must not be able to.
- **Key loss.** There is no recovery, no escrow, no backdoor. In caller-held mode a lost key is a
  lost file.
- **Side channels.** We rely on `cryptography`/OpenSSL for constant-time AES-GCM. Sealing and opening
  add no branch on secret bytes, and compare the commitment and the context tag in constant time.
  Loading a local KEK does branch on its bytes, to refuse keys that look like text or repeat a few
  values. Aegis makes no timing claim about the host.
- **Denial of service.** A caller who unseals a hostile 256 TiB file spends 256 TiB of I/O.
  Enforce your own size limits before calling; `aegis.inspect` reads the size without a key.
- **Anything about the plaintext's own security** — Aegis seals bytes; whether those bytes should
  exist is your decision.

## 4. Cryptographic construction

No new cryptography is invented here. The pieces are standard and the composition follows
published, deployed designs.

| Piece | Choice | Standard / precedent |
|---|---|---|
| AEAD | AES-256-GCM, 96-bit nonce, 128-bit tag | NIST SP 800-38D |
| Segmented encryption | STREAM, Tink's segment nonce layout | Hoang, Reyhanitabar, Rogaway, Vizár (CRYPTO 2015) |
| Per-file key schedule | HKDF-SHA256 from the DEK and a 256-bit salt: body key and nonce prefix | RFC 5869; the pattern of age's payload key and Tink's AES-GCM-HKDF streaming |
| Key commitment | HKDF-SHA256 output stored in the header, compared in constant time | the AWS Encryption SDK's committing suites; Albertini et al., *How to Abuse and Fix Authenticated Encryption Without Key Commitment* (USENIX Security 2022) |
| Context tag | HKDF-SHA256 output over the DEK, salt and context hash, stored in the header, compared in constant time | RFC 5869, [ADR-0074](decisions.md#adr-0074-bind-each-file-to-its-context-in-the-header) |
| Local DEK wrap | AES-256-GCM with a zero nonce. HKDF-SHA256 derives the key from the KEK and salt with the labelled core digest in `info`. | RFC 5869, NIST SP 800-38D, [ADR-0043](decisions.md#adr-0043-bind-the-local-wrapping-key-to-the-header-core) |
| Key fingerprint | SHA-256, truncated to 128 bits | FIPS 180-4 |
| AAD hashes | SHA-256 with domain-separation labels `aegis-hdr-v2\x00`, `aegis-ctx-v2\x00`, `aegis-custody-v2\x00` | FIPS 180-4 |
| Randomness | `os.urandom`, drawn in `vault.py` only | OS CSPRNG |
| Primitive implementation | `cryptography` (OpenSSL) | — |

Details, including why an all-zero nonce is safe for the DEK wrap, are in
[file-format.md § 3](file-format.md#3-key-hierarchy).

### 4.1 The accepted risk

**The composition is our code.** STREAM, HKDF and key commitment are published constructions,
but this implementation of them — the nonce layout, the final-chunk flag, the key schedule, the
AAD composition — is ours. A subtle bug in `stream.py` or `envelope.py` is our bug, and it is the
single largest risk in the project.

Mitigations, all of them mandatory before 1.0:

1. Frozen known-answer vectors, generated once and never regenerated
   ([tests.md § 3](tests.md#3-layer-1--frozen-vectors-kat)).
2. A property-based adversarial suite over arbitrary mutations
   ([tests.md § 4.2](tests.md#42-the-adversarial-suite)).
3. 100 % branch coverage on `stream.py`, `envelope.py` and `format.py`, non-negotiable.
4. `stream.py` and `envelope.py` kept small enough to audit in one sitting,
   with [limits on size and complexity](decisions.md#adr-0068-set-reviewability-limits-for-cryptographic-modules)
   and review of any new responsibility.
5. **Format and implementation review.** M2 proceeds with a review of the draft format by an
   independent AI agent. Further public format requests are deferred indefinitely ([ADR-0044](decisions.md#adr-0044-defer-further-public-format-review-requests)).
   The maintainer closed the [M2 module review](dev/m2-implementation-review.md).
   The release is not cut until three AI models have separately reviewed the format and both
   modules, and the maintainer has answered every finding
   ([ADR-0073](decisions.md#adr-0073-release-10-on-three-ai-reviews-and-the-maintainers-own)). No person outside the project reviews them before 1.0.0.

### 4.2 Quantum computers

**No algorithm that Aegis uses has to be replaced.** Standards bodies ask for new algorithms in place of RSA and
elliptic curves, and Aegis uses neither. It uses only symmetric cryptography. NIST "does not expect to need to
transition away from these standards" ([NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final), October 2026, § 2.1.3). Its
[transition timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines) list AES and SHA-256 as acceptable for
all uses, with no end date, and AES-256 in the highest security category.

What you connect to Aegis can still be affected:

| Part | Affected | What to do |
|---|---|---|
| Content, key schedule and local wrap: AES-256-GCM, HKDF-SHA256, SHA-256 | No | Nothing |
| External key source with a symmetric key, as in most KMS | Not the wrap. The connection to the provider can be | Use a client that offers a post-quantum key exchange in TLS |
| External key source with RSA or an elliptic curve | **Yes.** Whoever copies a sealed file today could open it with a future quantum computer | Use a symmetric key, or ML-KEM |
| Signatures of a release and of its tag | They could be forged one day. They protect no file | Nothing for sealed files |

The dates of NIST on 2026-12-30, which can change:

| Algorithm | Deprecated | Disallowed for new protection |
|---|---|---|
| Elliptic curves below 384 bits, such as P-256 and Ed25519 | now | after 2027 |
| RSA from 2048 bits, and elliptic curves from 384 bits | after 2028 | after 2032, planned |

**An ML-KEM key source needs no new format.** Its wrap fits in the custody record of version 2. In a trial on
2026-12-31, with `cryptography` 51.0.1 on an Apple M1, ML-KEM-768 and ML-KEM-1024 worked through `KeySource`. Sealing
includes the check of the new record:

| Key source | Header | Seal 1 KiB | Open 1 KiB |
|---|---:|---:|---:|
| Local KEK | 171 bytes | 28 µs | 27 µs |
| ML-KEM-768 | 1,259 bytes | 81 µs | 50 µs |
| ML-KEM-1024 | 1,739 bytes | 95 µs | 59 µs |

Aegis does not include such a source. The capacity of a file is fixed when it is sealed, and rotation cannot raise it.
A source that may move to ML-KEM later should therefore declare at least 1,616 bytes from the start. If AES-256 ever had to be replaced, the `suite` byte leaves room for another
algorithm ([file-format.md § 2.2](file-format.md#22-suite)).
[ADR-0089](decisions.md#adr-0089-keep-the-core-symmetric-and-leave-ml-kem-to-key-sources) records the decision.

## 5. Key management

Aegis holds no opinion about where your KEK is stored beyond this: **not next to the
ciphertext.** The whole point of envelope encryption is that stealing the blobs is not enough.

### 5.1 Choosing a key source

| Source | Where the master key lives | What can expose it |
|---|---|---|
| **External custody** — a `KeySource` over a KMS or HSM | never in your process | only per-file DEKs pass through memory; a file-read bug in the application does not reveal the master key |
| **`FileKey`** — a mounted secret file | process memory; the file | an attacker who can read arbitrary files and knows the path |
| **`BytesKey`** — bytes you fetched, e.g. from a secret manager at startup | process memory | the channel you fetched it through |
| **`EnvKey`** — an environment variable | process memory; the environment | see below |

The environment is the leakiest of these channels:
- Every child process inherits it, unless you pass `env=` to `subprocess`. Apps that store files
  are the ones that run ImageMagick, ffmpeg or a virus scanner.
- It is readable through `/proc/<pid>/environ` by anything with the process's privileges. proc(5)
  documents that this file keeps the *initial* environment, so deleting the variable at runtime
  does not remove it there. A path-traversal bug can therefore read the KEK without executing any
  code.
- Crash reporters, orchestrator manifests and `docker inspect` routinely copy environment
  variables.

**Recommendation:** external custody where you have a KMS; otherwise `FileKey` (Docker
`/run/secrets`, a Kubernetes secret volume, systemd credentials) or `BytesKey`. Reserve `EnvKey`
for development and simple deployments, knowing the list above.

**Do**

- Keep the master key in a different trust domain from the blob storage and from the database.
- Generate it with [`Vault.generate_kek()`](decisions.md#adr-0063-define-the-three-key-methods),
  which uses the operating system's cryptographic random source.
  Aegis rejects keys that look like text or have too little variety
  ([ADR-0029](decisions.md#adr-0029-local-key-sources-envkey-filekey-and-byteskey-with-an-entropy-floor)).
- Deploy with `previous=[...]` populated *before* you need to rotate, so rotation is a
  configuration change rather than an emergency.
- Rotate on a schedule. After a suspected leak, do not start with a rotation: follow the order in
  § 5.2.
- With `EnvKey`, pass an explicit `env=` to every subprocess you start.

**Do not**

- Commit it, put it in `settings.py`, or store it in the same database as the ciphertext.
- Derive it from a password without a real KDF. When you do derive one with Argon2id, use the
  result as a KEK (`BytesKey`), never as a caller key
  ([usage.md § 5.4](usage.md#54-password-derived-keys)).
- Reuse one KEK across environments — a staging leak should not open production files.
- Log it. The `repr()` of an Aegis object never shows a key, but a `print(os.environ)` is still yours to avoid.

For [caller custody](usage.md#53-the-caller-holds-the-key), protect the
`--key-out` file separately from the sealed data. It contains
the raw 32-byte DEK. Losing it makes that file unrecoverable. The CLI
creates it exclusively with mode `0600` on POSIX. Choose private directories
and coordinate writers. On failure the CLI checks the file identity before
removing an unfinished output. This check and removal are separate operations.
Check the process exit before publishing a result. The CLI cannot retract
bytes sent to a pipe. It saves the complete key before it sends the first
encrypted byte, so a process that is killed cannot deliver a file whose key is lost.
[Order of the two outputs](decisions.md#adr-0078-save-the-callers-key-before-the-container)

Send reports and error messages to separate destinations. The CLI checks
for known file aliases, including hard links and redirected regular files.
It cannot undo truncation by the shell or prevent concurrent changes to
the directory. For [recursive rotation](usage.md#9-cli), place logs and keys
outside the tree.

### 5.2 What rotation does and does not do

Rotation preserves the data key and the encrypted body. In-place rotation
never reads the body. Streaming `rewrap` copies it without authenticating it,
including when the header is unchanged. To verify the body, unseal through EOF
with the original context.

Rotation opens the new record before it writes. A record that does not open never replaces the old
one ([ADR-0076](decisions.md#adr-0076-check-a-new-wrap-before-it-replaces-the-old-one)).

Serialize changes to the same file and reserve the sibling journal name.
The journal contains the previous wrapped record. Protect it alongside the
file. Its checksum detects an incomplete journal. Recovery still requires
successful unwrap and commitment verification before restoring a record.
[Recovery rules](decisions.md#adr-0054-reconcile-interrupted-rotation-before-a-new-write)

- **It contains a KEK compromise only for copies the attacker does not hold.** A backup, an
  object version, a replica or a cache made before rotation still opens with the old KEK. The DEK
  it yields also opens the current body, because rotation never changes the DEK.
- **It does not tell your files from an attacker's.** Whoever has a KEK can create files that open,
  and so can whoever has any key in `previous`. Rotation accepts such a file and wraps it under the
  new key. After that, removing the leaked key no longer stops it.
- **It does not help after a DEK leak.** An attacker who extracted one file's data key keeps that
  file until it is re-sealed. Full re-keying means unsealing and re-sealing —
  `new_vault.seal(old_vault.unsealed(src, …), dst, …)` — which Aegis can do but does not call
  rotation.

**After a suspected KEK leak, follow this order:**

1. **Stop using the key for new files.** Deploy a new primary and move the leaked key to `previous`.
   Until step 5, a file that the attacker creates still opens.
2. **Check every stored file, after the attacker can no longer write to the storage.** Compare it with
   something kept outside the storage, such as a hash in your database. Aegis cannot do this check for
   you.
3. **Treat each file by the evidence that you have:**

   | What you kept outside the storage | What to do |
   |---|---|
   | A hash of the sealed file, recorded after its last rotation, and it matches | The file is yours. Seal it again if the attacker may have had a copy. Rotate it only if it was never copied |
   | Only a hash of the plaintext, and it matches | The content is yours, but the attacker may have sealed it with a known data key. Seal it again, and never rotate it |
   | A hash that does not match, or none | Keep the file aside |

   When in doubt, seal again. The leaked key and a copy of a file give its data key. Rotation would add a
   header that is valid under the new key, and whoever has both can then replace the content, even after
   step 5. Never do both to one file, and do not run `aegis rotate --recursive` over files that you have
   not checked. Sealing again and rotation change the stored file, so record its hash again.
4. **Leave the files that you kept aside as they are.** Do not rotate, seal again or delete them. They may
   be the attacker's, or yours with an old hash. Purge or seal again the backups, object versions and
   replicas.
5. **Only then remove the leaked key** from `previous`.

## 6. The streaming trust boundary

A forward-only `unseal` authenticates every chunk before emitting it, but a file is only proven
*complete* when the call returns. A consumer acting on partial output may act on
truncated-but-authentic data.

This is inherent to streaming AEAD over a stream that cannot seek — the alternative is buffering
the entire plaintext, which defeats the purpose. Aegis' answer is to make the safe path the
convenient one:

- `unsealed()` over a **seekable** source authenticates the final chunk before returning any byte
  ([file-format.md § 6.3](file-format.md#63-random-access)). Truncation cannot reach your code;
  corruption in the middle still raises when that chunk is read.
- `unseal_to_path()` writes to a temporary file, syncs it, and `os.replace`s only after a clean
  return, then syncs the directory on POSIX. A process that is killed can leave that file, named
  `.aegis-<random>.tmp`, with plaintext in it. Until replacement, a failure leaves the
  destination unchanged. If the directory sync fails, the authenticated file is
  already visible and its durability is uncertain.
- `unseal_bytes()` is all-or-nothing by construction.
- Streaming directly to an HTTP client from a non-seekable source means the client may receive a
  truncated body under a `200` status. If that matters, unseal from a seekable source or to a
  path first.

## 7. Secret hygiene in the library

- `repr()` of a `Receipt`, a `Vault`, a reader or a key source of Aegis never shows a key. This defends against the most common
  production leak, which is not cryptographic — it is logging.
- The command line never prints the value of an option, because it may be a key.
- No exception message, log record or `str()` of Aegis contains a key, a data key, a derived key, or
  plaintext. Enforced by a test. The errors of a custom key source are its own, and Aegis does
  not redact them.
- **Error trackers.** Many of them record the local variables of every frame by default. Aegis keeps
  its keys in objects that hold no readable bytes
  ([ADR-0080](decisions.md#adr-0080-keep-keys-in-objects-that-hold-no-readable-bytes)). A tool that
  opens the closures of functions, or calls `bytes()` on objects that it does not know, still finds them. A test walks
  84 failing calls and finds no key. We also gave these calls to Sentry 2.78.0 and 3.1.0, Rollbar
  1.5.0, Elastic APM 6.26.3 and Raygun 8.0.0, and no report showed one. We did not run other
  trackers. Four things stay visible: your plaintext, the variables of your own code, the path that you
  give to `CallerHeld.read_key()`, and a custom key source. The source also appears in frames of Aegis,
  and a plain `@dataclass` shows every field. Hiding only its `repr()` is not enough for every tracker.
  [usage.md § 6](usage.md#6-errors-and-what-to-do-about-each) lists the settings that record no variables.
- **An exception from a signal handler can show a key.** A task timeout or `KeyboardInterrupt` can stop Python between any
  two instructions, also while a key moves from `cryptography` into the object that hides it. The report of that exception then holds
  the key. When we interrupted a loop that sealed and opened files of one byte, 1.4 % of the reports had one. Larger files make it
  rarer, because Aegis handles their keys for a smaller part of the time. Aegis cannot prevent it without
  blocking your signals. If your workers use such timeouts, configure the tracker to record no variables.
- **The command.** A failed `aegis` command can hold the key of `--key-in`, or a new master key of `keygen`, in its
  variables until the process ends. It catches its own errors, so a tracker that records only uncaught errors does not
  see them.
- Aegis writes no log records and never configures the host's logging.
- No blanket `except Exception` anywhere in the library.

## 8. Reporting a vulnerability

**Do not open a public issue for a security problem.**

- Use GitHub's **Report a vulnerability** (private security advisory) on this repository.
- Include a description, affected versions, and a reproduction if you have one.
- Expect an acknowledgement within **72 hours** and an assessment within **7 days**.
- Coordinated disclosure: we aim to ship a fix within **90 days** and will credit you in
  the advisory unless you prefer otherwise.

**Supported versions:** the latest 1.x release receives security fixes. A fix ships as a new patch release, not for
older ones. `0.0.0` holds no code.

**In scope:** anything that breaks a guarantee in § 2. That includes:
- recovering plaintext without the key;
- forging or mutating a file so that it decrypts;
- a file that opens under two keys;
- key material leaking into a log or a `repr()`;
- a nonce reuse;
- a parsing flaw reachable from untrusted input.

**Out of scope:** everything in § 3, plus vulnerabilities in `cryptography` or OpenSSL (report
those upstream) and findings that require an already-compromised host.

## 9. Supply chain

- One runtime dependency in the core: `cryptography`. The `[cli]` extra adds `click`. The Django
  adapter is planned for V2 ([dev/v2-django.md](dev/v2-django.md)).
- Dependencies are floored, not pinned, so security updates reach users without a release
  from us. CI pins for reproducibility.
- Releases are built and published from CI with **trusted publishing** (OIDC) — no
  long-lived PyPI token exists.
- Artifacts carry provenance attestations. Tags are signed, from 1.0.0 with an ECDSA P-384 key
  ([ADR-0091](decisions.md#adr-0091-sign-release-tags-with-an-ecdsa-p-384-key)).
- After each release, CI installs it from PyPI and checks that the wheel is the tested one, byte by byte.
- No native code of our own; wheels are pure Python.

## 10. Audit status

**Reviewed in depth, not independently audited.** The maintainer, a professional developer, took part in every stage:
approved each specification and plan, made each recorded decision and closed each review. The project has more than
2,300 automated tests, full branch coverage of its cryptographic modules, simulations of crashes and attacks, and
rounds of review by three AI models. Every finding has a [written answer](dev/m8-public-review.md#answers). No person
outside the project has reviewed it in full yet.

An independent AI agent reviewed the draft format at `fcf4f57`, before the
crypto modules existed. The maintainer, who is also the author, was the sole human reviewer of the
[M2 implementation](dev/m2-implementation-review.md) and the
[M4 vectors](dev/m4-vector-review.md). He reported three AI reviews for each.
Before 1.0.0, the three AI reviews and the [maintainer's own](dev/m8-public-review.md#the-maintainers-review) cover the
release. Two senior engineers
whom the maintainer knows validate it afterwards ([ADR-0073](decisions.md#adr-0073-release-10-on-three-ai-reviews-and-the-maintainers-own)).
If you need an audited library
today, see `age` or Tink.

**AI models helped to write the code and to review it.** Claude wrote part of it under the maintainer's
direction, and the reviews before 1.0.0 come from Claude, GPT and Grok. AI models can share blind spots, so
their agreement is weaker evidence than that of independent people. Outside reviews and reports from real use are
welcome: § 8 says how to report a vulnerability.

**One maintainer.** Aegis has a single maintainer, so changes to the cryptographic code are
merged without a second person's approval. They carry the author's written answers to the review
questions of [contributing.md § 7](contributing.md#7-reviewing).
[ADR-0038](decisions.md#adr-0038-one-maintainer-crypto-review-is-written-not-enforced-at-merge)
sets the review policy, amended for M2 by
[ADR-0067](decisions.md#adr-0067-accept-the-m2-implementation-review)
and for M4 by [ADR-0052](decisions.md#adr-0052-accept-the-m4-vector-review).
