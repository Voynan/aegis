# Roadmap to 1.0

The build order is not arbitrary. It is chosen so that the modules carrying all the
cryptographic risk are written **after** the pure modules they depend on are already
exhaustively tested, and so that the format is frozen before anything depends on it.

Each milestone has a definition of done. A milestone is not finished until its DoD is
demonstrated, not asserted.

Each milestone also starts with an approved spec and one or more approved plans, written with
the superpowers skills ([.claude/rules/milestone-specs-and-plans.md](../.claude/rules/milestone-specs-and-plans.md)),
and its code is written test-first ([.claude/rules/tdd-and-testing.md](../.claude/rules/tdd-and-testing.md)).
The working checklist is [dev/v1-todo.md](dev/v1-todo.md).

---

## Before anything: open questions

All are recorded in [architecture.md § 16](architecture.md#16-open-questions). As of 2026-10-18
every question is decided (ADR-0014 to ADR-0037) or moved to the V2 plan for the Django adapter
([ADR-0034](decisions.md#adr-0034-the-django-adapter-moves-to-v2)).

The maintainer recorded the following outcomes before implementing M2.

- **Q18 — reserve the PyPI name.** Configure the pending trusted publisher and publish the
  `0.0.0` placeholder through `release.yml`. A pending publisher alone does not reserve the name.
- **Q19 — format review.** The maintainer reported publication with no replies. Further requests
  are deferred indefinitely. M2 proceeds with a format review by an independent AI agent. [ADR-0044](decisions.md#adr-0044-defer-further-public-format-review-requests)

Settled before M4 because they change bytes on disk, and free only until then:

- **Q1, Q3, Q5, Q6** — the chunk AAD covers the immutable core; `context` is required and `{}`
  legal; domain-separated hashes; the name in the format strings stays `aegis`.
- **Q25, Q27–Q32, Q45** — the review of 2026-10-18: library-drawn DEKs, a per-file salt and key
  commitment, a typed custody record, truncation classification and the canonical final chunk,
  exact context types (ADR-0026 to ADR-0030, ADR-0033).

---

## M0 — Repository scaffolding

Packaging, tooling and CI, with no library code.

- `pyproject.toml`: distribution `aegis-voynan`, import package `aegis`, `cryptography` floor,
  the `[cli]` extra, a `dev` dependency group, `requires-python = ">=3.11"`
  ([ADR-0023](decisions.md#adr-0023-python-floor-follows-cpythons-support-window)). Hatchling
  backend ([ADR-0022](decisions.md#adr-0022-hatchling-as-the-build-backend)); no `setup.py`
  ([stack.md § 5](stack.md#5-packaging)).
- `uv.lock` committed; CI on `uv sync --locked`
  ([ADR-0024](decisions.md#adr-0024-uv-for-development-and-ci)).
- Reserve `aegis-voynan` on PyPI: pending trusted publisher, then the `0.0.0` placeholder through
  `release.yml` (Q18, [ADR-0037](decisions.md#adr-0037-smaller-resolutions)).
- M0 replaced the Ruby `.gitignore` template with the list in
  [structure.md § 5](structure.md#5-never-committed), including `.hypothesis/`
  (Q17), the diary, personal notes and local milestone specs and plans (ADR-0039).
- The directories of [structure.md § 2](structure.md#2-the-tree) marked M0.
- `ruff` (lint + format), `mypy --strict`, `pytest`, `pytest-cov`, `hypothesis`, `pip-audit`,
  `zizmor` in the `dev` group, versions locked in `uv.lock`; their configuration in
  `pyproject.toml` as in [stack.md § 6.3](stack.md#63-tool-configuration), and
  `tools/coverage_gates.py`.
- CI matrix per [tests.md § 9](tests.md#9-ci): Python 3.11–3.14 × Linux/macOS/Windows.
- `py.typed`, `LICENSE` (present), `README.md` skeleton whose first section after the title
  is the threat-model paragraph.
- `SECURITY.md` at the repository root pointing at [security.md](security.md), so GitHub's
  private advisory flow is enabled from day one.

**DoD:** a green CI run on an empty package on every matrix cell, including the
`lowest-direct` floor job; `uv sync --all-extras` works on all three platforms; the placeholder
release exists on PyPI.

## M1 — The pure core: `errors`, `format`, `context`

No cryptography, no I/O. These are the modules a fuzzer can chew on for free.

- `errors.py`: the full hierarchy of [architecture.md § 9](architecture.md#9-error-model),
  `KeyMismatch` included, with structured attributes and no message-only errors.
- `format.py`: the core (105 bytes since format version 2) and the custody record ↔ dataclasses; strict validation in
  the order of [file-format.md § 6.2](file-format.md#62-unsealing) (Q20); offsets,
  `MAX_CUSTODY_LEN` and every label as constants
  ([ADR-0028](decisions.md#adr-0028-a-typed-bounded-custody-record-replaces-the-fixed-80-byte-block)).
- `context.py`: canonical serialization and hashing, exact types
  ([ADR-0033](decisions.md#adr-0033-context-values-must-have-an-exactly-accepted-type)), every
  rejection implemented.

**DoD:** 100 % branch coverage on `format.py`; the offset table asserted against literals;
Hypothesis round-trip on headers in every custody mode; a table-driven test for every context
type and every rejection; `from_bytes` provably raises nothing outside `FormatError` for
arbitrary input up to the longest header.

## M2 — `envelope.py` and `stream.py`

The risky modules. Written last among the primitives, first among the crypto.

- `envelope.py`: the per-file key schedule — body key, nonce prefix, commitment — `kek_id`, and
  the local DEK wrap and unwrap
  ([ADR-0027](decisions.md#adr-0027-a-per-file-salt-drives-the-key-schedule-and-the-header-commits-to-the-key),
  [local wrap amendment](decisions.md#adr-0043-bind-the-local-wrapping-key-to-the-header-core)).
- `stream.py`: STREAM segmentation, nonce construction, the final-chunk flag, per-chunk
  primitives with an explicit index and `last` flag (for random access), truncation
  classification ([ADR-0030](decisions.md#adr-0030-how-a-reader-classifies-truncation-and-when-a-final-chunk-may-be-empty)),
  `MAX_CHUNKS` (Q22), and the I/O contract
  ([ADR-0031](decisions.md#adr-0031-the-stream-io-contract-full-segments-full-writes-blocking-streams)).
- Both pure with respect to randomness: the DEK, salt, KEK and AAD arrive as parameters
  ([architecture.md § 4](architecture.md#4-the-purity-boundary-randomness-lives-at-the-edges)).
- Forward-only I/O through iterators; never seeks, never buffers more than two segments (one
  until [ADR-0070](decisions.md#adr-0070-read-one-block-ahead)).
- **Request public review of `stream.py` and `envelope.py`** when the DoD below is met (Q19).

**DoD:**
- Both modules meet [ADR-0068](decisions.md#adr-0068-set-reviewability-limits-for-cryptographic-modules).
  Each has at most 200 physical lines. Each function or method spans at most
  40 lines and has cyclomatic complexity at most 10.
- Both have 100% line and branch coverage and respect the [module map](architecture.md#2-module-map)
  and acyclic imports. Review any expansion of responsibility.
- The property round-trip passes at every boundary size and under the short-read
  source. The adversarial suite passes for this layer.
- Review both modules line by line against [file-format.md](file-format.md).

The maintainer accepted the [M2 implementation review](dev/m2-implementation-review.md)
as sole human reviewer and author, supported by three external AI reviews
([ADR-0067](decisions.md#adr-0067-accept-the-m2-implementation-review)).

## M3 — `keys.py`, `vault.py`, `readers.py`, `info.py`

The public API is fixed here.

- `keys.py`: `EnvKey`, `FileKey`, `BytesKey` with strict decoding, the entropy floor and
  duplicate detection ([ADR-0029](decisions.md#adr-0029-local-key-sources-envkey-filekey-and-byteskey-with-an-entropy-floor));
  `CallerHeld`; the `KeySource` protocol
  ([ADR-0026](decisions.md#adr-0026-the-library-draws-every-data-key-key-sources-only-wrap-and-unwrap)).
- `vault.py`:
  - `seal`, `unseal`, `seal_bytes`, `unseal_bytes`, `unseal_to_path`, `sealed`, `unsealed`;
  - randomness drawn here and nowhere else, behind the pure seam the vectors use;
  - the context and the call's custody arguments checked before any read (Q23, Q26);
  - `seal_bytes` refused on `CallerHeld()` (Q46);
  - `unseal_to_path` durable on POSIX (Q21).
- `readers.py`: `SealedReader` and `UnsealedReader`, seekable when the source is
  ([ADR-0032](decisions.md#adr-0032-pull-style-readers-vaultsealed-and-vaultunsealed-seekable-when-the-source-is)).
- `info.py`: `inspect()` and `FileInfo`
  ([ADR-0036](decisions.md#adr-0036-inspect-and-the-cli-contract)).
- `Receipt` with `key_id` (Q7); redacted `__repr__` everywhere key material can reach.
- `aegis/__init__.py` exports exactly [architecture.md § 2.2](architecture.md#22-the-public-api).
  This includes the frozen `RotationResult(outcome, recovered)` record.
  [ADR-0046](decisions.md#adr-0046-export-rotationresult-at-m3)

**DoD:**
- the end-to-end round-trip works in all three custody modes, external custody through a fake
  KMS that imports only the public API;
- the readers pass their equivalence and random-access properties;
- `unseal_to_path` removes temporary output on failure, preserves the destination until
  replacement and `fsync`s before renaming, tested on Windows too;
- the secret-hygiene test passes;
- the constant-memory invariant holds at 512 MB for every streaming path.

## M4 — Freeze the format 🔒

The point of no return ([ADR-0013](decisions.md#adr-0013-freeze-the-format-at-milestone-m4)).

**Gate:** review feedback on [file-format.md](file-format.md) triaged (Q19); no open issue
touching bytes on disk.

- Generate `tests/vectors/v1.json` with `tests/vectors/generate.py`, run by hand: every case of
  [tests.md § 3](tests.md#3-layer-1--frozen-vectors-kat) in all three custody modes, and every
  negative vector.
- **Review the output against [file-format.md](file-format.md), offset by offset.**
  The maintainer, who is also the author, accepted the v1 reference as sole human reviewer with
  three AI reviews.
  The [validation record](dev/m4-vector-review.md) identifies the reviewed bytes and
  the participants. [ADR-0052](decisions.md#adr-0052-accept-the-m4-vector-review)
- Wire the KAT test in both directions for every case, including the negative vectors.

**DoD:** the vector file is committed with its "FROZEN" note; CI runs it on every matrix
cell; there is no code path anywhere in the repository that rewrites it.

The final review of M8 then found a weakness that only new bytes could remove. Format version 2
replaces the frozen version 1 before any release
([ADR-0074](decisions.md#adr-0074-bind-each-file-to-its-context-in-the-header)), and its
vectors are frozen since 2026-12-30 ([review record](dev/m8-vector-review.md)).

## M5 — `rotate.py`

The maintainer assessed M5 while M2–M4 were still open, using the
criteria below under [ADR-0057](decisions.md#adr-0057-assess-m5-on-its-own-acceptance-criteria).

[ADR-0035](decisions.md#adr-0035-rotation-write-path-torn-write-journal-public-calls-recursive-runs)
defines both operations. The M5 design specifies [streaming output](decisions.md#adr-0053-always-emit-a-complete-copy-on-successful-rewrap),
[recovery](decisions.md#adr-0054-reconcile-interrupted-rotation-before-a-new-write)
and [module dependencies](decisions.md#adr-0055-place-rotation-below-the-vault).

- `vault.rotate(path)`: recover the DEK and verify the commitment before writing; one write of
  the custody record at offset 105 (`os.pwrite` where available, `seek` + `write` elsewhere),
  then `fsync` (Q8).
- The journal: written and synced before the record, deleted after; leftover journals recovered
  before any new work (Q9, option 3).
- `vault.rewrap(src, dst)` for object stores: the body copied byte for byte, never decrypted.
- Both operations return the `RotationResult` record introduced in M3. When the
  key is already current or the file is caller-held, a fresh `rotate` writes
  nothing and `rewrap` copies the entire input unchanged.

**DoD:**
- the body-byte-identity test passes on all three platforms;
- a killed process leaves a readable file;
- a simulated torn write is recovered;
- an unknown `key_id` or a `KeyMismatch` leaves the file untouched;
- P7 holds.

## M6 — CLI

The maintainer authorized development and assessment of M6 while M2–M4
were still open. Use the criteria below under
[ADR-0058](decisions.md#adr-0058-develop-and-assess-m6-on-its-own-acceptance-criteria).
The dependency on M0–M6 for M8 still holds.

`keygen`, `seal`, `unseal`, `inspect`, `rotate`, with the contract of
[architecture.md § 12](architecture.md#12-the-cli) and
[ADR-0036](decisions.md#adr-0036-inspect-and-the-cli-contract): key options, every context
type, size-derived numbers labelled as such, recursive rotation as specified in Q15.
Use the [three public key methods](decisions.md#adr-0059-keep-cli-key-operations-on-public-classes)
and distinguish [operational I/O failures](decisions.md#adr-0060-report-operational-io-failures-with-exit-code-6).

**DoD:** subprocess integration tests covering every exit code; `inspect` never decrypts
(asserted by giving it a file whose key is not configured); stdin/stdout piping works; the
dogfood test proves the CLI imports only the public API.

## M7 — moved to V2

The Django adapter is not part of 1.0
([ADR-0034](decisions.md#adr-0034-the-django-adapter-moves-to-v2)); it is planned in
[dev/v2-django.md](dev/v2-django.md). The number stays so that references to M8 and M9 remain valid.

## M8 — Documentation and public review

- README with the threat-model paragraph prominent, not in a footnote.
- These documents updated to describe what was actually built.
- **Final review of `stream.py`, `envelope.py` and [file-format.md](file-format.md)** by three AI
  models that work separately, and then by the maintainer
  ([ADR-0073](decisions.md#adr-0073-release-10-on-three-ai-reviews-and-the-maintainers-own)). This is a **release blocker**, per
  [security.md § 4.1](security.md#41-the-accepted-risk).
- Mutation testing run over `stream.py`, `envelope.py`, `format.py`, `context.py`; every surviving
  mutant either killed or explained.
- The benchmark suite meets every objective in [performance.md](performance.md) on both
  reference runners.

**DoD:** review feedback is triaged and either fixed or answered in writing; no open
finding that touches the format.

## M9 — 1.0

- PyPI trusted publishing (OIDC), signed tags, provenance attestations.
- A CHANGELOG that starts here.
- The README says plainly that the library has **not** been independently audited.

**DoD:** `pip install aegis-voynan` works on a clean machine on every supported Python
(3.11–3.14); the frozen vectors pass against the published wheel.

After 1.0.0, two senior engineers validate the project. Corrections ship as 1.0.x releases.

---

## Post-1.0 backlog

Not commitments — the list of things people will ask for, with our current answer.

| Request | Position |
|---|---|
| **Django adapter** | V2: [dev/v2-django.md](dev/v2-django.md). Additive, so it can ship as a 1.x minor release. |
| **KMS providers** (AWS KMS, Vault, Google Cloud KMS) | As separate packages, built on `KeySource`. External custody means no format change. Possibly `aegis-kms-aws` maintained here, never in the core. |
| **Post-quantum algorithms** | The core needs none: it is symmetric ([security.md § 4.2](security.md#42-quantum-computers)). An ML-KEM key source works through `KeySource` without a format change, and can ship as a separate package. |
| **Password-derived keys** (Argon2id) | Today: derive the key yourself and use it as a `BytesKey` KEK ([usage.md § 5.4](usage.md#54-password-derived-keys)). A built-in KDF with stored parameters would be a new suite byte. |
| **Async wrappers** | Only with a demonstrated workload that `asyncio.to_thread` cannot serve ([ADR-0007](decisions.md#adr-0007-no-async-api-in-10)). The ASGI bridge for Django ships with the V2 adapter. |
| **A second suite** (XChaCha20-Poly1305) | For environments without AES-NI. Cheap: a suite byte, a branch in `stream.py`, a new vector file. |
| **Full re-keying** (`aegis rekey`) | Already one line in Python: `new_vault.seal(old_vault.unsealed(src, …), dst, …)`. A CLI command is plausible. |
| **Detached custody** (the record in a database row) | A V2 question ([dev/v2-django.md](dev/v2-django.md), V2-Q1); expressible without a format change. |
| **A `seal` that also returns a plaintext hash** | Refused: business logic of the consumer ([product.md § 4](product.md#4-what-aegis-deliberately-does-not-do)). Callers use `hashlib`. |
| **Compression** | Refused ([ADR-0006](decisions.md#adr-0006-no-compression)). |
| **A browser/WASM implementation** | Only with a committed maintainer. Byte-for-byte sync with the frozen vectors is the hard part, and the vectors make it possible. |
| **SQLAlchemy / FastAPI adapters** | Likely, once the Django adapter has proven the pattern. Same dogfood rule. Until then, [usage.md § 10](usage.md#10-django-and-other-web-frameworks). |
