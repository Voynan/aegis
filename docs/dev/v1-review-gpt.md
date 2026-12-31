# Aegis v1 release review

## 1. Identification

**Private AI review. No independent audit was performed.** Codex, GPT-6 family,
2026-12-27, macOS, CPython 3.14.7, cryptography 51.0.1. The precise model
variant and reasoning effort setting were unavailable to me. I cannot certify
the “GPT 6.3 Astra” designation or maximum effort in ADR-0073. I worked alone
and did not read another current reviewer's report.

| Setup check | Observed |
| --- | --- |
| HEAD | `ac511a1e7107a7ff7a2930dc85ecf61c0e183ee4` |
| HEAD:src | `9d2730101e7870d1a58cfd00673965d15aa40fc0` matches |
| HEAD:tests | `aa269f7b3cd58c0c6d294e7e562596ab38492189` matches |
| HEAD:docs/file-format.md | `c12c3b6fd7e439f9674f854cf975b9f08d2e2b20` matches |
| Scoped porcelain status | Empty |
| Imported package | `$COPY/src/aegis/__init__.py` in a disposable archive of HEAD |
| `python -m pytest -q -p no:cacheprovider` | `1504 passed in 33.68s` |
| Repeat with isolated package paths | `1504 passed in 27.53s` |

I read the working documents, including pending edits. I read the format and
wrote the decoder before inspecting Aegis or its tests. I recorded my findings
before reading the four prior review records. Code citations below are relative
to `src/aegis/` unless qualified. Run examples in a fresh disposable copy with
the prompt's environment and interpreter. All inputs are synthetic.

## 2. Verdict

**Format — publish after fixes.** All 44 frozen cases agreed with an independent
implementation. Clarify the external capacity and error-order rules before
publishing the specification. I recommend keeping the v1 bytes and vectors intact.

**Release — do not publish.** In-place rotation can discard the last working
record after a provider error, and a directory-style string can cause an unintended
file replacement. Resolve G1 and G2, correct the operator guidance, and complete
the outstanding review gates before tagging. Section 9 limits the scope of this verdict.

## 3. Findings

| ID | Severity | File and line | Title | Changes the format | Must fix before 1.0.0 | Evidence | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| G1 | High | `rotate.py:83–84,109–126,177–181`, `vault.py:128–134` | A faulty provider can leave a successful rotation unreadable | no | yes | demonstrated | new |
| G2 | High | `vault.py:315,324` | Directory syntax can replace an existing regular file | no | yes | demonstrated | new |
| G3 | Medium | `vault.py:319–328`, `docs/architecture.md:457–468` | A stopped process can leave separate plaintext behind | no | yes | demonstrated | new |
| G4 | Medium | `docs/file-format.md:524–534,566`, `docs/usage.md:300–304,804–805` | External rotation needs an exact capacity match | no | yes | demonstrated | known |
| G5 | Medium | `docs/security.md:85–87,249–253`, `docs/architecture.md:452–456,475–478` | Key-handling claims exceed the implementation | no | yes | reasoned | new |
| G6 | Low | `docs/security.md:22,65–66`, `info.py:62–69` | Valid files reveal exact plaintext length | no | no | demonstrated | new |
| G7 | Low | `vault.py:156,350–360`, `docs/security.md:220–223` | The documented re-seal fails strict type checking | no | no | demonstrated | new |
| G8 | Low | `readers.py:245–248`, `tests/property/test_readers.py:75–94` | Negative relative positions survive the full suite | no | no | demonstrated | new |
| G9 | Low | `pyproject.toml:28–29,37–38`, `cli/__main__.py:10` | Core-only CLI invocation gives a traceback | no | no | demonstrated | new |
| G10 | Low | `docs/dev/m2-implementation-review.md:30–32` | The M2 record still says public review is required | no | no | reasoned | new |

“Known” means the behavior is recorded in a previous decision. “New” refers
to the specific finding relative to the four records and relevant decisions.
No finding requires changing an accepted format trade-off.

### G1. Validate the replacement before discarding the working record

An external adapter can accidentally clip a byte from a serialized token.
The old record verifies. The new token passes the size check, gets written
and synced, and the journal is removed. The caller receives `rotated` even
though the next open and the next rotation both fail. A user with only this
copy loses access through the provider. Keeping both wrapping keys doesn't
restore the old record.

This reproducer uses the repository's in-memory test service and its normal
previous-key handling. The only change is a serialization error on output.

```python
from pathlib import Path
from aegis import Vault, KeyMismatch
from tests.conftest import fake_kms, rotating_kms

old, ring, current = rotating_kms.__wrapped__(fake_kms.__wrapped__())
p = Path("asset")
before = old.seal_bytes(b"sample", context={})
p.write_bytes(before)
wrap = ring.wrap
ring.wrap = lambda dek, aad: wrap(dek, aad)[:-1]
v = Vault(key=ring)
print(v.unseal_bytes(before, context={}))
print(v.rotate(p), Path("asset.aegis-rotate").exists())
for call in (lambda: v.unseal_bytes(p.read_bytes(), context={}), lambda: v.rotate(p)):
    try:
        print(call())
    except KeyMismatch as e:
        print(type(e).__name__, e.reason)
ring.wrap = wrap
p.write_bytes(before)
print(v.rotate(p), current.unseal_bytes(p.read_bytes(), context={}))
```

```text
b'sample'
RotationResult(outcome='rotated', recovered=False) False
KeyMismatch unwrap
KeyMismatch unwrap
RotationResult(outcome='rotated', recovered=False) b'sample'
```

**Control and scope.** The last line restores a separate test backup and
uses the correct adapter. ADR-0047 and ADR-0049 give the provider responsibility
for opaque bytes. This requires a broken adapter and does not contradict the
reader's checks. The consequence is more severe than an ordinary provider
error because the write destroys a previously usable record. It defeats the
operational expectation of US-016.AC2 that the next rotation is a no-op.
I also reproduced an unusable `rewrap` result, where the separate source survived.

**Fix.** Before committing a changed external record, recover the DEK through
the proposed record and verify it against the original core. Fail before writing
if that operation fails. Document the extra provider call and required permissions.
Test a well-sized but unreadable return and assert that the original still opens.
If the service cannot read new wraps, require a separately verified copy before
retiring the original.

### G2. Preserve the caller's path semantics

`Path(path)` drops a trailing slash or final `/.` before replacement.
An application assembling an output path from a directory and an empty
filename can therefore overwrite an unrelated regular file. Here is the
direct filesystem operation alongside the public API on macOS.

```python
import os
from io import BytesIO
from pathlib import Path
from aegis import Vault, BytesKey

p = Path("sample")
v = Vault(key=BytesKey(bytes(range(32))))
blob = v.seal_bytes(b"new", context={})
for suffix in ("/", "/."):
    p.write_bytes(b"old")
    Path("another").write_bytes(b"new")
    try:
        os.replace("another", "sample" + suffix)
    except OSError as e:
        print(suffix, type(e).__name__, p.read_bytes())
    v.unseal_to_path(BytesIO(blob), "sample" + suffix, context={})
    print("unseal_to_path", p.read_bytes())
```

```text
/ NotADirectoryError b'old'
unseal_to_path b'new'
/. NotADirectoryError b'old'
unseal_to_path b'new'
```

**Control and scope.** Replacing an ordinary file is intentional. The problem
is which path is selected. Authentication succeeded and the two spellings
that the OS rejected both returned success from Aegis. The CLI already
guards this case in `cli/_options.py:61–64` and
`tests/integration/test_cli_files.py` (`test_directory_spelling_never_replaces_a_file`).
That contract in architecture §12 covers the CLI. It does not protect Python
callers of the replacement helper in usage §3.2.

**Fix.** Validate the original filesystem spelling before constructing a
`Path` or reading input. Cover both strings and path-like values that still
carry the suffix. A caller that already constructed a normalized `Path`
has discarded the distinction. Apply the same rule to `rotate` at
`vault.py:276` so both file-changing APIs agree.

### G3. Separate destination atomicity from temporary-file cleanup

A catchable error runs the cleanup in `finally`. Process death does not.
Users of `unseal_to_path`, including named CLI unseal, can have an intact
old destination and a second file containing plaintext. Architecture §10
and US-011.AC6 describe cleanup without this qualification. Usage §3.2
correctly describes when the destination changes.

Run this in a child interpreter in a new temporary directory.

```python
import os
from io import BytesIO
from pathlib import Path
from aegis import Vault, BytesKey

os.mkdir("work")
os.chdir("work")
v = Vault(key=BytesKey(bytes(range(32))))
Path("out").write_bytes(b"old")
os.replace = lambda *a: os._exit(88)
v.unseal_to_path(BytesIO(v.seal_bytes(b"new", context={})), "out", context={})
```

The child exited 88. In the parent directory the following check gave

```python
from pathlib import Path
print(sorted((p.name == "out", p.read_bytes(), oct(p.stat().st_mode & 511))
             for p in Path("work").iterdir()))
# [(False, b'new', '0o600'), (True, b'old', '0o644')]
```

**Control and scope.** Injecting an ordinary `OSError(28, ...)` at file
sync preserved the old destination and left no extra file. The orphan was
private on this host. No partial destination was published. ADR-0037 Q21
specifies sync and rename ordering, which held.

**Fix.** Explain the crash case beside the API and CLI examples. Require a
private destination directory for sensitive output and describe how to
identify abandoned files safely. If adding automated cleanup, scope it to
files owned by the operation and coordinate with active writers.

### G4. Tell provider authors the actual two limits

The 4,096-byte limit includes 18 bytes of record overhead. An external
payload has at most 4,078 bytes. A second rule matters at deployment time.
`rotate.py:97–107` requires the configured capacity to equal the original
capacity even when the ID is current and no new payload is needed. Format
§6.4 puts the no-op ahead of the fit check. The FAQ promises 4 KiB for the
KMS result itself.

```python
from io import BytesIO
from aegis import Vault, AegisError
from tests.conftest import fake_kms

s = fake_kms.__wrapped__()
blob = Vault(key=s).seal_bytes(b"x", context={})
for n in [63, 64, 65, 4078, 4096]:
    t = type(s)()
    t.capacity, t.records = n, s.records
    try:
        v = Vault(key=t)
        print(n, v.unseal_bytes(blob, context={}), end=" ")
        print(v.rewrap(BytesIO(blob), BytesIO()).outcome)
    except AegisError as e:
        print(type(e).__name__, e.field, e.reason)
```

```text
63 b'x' UsageError key capacity
64 b'x' already_current
65 b'x' UsageError key capacity
4078 b'x' UsageError key capacity
ConfigurationError capacity invalid
```

All configured sources could open this nine-byte token. Only capacity 64
could rewrap it. ADR-0028 and ADR-0035 explicitly decide this, and
`tests/unit/test_rewrap.py:65–96` exercises both directions of mismatch.
Keep the check. Put the equality precondition before the no-op in §6.4,
state the payload maximum in §7.1 and the FAQ, and tell operators in usage
§8 to retain the original capacity or re-seal when changing it.

### G5. Limit key-handling assurances to what the library controls

The security guide rules out all secret-dependent branching and promises
specific redaction and exception behavior. Architecture §10 also says the
library clears mutable key buffers where cheap. This gives integrators
stronger assurances about setup and extensions than the code supports.

- `keys.py:23–34` deliberately tests the bytes of a candidate KEK and branches
  on the result. This is the ADR-0029 input filter. The commitment comparison
  separately uses `compare_digest` at `envelope.py:40–43`.
- `vault.py:90–91` prints a constant, and readers use the ordinary object
  representation. Only the local source and caller-held receipt use the
  described 32-byte placeholder. Provider objects and operational errors
  are controlled by the integrator (`keys.py:153–165`, `vault.py:128–134,200–209`,
  ADR-0047). Aegis cannot guarantee their rendering.
- Run `rg -n 'bytearray|\.clear\(' src/aegis`. The buffers are in
  `context.py:66`, `info.py:19` and `stream.py:20`, plus a type check at
  `context.py:30`. No key-clearing operation appears. The key schedule and
  vault store ordinary bytes (`envelope.py:16–37`, `vault.py:336–339`).

**Control and fix.** The explicit memory-dump exclusion at
`docs/security.md:63–64` is sound as a scope statement. The public rendering
test passed. I found no evidence here of a runtime disclosure. Describe
the actual commitment comparison and built-in redaction, remove the buffer
clearing claim, and make provider logging and exception hygiene an explicit
integration responsibility. Qualify the claim that configuration errors
occur only at startup (`docs/usage.md:354`) as well. A changed provider ID
can raise one during use (`tests/unit/test_rotate.py:31–84`).

### G6. State the precision of size metadata

For an intact container anyone using `inspect` can derive the exact byte count.
The guide's 0.03% bound is technically inclusive of zero error, but suggests
uncertainty that users with size-sensitive files cannot rely on. ADR-0047
already specifies the calculation. The numbers remain unauthenticated.

```python
from io import BytesIO
from aegis import BytesKey, Vault, inspect
v = Vault(key=BytesKey(bytes(range(32))))
for n in [0, 1, 65536, 65537]:
    blob = v.seal_bytes(bytes(n), context={})
    print(n, len(blob), inspect(BytesIO(blob)).plaintext_size)
# 0 155 0
# 1 156 1
# 65536 65691 65536
# 65537 65708 65537
```

Say “exact plaintext length for a valid container” in both places. Keep
the existing padding advice. The approximate percentage describes per-chunk
storage overhead.

### G7. Type-check the documented composition

Strict consumers of the typed package cannot use the direct re-seal example
without suppressing an error. Save as `consumer.py` and run it, then run
`MYPYPATH="$COPY/src" python -m mypy --strict consumer.py`.

```python
from aegis import Vault, BytesKey
from io import BytesIO
v = Vault(key=BytesKey(bytes(range(32))))
w = Vault(key=BytesKey(bytes(range(1,33))))
blob = v.seal_bytes(b"data", context={})
dst = BytesIO()
with v.unsealed(BytesIO(blob), context={}) as r:
    w.seal(r, dst, context={})
print(w.unseal_bytes(dst.getvalue(),context={}))
```

```text
b'data'
consumer.py:8: error: Argument 1 to "seal" of "Vault" has incompatible type "UnsealedReader"; expected "BinaryIO"  [arg-type]
Found 1 error in 1 file (checked 1 source file)
```

The runtime works. Mypy 2.4.1 rejects the reader from `readers.py:38,156`
against the public input annotation. Architecture §11 and ADR-0032 make
typed file-like composition important. Accept a protocol describing the
operations actually needed by each stream API. Add this example to the
existing downstream type probe in `tests/unit/test_package.py`.

### G8. Cover a relative seek before the beginning

In a fresh archive only, change `readers.py:246` from
`offset = max(0, self._position + offset)` to
`offset = self._position + offset`. Run the full suite as in §1.
It reported `1504 passed in 29.38s` and, with subprocess imports isolated,
`1504 passed in 26.95s`.

```python
from io import BytesIO
from aegis import Vault, BytesKey
v = Vault(key=BytesKey(bytes(range(32))))
with v.unsealed(BytesIO(v.seal_bytes(b"abc", context={})), context={}) as r:
    print(r.seek(-1, 1), r.tell())
# original  0 0
# changed  -1 -1
```

This is a test gap for US-012.AC4. The checked-in reader behaves correctly.
The property varies absolute positions but uses only a positive relative
move from the current position. Exercise both relative modes across zero
and check the following read as well as the position. M8's four-module
mutation review excluded readers (`pyproject.toml:136–143`).

### G9. Give core-only users an actionable CLI error

The installed metadata registers the command unconditionally. Click is
optional under ADR-0021. In an isolated environment with the archived
package, installed metadata and core dependencies only, `import aegis`
worked. These checks reproduced the mismatch.

```sh
python -I -c 'from importlib.metadata import distribution; print(distribution("aegis-voynan").entry_points)'
python -I -m aegis.cli --help
```

```text
EntryPoints((EntryPoint(name='aegis', value='aegis.cli.__main__:main', group='console_scripts'),))
ModuleNotFoundError: No module named 'click'
```

The second command printed a traceback and exited 1, normally the command's
authentication-failure code. The README explains the extra, so this affects
someone invoking the visible command without installing it. Have the entry
point explain how to install `aegis-voynan[cli]` when Click itself is missing.
Keep the core import independent of Click. Add a core-only smoke test.

### G10. Mark the superseded review requirement as historical

Read the last three lines of `docs/dev/m2-implementation-review.md` beside
`docs/dev/m8-public-review.md:3–6` and `docs/decisions.md:2199–2207`.
The M2 record ends “public review before 1.0 remains required.” A reader
following that record can expect a gate that no longer exists. The sentence
was accurate at closure. Preserve it with a dated pointer to ADR-0073.
`docs/roadmap.md:107` also still calls for a public request. Distinguish that
earlier plan from the final process. README lines 21–27 and security §10
do identify the sole human review and the absence of an audit.

## 4. The six review questions

These answers to `docs/contributing.md:132–138` describe the implementation,
the existing tests and their observed results. They do not certify the
construction against adversarial use.

1. **Can a nonce repeat under interleaving?** Within a body the counter is
   local to the iterator, ranges from zero through at most 2³²−1 and carries
   an explicit last byte (`stream.py:49–53,72–74,88–93,111–123,136–159`).
   Calls share no counter. Independent calls draw fresh inputs
   (`vault.py:336–339`). Local wrapping deliberately uses a zero nonce
   and a core-specific derived key (`envelope.py:51–61`). Returning to the
   same KEK and unchanged core repeats the deterministic wrap described
   at `docs/file-format.md:197–203`. I did not establish a universal
   non-repetition claim across calls.
2. **Who draws the DEK and when is commitment checked?** Both public seal
   paths reach the two draws at `vault.py:163,336–348`. The first is the
   DEK. Recovery and comparison at `vault.py:181–185` precede body work at
   lines 235, 316–321 and 359–360. Rotation verifies the existing record
   at `rotate.py:97–107,122–126,146–158`. G1 concerns the replacement.
3. **What covers the disk bytes?** Core and context digests enter chunk
   AAD at `vault.py:39–44,143–144,185`. Record lengths, ID and padding
   are checked at `format.py:83–97,133–142,171–186`. Local wrap inputs
   are at `envelope.py:51–70`. Provider validation is delegated at
   `vault.py:200–209`. External payload encoding need not be unique.
   The separate recovery journal has a checksum and a verified restoration
   path (`rotate.py:30–51,139–159`). A blanket statement covering all
   output files would also miss plaintext temporaries and raw caller keys.
4. **Truncation, reordering and transplants?** Short bodies and provable
   boundary cuts raise `TruncatedFile`. Other failed blocks raise
   `UnsealFailed` (`stream.py:139–155`, `readers.py:176–209`).
   Earlier authenticated blocks can already be delivered. The supplied
   reorder case in `tests/adversarial/test_stream.py:26–55` and local
   cross-core case in `tests/unit/test_envelope.py:108–120` passed with
   `UnsealFailed` and `KeyMismatch`, respectively. Whole genuine files
   with equal context remain interchangeable under format §7.2.
5. **Can keys reach strings?** The public receipt deliberately exposes
   raw caller key bytes. Built-in representations omit them
   (`readers.py:23–35`, `keys.py:48–49`, `vault.py:90–91`).
   `keygen` deliberately emits encoded key material
   (`cli/__main__.py:53–66`). Library rendering tests passed at
   `tests/invariants/test_public_vault.py:40–89`. G5 scopes that evidence.
6. **Are failures tested as well as success?** There is strong coverage
   for framing, interruption and invalid counts
   (`tests/adversarial/test_final_flag.py:93–239`,
   `tests/unit/test_stream.py:55–130`,
   `tests/unit/test_rotation_recovery.py:250–311`). The gaps in G1, G2
   and G8 remain. No single coverage percentage answers this question.

### Cross-check against security §2

| Claim at `docs/security.md` | Implementation and limit of the evidence |
| --- | --- |
| 38, 44–46, confidentiality, key separation, per-file scope and nonce inputs | `vault.py:125–144,336–339`, `envelope.py:27–37,51–61`, `format.py:29–37` and `stream.py:52–74`. Distinct labelled outputs and per-call state agree with the vectors. Rotation intentionally retains the DEK. |
| 39–41, integrity, commitment and record binding | `context.py:37–80`, `vault.py:39–44,172–215`, `envelope.py:40–43` and `stream.py:88–93`. Provider responsibilities and G1 apply. |
| 42–43, order, completeness and truncation | `stream.py:101–159` and `readers.py:176–217`. Successful seekable open checks the end. Unread interior chunks remain unchecked. |
| 47, version handling | `info.py:28–44`, `format.py:40–65`. Magic, version and suite precede the remainder of the core. Both unknown-field reference cases matched. |

The HKDF inputs and output lengths follow the interface in
[RFC 5869 §2](https://www.rfc-editor.org/rfc/rfc5869.html#section-2).
The 7+4+1 segment IV layout agrees with
[Tink's streaming specification](https://developers.google.com/tink/streaming-aead/aes_gcm_hkdf_streaming).
Aegis derives its prefix and has its own header. The AEAD is the GCM
construction described by [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final).
These comparisons establish conventions only.

## 5. Independent decoder

I wrote a standalone, in-memory Python decoder using the standard library,
HKDF and AESGCM. It imports neither Aegis nor the vector generator. It
parses the core and record, recovers the local DEK or uses the caller key
or the JSON fixture's external lookup, recomputes the commitment, encodes
typed entries in UTF-8 byte order and processes the body by index. The
classifications below are the decoder's own error labels compared to
`error`. The test suite separately checks Python exception types.

The script loaded the complete 4,616,360-byte JSON file without printing
it. SHA-256 was `d3d0c116cdda7f3c6f65f73c517de42ed607285b7a1c6cabb09ac5c6608edde4`,
equal to the M4 record. All 985,485 container bytes across the positive
cases were consumed. **18/18** matched `plaintext_hex`.

| Mode / plaintext bytes | 0 | 1 | 65,535 | 65,536 | 65,537 | 131,072 |
| --- | --- | --- | --- | --- | --- | --- |
| caller-held | pass | pass | pass | pass | pass | pass |
| local-kek | pass | pass | pass | pass | pass | pass |
| external | pass | pass | pass | pass | pass | pass |

**26/26** rejections matched exactly.

| Observed and expected | Cases |
| --- | --- |
| NotAnAegisFile (2) | empty-file, bad-magic |
| MalformedHeader (13) | magic-prefix, unknown-custody, caller-length, local-length, local-payload-length, external-too-short, external-too-long, empty-payload, oversized-payload, nonzero-padding, zero-key-id, short-core, short-record |
| UnsupportedVersion (2) | unknown-version, unknown-suite |
| TruncatedFile (4) | bare-header, short-body, boundary-cut, nonfinal-short-tail |
| KeyMismatch (2) | commitment, wrong-caller-key |
| UnsealFailed (3) | empty-trailing-chunk, final-short-tail, invalid-short-tail |

**Where interpretation was necessary**

- My first harness used the positive case's key for every negative.
  `wrong-caller-key` then opened. Its optional `caller_key_hex` replaces
  that input. Honoring the override produced `KeyMismatch`. The M4 record
  confirms this rule. Name the override in format §9 or a fixture schema.
- At `docs/file-format.md:435–447,467–468`, the argument checks can run
  before reading, but comparing the vault with the file's custody requires
  the header. ADR-0037 Q26 and usage lines 387–390 supply the missing
  mapping. Caller/server mismatch gives `UsageError`, local/external
  mismatch gives `UnknownKek`. ADR-0047 supplies the exact error for an
  invalid external DEK length.
- G4 resolves the discrepancy between record size, payload size and rotation
  capacity. The layout table itself sufficed to parse every case.
- Interpret “two ... segments” at format line 569 as the input look-ahead
  budget. Architecture lines 351–357 also count the output block. A caller
  requesting an unbounded `read()` can of course retain the entire result.

## 6. Permanent after 1.0.0

**Format version.** Preserve the following together under format §8,
including the rejection rules and the ability to read v1 indefinitely.
Change the format version and add a new corpus for incompatible bytes.
Never regenerate `tests/vectors/v1.json` to accommodate drift.

- The magic, version and suite, field order, 73-byte core, custody values,
  salt, commitment, big-endian lengths and core/record boundary. Record
  lengths are 0, 66 or 19–4,096. Preserve the nonzero 16-byte ID, two-byte
  payload length, local 48-byte payload, opaque external bytes and zero padding.
- All hash and HKDF labels including NUL conventions, output lengths,
  local ID and wrapping rules, provider AAD and the two ordered chunk
  digests (format §§3–4). Preserve 65,536-byte segments, 16-byte tags,
  the 7+4+1 nonce, zero-based counter, 2³² chunks or 256 TiB maximum,
  EOF framing, the single empty-file tag and full exact-multiple endings.
- The typed context mapping, UTF-8 ordering, four-byte lengths, tags 1–5,
  signed 64-bit integers, single-byte booleans, empty null and absence of
  implicit conversion or normalization (format §5).
- The mutable record's offset and fixed length. Separately, keep recovery
  support for existing `.aegis-rotate` journals, their label, record length,
  old record and checksum (`rotate.py:16–51`). They can outlive the writer.

**Public major version.** Preserve the following names, argument order,
keyword-only boundaries, defaults, result types and documented semantics.
Architecture §14 treats a supported Python version drop separately.

| Public surface | Contract |
| --- | --- |
| Package | Distribution `aegis-voynan`, import `aegis`, typed exports in `__init__.py:23–47`, lazy `__version__` at lines 51–69 |
| Custody | `EnvKey(primary, previous=())`, `FileKey(primary, previous=())`, `BytesKey(primary, previous=())`, `BytesKey.from_sources(primary, previous=())`, `CallerHeld()`, `CallerHeld.read_key(path)`, `KeySource.key_id`, `capacity`, `wrap(dek, aad)`, `unwrap(key_id, payload, aad)` |
| Vault | `Vault(*, key)`, `generate_kek()`, `seal(src, dst, *, context) -> Receipt`, `unseal(src, dst, *, context, key=None) -> None`, `unseal_to_path(src, path, *, context, key=None) -> None` |
| In memory and pull | `seal_bytes(data, *, context) -> bytes`, `unseal_bytes(blob, *, context, key=None) -> bytes`, `sealed(src, *, context) -> SealedReader`, `unsealed(src, *, context, key=None) -> UnsealedReader` |
| Readers | `read(size=-1)`, `readinto(buffer, /)`, `chunks(size=65536)`, `close()`, context management, source ownership, `readable()`, `seekable()`, sealed `receipt` at observed EOF, unsealed `size`, `seek(offset, whence=0)` and `tell()` where supported |
| Inspection and rotation | `inspect(src) -> FileInfo`, `Vault.rotate(path)` and `Vault.rewrap(src, dst)` returning `RotationResult`. Preserve publication and ownership rules and outcomes `rotated`, `already_current`, `skipped_caller_held`. |
| Frozen results | `Receipt(size, algorithm, version, key, key_id)`, `FileInfo(version, suite, custody, key_id, header_size, container_size, chunks, plaintext_size, size_consistent)`, `RotationResult(outcome, recovered)` |

Preserve the exception hierarchy at `errors.py:4–139` and structured fields.
`AegisError(*, reason)` covers `ConfigurationError(*, field, reason)`,
`UsageError(*, field, reason, type_name=None, hint=None)`,
`UnknownKek(*, file_key_id, available_key_ids, file_custody=None)`,
`FormatError(*, reason)` and `UnsealFailed()`. Preserve the format subclasses
`NotAnAegisFile(*, reason)`, `UnsupportedVersion(*, version, suite=None)`
and `MalformedHeader(*, field, reason)`. Keep `KeyMismatch(*, reason)`
and `TruncatedFile()` under `UnsealFailed`, including the distinction between
`unwrap` and `commitment`. Preserve operational error propagation.

**CLI.** Keep `aegis` and `python -m aegis.cli`, help, standard streams, report
fields and exit meanings (`cli/__main__.py:53–249`, `cli/_options.py:27–117`,
`cli/__init__.py:13–29`).

- `keygen [--force]`, `inspect [SRC]`, `seal [SRC [DST]]`,
  `unseal [SRC [DST]]`, `rotate PATH [--recursive] [--fail-fast]`.
- Primary `--key-env` or `--key-file`, default `AEGIS_MASTER_KEY`.
  Repeatable `--previous-env` and `--previous-file` for opening and rotation.
  Seal's `--caller-held --key-out` and unseal's `--key-in`. Preserve raw
  caller keys versus base64 KEKs.
- `--context`, `--context-int`, `--context-hex`, `--context-bool`,
  `--context-null`, empty CLI context by default and dash for data streams.
- 0 success, 1 opening/authentication, 2 usage, 3 format, 4 unknown KEK,
  5 configuration, 6 operational I/O. Recursive runs retain the first failure.

I would settle provider verification and path interpretation now, widen the
typed stream inputs and make the operational limits explicit. None needs a
new field, cipher suite, public class or exit code.

## 7. What held

### Interrupted operations

I used a separate child per stop, a 65,537-byte test input and real temporary
files. I wrapped each relevant Python write, flush, positional write, sync,
replace and unlink, counting calls in order. The child called `os._exit(88)`
immediately before or after the selected call. The parent checked the resulting
bytes. These are process stops at the stated operation boundaries.

| Path exercised | Stops | Observed result |
| --- | ---: | --- |
| Fresh local rotation | 16 | 11 old and 5 new records |
| Retry starting with a half-written record and valid journal | 22 | 1 still partial, 16 old and 5 new |
| Retry starting with the new record and valid journal | 4 | All new |
| Retry starting with an empty journal | 18 | 13 old and 5 new |
| Authenticated path output | 14 | 11 old destinations, 3 complete replacements |
| Path output with replacement failure and cleanup | 12 | All old destinations |
| Named caller-held seal | 16 | 9 empty pairs, 4 complete keys with empty output, 3 complete pairs |
| Caller-held seal with source failure and cleanup | 10 | Original intact, unfinished outputs possible until cleanup |

All **60 rotation retries** produced the expected complete container, with
the original core and body, no journal and a successful open with the new
key alone. All 26 path stops preserved a whole destination. G3 describes
the separate temporary file. All complete caller-held pairs opened. The
original input survived all 26 seal stops. ADR-0065 explicitly excludes
atomic publication of the pair. The test used the CLI output helper with
named files. It did not test the durability of a pipe recipient.

A 17-byte-at-a-time source and a 13-byte-at-a-time sink recovered all
65,537 bytes. Counts `0`, `True`, `999999` and `None` on a header write
each gave `UsageError` with `dst invalid_write`. A sink discarding data
and returning the exact length yielded a successful receipt, as expected
for an interface that can observe only the reported count.

### Planted defects

Each change was made alone in a new archive. Counts for caught changes
refer to the indicated test file. The survivor ran against the entire suite.

| Change | Observed failing tests | Result |
| --- | --- | --- |
| Count tags in receipt size, `vault.py:145` | `unit/test_vault.py::test_seal_material` in all three modes | 3 failed, 43 passed |
| Advance one extra byte after a short write, `stream.py:46` | `unit/test_stream.py::test_partial_write_resumes_at_the_next_byte`, `test_stream_write_all` | 2 failed, 66 passed |
| Read only 32 bytes when checking caller key length, `keys.py:147` | `unit/test_keys.py::test_read_caller_key_wrong_length` for 33 and 44 bytes | 2 failed, 48 passed |
| Always report no recovery, `rotate.py:181` | `unit/test_rotation_recovery.py::test_reconcile_journal`, `test_reconcile_external`, `test_rotate_io_failure` | 10 failed, 15 passed |
| Ignore within-chunk seek offset, `readers.py:217` | `property/test_readers.py::test_random_access` | 1 failed, 34 passed |
| Recommend string conversion for byte-like inputs, `context.py:31` | `unit/test_context.py::test_invalid_context` for CustomBytes, bytearray and memoryview | 3 failed, 65 passed |
| Remove relative seek lower bound, `readers.py:246` | None, see G8 | 1,504 passed twice |

### Release evidence and comparison

The M2 record covers the same envelope but an earlier stream. I confirmed
`HEAD:src/aegis/stream.py` is `c39f024e336721d68b75f230cd7aa05e856b86fa`
and `HEAD:src/aegis/envelope.py` is `43b0f8425f215f225789801dc75f93cddb6c1813`.
M4's digest and inventory match. The M8 mutation record covers this stream
and reports 799 of 813 changes caught, with 14 explained. G8 is outside that
selection. ADR-0070's full-block wait and ADR-0072's direct full reads,
partial-write views and per-body cipher agree with `stream.py:12–46,101–159`
and the passing I/O tests. Usage lines 93–96 cover the latency concern in
the M8 partial feedback.

CI exercises 12 OS/interpreter combinations, a dependency floor, combined
coverage, lint and the frozen-vector guard (`.github/workflows/ci.yml:47–165`).
The release workflow checks the tag and dependencies, builds, runs the
frozen-vector file against the installed wheel and publishes after those
jobs (`.github/workflows/release.yml:17–139`). The full matrix and candidate
benchmarks are separate. Require their results for the candidate at the
environment approval, as specified in `docs/contributing.md:235–247`.
The placeholder version and planning classifier in `pyproject.toml:7,15`
still need release preparation. M8's final review record remains pending.

## 8. Coverage

**Read in full**

- `docs/file-format.md`, `docs/security.md`, `docs/usage.md`,
  `docs/architecture.md`, `README.md`, `pyproject.toml`,
  `.github/workflows/ci.yml`, `.github/workflows/release.yml`.
- `src/aegis/` — `stream.py`, `envelope.py`, `format.py`, `context.py`,
  `vault.py`, `keys.py`, `readers.py`, `rotate.py`, `info.py`, `errors.py`,
  `__init__.py`, `py.typed` (empty), `cli/__init__.py`, `cli/__main__.py`, `cli/_files.py`,
  `cli/_options.py`, `cli/_rotation.py`.
- `tests/conftest.py`, `tests/vectors/generate.py`.
- `tests/adversarial/` — `test_final_flag.py`, `test_stream.py`.
- `tests/integration/` — `conftest.py`, `test_cli_entry.py`,
  `test_cli_files.py`, `test_cli_inspect.py`, `test_cli_rotation.py`,
  `test_cli_streams.py`.
- `tests/invariants/` — `test_cli_output.py`, `test_inspect_io.py`,
  `test_memory.py`, `test_path_output.py`, `test_public_vault.py`,
  `test_purity.py`, `test_reader_io.py`, `test_rewrap_io.py`,
  `test_rotate_io.py`, `test_rotation_process.py`, `test_stream_io.py`,
  `test_vault_io.py`.
- `tests/property/` — `test_context.py`, `test_format.py`,
  `test_readers.py`, `test_stream.py`, `test_vault.py`.
- `tests/unit/` — `test_benchmark_statistics.py`, `test_context.py`,
  `test_coverage_gates.py`, `test_envelope.py`, `test_errors.py`,
  `test_format.py`, `test_frozen_vectors.py`, `test_hypothesis_profiles.py`,
  `test_info.py`, `test_keys.py`, `test_package.py`, `test_readers.py`,
  `test_rewrap.py`, `test_rotate.py`, `test_rotation_recovery.py`,
  `test_stream.py`, `test_vault.py`.
- After recording findings, `docs/dev/m2-implementation-review.md`,
  `m4-vector-review.md`, `m8-mutation-review.md` and `m8-public-review.md`.

**Read in part** — `tests/vectors/v1.json` was fully loaded and processed by
script as requested. I inspected its schema and results without printing the
corpus. I read selected sections of `docs/decisions.md`, including ADR-0070,
ADR-0072 and ADR-0073, and consulted the applicable sections of the
contributing guide, roadmap, checklist and stories.

**Not read** — none of the requested implementation or test source files.

## 9. Open questions and what you did not check

- I checked functional conformance, interoperability and ordinary failure
  recovery. I did not perform cryptanalytic attacks, vulnerability discovery,
  or independent hostile-input or journal attacks. The supplied negative
  vectors and existing regression suite are the extent of the adversarial
  evidence here. There is no general security proof or independent audit.
- Can every supported rotating provider read under its new primary at
  rotation time? G1 used a local fixture. I did not use a real KMS, HSM or
  object store. Check the intended permissions before settling that policy.
- I did not simulate power loss, controller caches, arbitrary kernel-level
  partial writes or network filesystem durability. The process-stop counts
  apply to Python operation boundaries on macOS. I used serialized writers
  per ADR-0054. I did not run competing rotations on one file. No physical
  disk was filled. The full-disk check injected an error at sync.
- I did not allocate a 256 TiB file, run other OS/interpreter combinations,
  rebuild or publish distributions, run hosted workflows, check private
  advisories or rerun performance measurements. The core-only test used a
  temporary environment with the source and available installed metadata.
- The initial interpreter can resolve the editable checkout when subprocesses
  omit `PYTHONPATH` (`tests/integration/conftest.py:12–25`). I repeated the
  clean and surviving runs with disposable environments that put each
  archive's source first, including in isolated subprocesses. Both passed.
- Confirm the exact reviewer identity and effort from the tool record before
  counting this report toward ADR-0073. The maintainer's written disposition
  of every finding and review of the actual candidate are outstanding.
