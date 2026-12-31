# Aegis v1 release review — Claude Opus 5.6

**Format: publish after fixes. Release: publish after fixes.**
0 Critical, 1 High, 3 Medium, 12 Low.

## 1. Identification

| | |
| --- | --- |
| Reviewer | Claude Opus 5.6 (`claude-opus-5-6`), an AI model |
| Tool | Claude Code |
| Effort | max |
| Date | 2026-12-27 |
| Commit | `ac511a1e7107a7ff7a2930dc85ecf61c0e183ee4` |

**This is an AI review. It is not an audit, and it does not replace one.** It is also not fully
independent: [ADR-0073](../decisions.md#adr-0073-release-10-on-three-ai-reviews-and-the-maintainers-own)
records that Claude helped to write this code. A model can miss the mistakes that a model of the same
family made.

Source check (section 2 of the prompt):

| Object | Expected | Found |
| --- | --- | --- |
| `src/` | `9d2730101e7870d1a58cfd00673965d15aa40fc0` | the same |
| `tests/` | `aa269f7b3cd58c0c6d294e7e562596ab38492189` | the same |
| `docs/file-format.md` | `c12c3b6fd7e439f9674f854cf975b9f08d2e2b20` | the same |
| `git status --porcelain -- src tests docs/file-format.md` | empty | empty |
| Baseline suite in a disposable copy | 1504 passed | 1504 passed in 37.94 s |

Environment: macOS (Darwin 27.2.0), CPython 3.14.7, `cryptography` 51.0.1 with OpenSSL 4.1.1. All
experiments ran in disposable copies outside the checkout. This report is the only file that I
created or changed in it.

## 2. Verdict

**Format: publish after fixes.** The bytes themselves held. A decoder that I wrote from the text alone
opened all 18 cases and rejected all 26 negative files with the right class, and no attack on nonces,
commitment, truncation or parsing worked. But the header does not bind the context (CL-01): one leaked
data key, or the permission to unwrap without the permission to wrap, is enough to make files that open
for any context. `security.md` § 2 promises the opposite. Decide this before 1.0.0. Either bind the
context, which changes the bytes and needs new vectors, or keep the bytes and correct the claims.
After 1.0.0 the first way needs a new format version.

**Release: publish after fixes.** The advice after a master key leak keeps files that the attacker made
(CL-02). A key source that switches its key during a call produces files that never open, while the call
reports success (CL-03). One damaged file puts the complete master key into the reports of a common error
tracker with its default settings (CL-04). Each needs a small change and none touches the vectors, but
the contract of `KeySource` in CL-03 becomes permanent with 1.0.0.

## 3. Findings

I wrote these findings down before I read any earlier review or decision record, as the prompt asks. Only
CL-15 comes from the comparison itself. The status column shows the result of that comparison. Line
numbers refer to the commit above and, for documents with newer uncommitted text, to the checkout.

| ID | Severity | File and line | Title | Changes the format | Fix before 1.0.0 | Evidence | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| [CL-01](#cl-01) | **High** | `file-format.md` 587–590; `security.md` 45, 69–72, 215–223 | One leaked data key forges files for every context | yes, or correct the text | **yes** | demonstrated | new; the ADR-0051 reason is disputed |
| [CL-02](#cl-02) | **Medium** | `security.md` 174, 215–219; `usage.md` 484–490 | The advice after a master key leak keeps the attacker's files | no | **yes** | demonstrated | new |
| [CL-03](#cl-03) | **Medium** | `vault.py` 128–131; `architecture.md` 267 | A key source that switches keys during a call makes files that never open | no | **yes** | demonstrated | new |
| [CL-04](#cl-04) | **Medium** | `envelope.py` 64–70; `security.md` 249–256 | A damaged file puts the master key into error reports with local variables | no | **yes** | demonstrated | new |
| [CL-05](#cl-05) | Low | `security.md` 22, 65–66 | The size leak is exact, not "within 0.03 %" | no | yes | demonstrated | known limit, wrong figure |
| [CL-06](#cl-06) | Low | `vault.py` 315–328; `architecture.md` 465–466 | `unseal_to_path` can leave a plaintext copy and changes the mode or link of the target | no | no | demonstrated | new |
| [CL-07](#cl-07) | Low | `file-format.md` 525–526; `rotate.py` 102–106 | Rotation needs the same capacity; the format text says that the wrap must fit | text only | yes | demonstrated | known (ADR-0035); the text differs |
| [CL-08](#cl-08) | Low | `errors.py` 25–29, 116; `cli/__main__.py` | Messages hide the cause or give the wrong advice | no | no | demonstrated | new |
| [CL-09](#cl-09) | Low | `rotate.py` 169 | The journal is not found through a link, and long names cannot rotate | no | no | demonstrated | new |
| [CL-10](#cl-10) | Low | `architecture.md` 475–478; `usage.md` 360; `pyproject.toml` 52 | Three statements that the code does not keep | no | no | demonstrated | new |
| [CL-11](#5-independent-decoder) | Low | `file-format.md` | Gaps in the format text, listed in section 5 | text only | yes | demonstrated | new; three are answered only in ADRs |
| [CL-12](#cl-12) | Low | `tests/vectors/v1.json` | Wrong decoders pass every frozen vector | no | no | demonstrated | new |
| [CL-13](#cl-13) | Low | `readers.py` 200–201; `vault.py` 326–328 | Two planted defects that nothing catches | no | no | demonstrated | new |
| [CL-14](#cl-14) | Low | `.github/workflows/release.yml` | The release does not check for `main` or a green CI | no | no | reasoned | known as a manual step |
| [CL-15](#cl-15) | Low | `README.md` 21; `security.md` 130, 292; `roadmap.md` 28 | Two places describe the reviewers less clearly than ADR-0073 | no | yes | demonstrated | new |
| [CL-16](#cl-16) | Low | `rotate.py` 62, 74, 80; `usage.md` 446–448 | On macOS, `fsync` alone does not survive a power cut | no | no | reasoned | new |

<a id="cl-01"></a>

### CL-01 — One leaked data key forges files for every context

**High.** Demonstrated. New. ADR-0051 rejected the change that would prevent it, and I dispute its
reason.

**What happens.** Only the chunks authenticate the context, with a key that comes from the data key
(DEK). The header binds the DEK, the salt and the commitment, but not the context. So anybody with the
public 139-byte header of file A and its DEK, or the body key and nonce prefix derived from it, can write
new chunks for any content and any context. The wrapped key in the header stays valid, and the vault
opens the result. The attacker needs neither the master key nor the permission to wrap.

**Who is affected.** Every service whose storage an attacker can write to, once the attacker has one of
these:

| The attacker has | Result |
| --- | --- |
| Read access to an error tracker that records local variables. A report about one damaged body holds the body key and nonce prefix (CL-04) | Files that open for every context under the same master key, without ever having a key or a DEK |
| One DEK that leaked in another way | The same |
| A retired master key K1 and one old copy of a file that was later rotated to K2 | The old copy gives the DEK. The forgery uses the rotated header and opens under K2 alone, long after K1 is gone |
| The permission to unwrap with the KMS but not to wrap, as a service that only reads files has | The same, with one `unwrap` call |

**What it breaks.** `security.md` § 2: "compromising one file's DEK compromises exactly that file." § 5.2
advises to re-seal "the files that matter" after a leak. That is not enough: one other rotated file whose
old copy is exposed gives the attacker a forgery for every context. § 5.2 also says that an attacker with
one DEK "keeps that file until it is re-sealed". Re-sealing it under the same master key changes nothing
for the attacker, because the old header still unwraps. `file-format.md` § 7.2(2) and `security.md` § 3
say that a party that may wrap with the external key can create external files. A party that may only
unwrap can create them too.

**Reproduce.** `envelope.unwrap_local` stands for the leak. After that line the script uses no master
key:

```python
import os
from aegis import BytesKey, Vault, envelope, format as fmt, stream
from aegis.context import canonicalize
from aegis.vault import _body_aad

kek = os.urandom(32)
vault = Vault(key=BytesKey(kek))
a = vault.seal_bytes(b"lunch menu", context={"document_id": "A"})
header = fmt.Header.from_bytes(a[:139])                                  # public bytes
dek = envelope.unwrap_local(kek, header.core, header.record.payload)     # ONE leaked data key

keys = envelope.schedule(dek, header.core.salt)                          # no master key from here on
aad = _body_aad(header.core, canonicalize({"document_id": "B"}))
chunk = stream.encrypt_chunk(stream.body_cipher(keys.body_key), keys.nonce_prefix, aad,
                             b"pay Mallory", index=0, last=True)
print(vault.unseal_bytes(a[:139] + chunk, context={"document_id": "B"}))
```

```
b'pay Mallory'
```

A longer script covers a leaked DEK, a retired master key and the permission to unwrap:

```
--- 1. local KEK, the DEK of document A leaks (crash report, memory, log)
opens as document B: b'PAY 1,000,000 TO MALLORY'
--- 2. K1 leaked, one old copy kept. Every file rotated to K2, old copies purged, K1 dropped
old copy itself: UnknownKek, as security.md 5.2 says
opens as document B under K2 only: b'PAY 1,000,000 TO MALLORY'
--- 3. external custody, attacker may call unwrap (kms:Decrypt) but never wrap (kms:Encrypt)
attacker's KMS calls: ['unwrap']
opens as document B: b'PAY 1,000,000 TO MALLORY'
```

A third script starts without any key. The attacker damages the body of A in the storage, the service
reports the failure to `sentry-sdk` with default settings, and the attacker reads that report:

```
3.1.0 opens as document B: b'pay Mallory'
2.78.0 opens as document B: b'pay Mallory'
```

**Suggested fix.** Two ways. The maintainer decides, and either one closes the finding.

- *In the format.* Add a tag to the core, for example 32 bytes of `HKDF(DEK, salt, "aegis-context-v1" ‖
  context hash)`. The associated data of the wrapped key already covers the core, so a wrapped key would
  then open files for one context only. Rotation keeps the core and still needs no context. Without the
  DEK the tag reveals nothing. A wrong context could also get its own error before the body is read. For
  external custody this works only if the source binds `custody_aad`, which `file-format.md` § 3.4 only
  recommends today. I reasoned this design through but did not build it.
- *In the text.* Correct the places above. Say that after a DEK leak the master key must be retired too.
  Every file whose DEK may be known must be sealed again under the new master key, not rotated. After a
  master key leak, that means every file with an exposed old copy. The other files can be rotated.

ADR-0051 rejects a context commitment because it "would change the immutable core". That is a cost, and
it is lowest now. The ADR does not mention the consequence shown here. Precedents point both ways. The
[AWS Encryption SDK
specification](https://raw.githubusercontent.com/awslabs/aws-encryption-sdk-specification/master/framework/raw-aes-keyring.md)
requires its raw AES keyring to use the encryption context as associated data of the wrapped key, and
[AWS KMS](https://docs.aws.amazon.com/kms/latest/developerguide/encrypt_context.html) binds its
encryption context to the wrap. Tink's
[`KmsEnvelopeAead`](https://raw.githubusercontent.com/tink-crypto/tink-java/main/src/main/java/com/google/crypto/tink/aead/KmsEnvelopeAead.java)
wraps with empty associated data, so it has the same property as Aegis. The property is a legitimate
choice. The promise of § 2 is not.

<a id="cl-02"></a>

### CL-02 — The advice after a master key leak keeps the attacker's files

**Medium.** Demonstrated. New: the documents say that a master key holder can create files, but not what
that means for rotation.

**What happens.** Rotation checks that a key opens the custody record and that the DEK matches the
commitment. It cannot know who made the file. A file that the attacker sealed under the leaked key K1
gets a new record under K2 and stays valid after K1 is retired. Without the rotation it would fail with
`UnknownKek` as soon as K1 is removed. In the same way, every key in `previous` can create files that the
vault accepts, not only open old ones.

**Who is affected.** Everyone who follows the documented procedure after a leak, if the attacker could
write to the storage before.

**What it breaks.** A misleading security statement. `security.md` 174 says "Rotate on a schedule, and
immediately on suspicion". § 5.2 and `usage.md` 484–490 warn only about old copies.

**Reproduce.**

```python
import os, pathlib, tempfile
from aegis import BytesKey, Vault

k1, k2 = os.urandom(32), os.urandom(32)
path = pathlib.Path(tempfile.mkdtemp()) / "7"
# The attacker knows K1 and can write to the storage. Nobody has rotated yet.
path.write_bytes(Vault(key=BytesKey(k1)).seal_bytes(b"pay Mallory", context={"document_id": 7}))
# The maintainer follows security.md § 5.2, then retires K1.
print(Vault(key=BytesKey(k2, previous=[k1])).rotate(path))
print(Vault(key=BytesKey(k2)).unseal_bytes(path.read_bytes(), context={"document_id": 7}))
```

```
RotationResult(outcome='rotated', recovered=False)
b'pay Mallory'
```

**Suggested fix.** In § 5.2 and `usage.md` § 8: after a suspected master key leak, first check each file
against something outside the storage, such as a hash or version in the database. Rotate only the files
that match. Delete or re-seal the others. Say that every key in `previous` can also create files, so a
retired key must leave the ring as soon as the rotation is complete.

<a id="cl-03"></a>

### CL-03 — A key source that switches keys during a call makes files that never open

**Medium.** Demonstrated. New.

**What happens.** `Vault._wrap_record` reads `source.key_id` (`vault.py` 128) and then calls
`source.wrap()` (129–131). The contract calls `key_id` "the key wrap() uses now" (`architecture.md` 267,
ADR-0026), so a source may change it while the program runs. If it changes between the two, the header
names one key and holds a DEK wrapped under another. `seal` still reports success. `rotate` is worse: it
replaces the good record of an existing file, returns `rotated` and deletes its journal. In both cases
the file raises `KeyMismatch` for ever, unless somebody finds the right key ID and writes it into the
header by hand.

**Who is affected.** Users with their own `KeySource` that follows a change of the main key at runtime.
The three bundled sources never change and are not affected. The window is short and a real
service switches rarely, so a loss is rare, but it is silent. In a test with threads, 9 of 20,000 seals
failed with a switch every millisecond, and 43 of 1,000 with a `wrap()` that chooses its key after 2 ms
of network time and a switch every 50 ms.

**What it breaks.** The basic promise of `seal` and `rotate`: a file that the call reports as sealed or
rotated opens again.

**Reproduce.** The source switches its key right after the vault reads `key_id`:

```python
import os
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from aegis import KeyMismatch, Vault

class Kms:
    capacity = 60
    def __init__(self):
        self.ring = {b"A" * 16: os.urandom(32), b"B" * 16: os.urandom(32)}
        self.now = b"A" * 16
    @property
    def key_id(self):                      # "the key wrap() uses now"
        current, self.now = self.now, b"B" * 16      # the operator switches keys right after this read
        return current
    def wrap(self, dek, aad):
        n = os.urandom(12)
        return n + AESGCM(self.ring[self.now]).encrypt(n, dek, aad)
    def unwrap(self, key_id, payload, aad):
        try: return AESGCM(self.ring[key_id]).decrypt(payload[:12], payload[12:], aad)
        except InvalidTag: raise KeyMismatch(reason="unwrap") from None

kms = Kms()
vault = Vault(key=kms); kms.now = b"A" * 16
blob = vault.seal_bytes(b"contract", context={})
print("sealed without an error:", len(blob), "bytes")
try: vault.unseal_bytes(blob, context={})
except KeyMismatch as error: print("KeyMismatch:", error)
```

```
sealed without an error: 175 bytes
KeyMismatch: The key or custody record does not match this file
```

The same source with three keys, switched during `rotate` on a file that opened before:

```
before: b'contract'
RotationResult(outcome='rotated', recovered=False) | files: ['contract.aegis']
after: KeyMismatch - The key or custody record does not match this file
```

**Suggested fix.** In `_wrap_record`, read `key_id` again after `wrap()` and raise if it changed. Nothing
is written before that point, so this covers `seal`, `rotate` and `rewrap`. Settle the contract before
1.0.0 as well, because the protocol becomes permanent: either `wrap()` returns the key ID together with
the payload, or `key_id` is fixed for the life of the source and a program builds a new `Vault` to change
keys. For authors of a source, suggest a round trip at startup: seal and open one small file. That also
finds a source that wraps wrongly, which today shows up only when the first file is opened.

<a id="cl-04"></a>

### CL-04 — A damaged file puts the master key into error reports with local variables

**Medium.** Demonstrated. New. `security.md` 158 warns that crash reporters copy environment variables,
but not local variables.

**What happens.** `envelope.unwrap_local(kek, core, payload)` takes the raw master key as an argument
and raises `KeyMismatch` itself (`envelope.py` 64–70). The key is then a local variable in the traceback.
Tools that record the local variables of each frame record the key. One changed bit in the custody record
of any file is enough.

| Tool with default settings | Exception captured directly | `logger.exception` |
| --- | --- | --- |
| Python `traceback`, `capture_locals=True` (not a default) | complete key | — |
| `sentry-sdk` 3.1.0 | complete key, in `unwrap_local.kek` | no event |
| `sentry-sdk` 2.78.0 | complete key | complete key |
| `loguru` 0.8.0 | — | no key |

Other paths leak less. In caller-held custody the caller's key appears as an argument of `unseal`,
`unseal_bytes` and `_open_body`. A damaged body shows that file's `body_key` and nonce prefix, which is
enough to forge files for every context (CL-01). A failed rotation shows the old master key. A full disk
while sealing, and a wrong commitment in external custody, showed no raw key.

**Who is affected.** Every service that opens files from users and reports errors to such a tool. Any
user can trigger it with one damaged upload. The master key then lies in the error tracker, which
usually more people can read than the key store. An attacker who can write to the storage and read the
tracker can cause this on purpose and gets the master key. I rate it Medium because it needs both, and
because `security.md` promises nothing about local variables. Where many people can read the tracker,
treat it as High.

**What it breaks.** `security.md` § 7: "No exception message, log record or `str()` contains a key". § 8
lists "key material leaking into a log or a `repr()`" as in scope.

**Reproduce.**

```python
import os, traceback
from aegis import BytesKey, KeyMismatch, Vault

kek = os.urandom(32)
vault = Vault(key=BytesKey(kek))
upload = bytearray(vault.seal_bytes(b"x", context={}))
upload[138] ^= 1                                          # one bit of the custody record
try:
    vault.unseal_bytes(bytes(upload), context={})
except KeyMismatch as error:
    report = traceback.TracebackException.from_exception(error, capture_locals=True)
print("master key in the report:", repr(kek) in "".join(report.format()))
```

```
master key in the report: True
```

**Suggested fix.** Raise in a frame that does not hold the raw key: let the function that has the key
return a result, and let its caller raise. Or pass raw keys inside an object whose `repr()` is redacted,
as the public key classes already are. Add a test that walks the frames of every failing path and fails
if a local variable equals a key. In the documents, tell users to turn off recorded local variables for
code that opens files. I tested the setting in both versions: `include_local_variables=False` for 2.78.0
and `data_collection={"stack_frame_variables": False}` for 3.1.0. With it, neither sent the key.

### Low findings

<a id="cl-05"></a>

**CL-05 — The size leak is exact, not "within 0.03 %".** Demonstrated. Known limit with a wrong figure.
`security.md` 22 and 65–66 say that the stored size reveals the length "to within 0.03 %". It reveals the
exact length. For local custody it is `n = size − 139 − 16 × max(1, ⌈(size − 139) / 65552⌉)`:

```
0 -> 155 -> computed 0            65536 -> 65691 -> computed 65536
1 -> 156 -> computed 1            65537 -> 65708 -> computed 65537
1000 -> 1155 -> computed 1000     1000000 -> 1000395 -> computed 1000000
```

All of 50 random lengths came back exactly. `usage.md` § 6 already gives the formula. A reader who trusts
the figure may think that small differences stay hidden. *Fix:* write "reveals the exact length" in both
places.

<a id="cl-06"></a>

**CL-06 — `unseal_to_path` can leave a plaintext copy, and changes the mode or link of the target.**
Demonstrated. New. A process killed during the call leaves its temporary file with a random name, mode
`0600` and the plaintext so far. Nothing removes it later. `architecture.md` 465–466 says that "a failure
removes the temporary file", which is true for errors, but not for a kill, a crash or a power cut. On
success, an existing `0644` target becomes `0600`, and a target that is a symbolic link is replaced
instead of followed. The documents say that the temporary file is
private, but not what happens to an existing target, to a link, or after a crash.

```
left behind: [('tmp53jsmv10', '0o600', 393216, b'SECRET ')]
link is still a link: False | the target still says: b'old' | new mode: 0o600
```

*Fix:* use a recognisable name such as `.aegis-<random>.tmp`, and document the leftover, the mode and
the link in `usage.md` § 3.2.

<a id="cl-07"></a>

**CL-07 — The format text and the code disagree on the capacity for rotation.** Demonstrated. Known:
ADR-0028 and ADR-0035 require an equal capacity. But `file-format.md` 525–526 says "`UsageError` if it
cannot fit". The code (`rotate.py` 102–106) refuses every other capacity, even when the wrap fits:

```
new source opens the file: b'x'
1024 UsageError key capacity | Invalid argument
200 UsageError key capacity | Invalid argument
512 RotationResult(outcome='rotated', recovered=False)
```

*Fix:* say in § 6.4 that the source's capacity must equal the capacity of the file. A second source
object with the old capacity is a working way out, and worth one line in `usage.md`.

<a id="cl-08"></a>

**CL-08 — Messages hide the cause or give the wrong advice.** Demonstrated. New. (That exit 2 can be the
only sign when both streams go to one file is documented in `architecture.md` 550–551.) Each command ran
with its two streams in separate files:

| Command | Output | What the user needs |
| --- | --- | --- |
| `aegis unseal f plain2`, no key configured | "Check the local key. Generate a new key with os.urandom(32) …", exit 5 | The name of the missing variable. A new key cannot open old files |
| `aegis rotate g --key-file k`, unusable journal beside `g` | "Invalid argument", exit 2 | The word "journal". `usage.md` 473 tells users to look for that reason |
| `aegis seal k out --key-file k` | "Invalid argument", exit 2 | That the input is the key file |
| `aegis seal plain out --context a=1 --context a=2` | "Invalid argument", exit 2 | The repeated name |
| `aegis seal missing-file out --key-file k` | "I/O failure.", exit 6 | The file and the cause |

The exceptions already carry `field` and `reason`; the CLI drops them. *Fix:* print them, and give the
advice to make a new key only when sealing.

<a id="cl-09"></a>

**CL-09 — The journal is not found through a link, and long names cannot rotate.** Demonstrated. New.
`rotate.py` 169 puts the journal beside the path that the caller gave. After an interrupted rotation
through a symbolic link, the journal lies beside the link. A rotation of the real file then fails with
exit 1, and opening it says only that the key does not match. Rotating through the link repairs it:

```
journal: ['links/current.aegis-rotate']
rotate the store: exit 1, failed code=1 error=KeyMismatch path='/store/a.aegis'
open the file:    exit 1, The key or custody record does not match this file
rotate the link:  exit 0, rotated recovered=yes path='/links/current'
open the file:    exit 0
```

Hard links behave the same way. A name of 243 bytes or more has no room for the suffix, and rotation
fails with "I/O failure." before it writes. *Fix:* resolve links before choosing the journal's place,
document hard links and the 242-byte limit, and mention a possible interrupted rotation in the text for
`KeyMismatch`.

<a id="cl-10"></a>

**CL-10 — Three statements that the code does not keep.** Demonstrated. New.

- `architecture.md` 475–478: "Where it is cheap we keep key material in `bytearray` and clear it after
  use". No key is ever in a `bytearray`. The three in `stream.py` 20, `context.py` 66 and `info.py` 19
  hold file or context bytes, and none is cleared.
- `usage.md` 360 quotes "sealed with key a3f1… (local KEK); you have b7c2…" for `UnknownKek`. The real
  text is "No configured key for file key ID …". The configured IDs are only in `available_key_ids`.
- `pyproject.toml` 52: "a local build never ships untracked files". In a copy, `uv build --sdist`
  shipped the untracked files `docs/dev/v1-review-private.md` and `tests/scratch-secret.key`. CI builds
  from a clean checkout, so releases are not affected. A local build of this checkout would ship this
  report while it is untracked.

*Fix:* correct or delete each sentence.

<a id="cl-12"></a>

**CL-12 — Wrong decoders pass every frozen vector.** Demonstrated. New. The longest vector has two
chunks. I changed one line of my own decoder, the counter in the nonce:

| Counter in the nonce | Frozen vectors | A real file of 3 chunks | A real file of 300 chunks |
| --- | --- | --- | --- |
| `counter` (correct) | 18/18 and 26/26 | opens | opens |
| `min(counter, 1)` | 18/18 and 26/26 | `UnsealFailed` | `UnsealFailed` |
| `counter % 256` | 18/18 and 26/26 | opens | `UnsealFailed` |

No negative vector covers `UnknownKek`, a damaged local wrap or a wrong context. The unit tests of Aegis
cover all of this, so Aegis itself is safe. But the vectors are the promise to other implementations and
the only test that the release runs against the wheel. *Fix:* add a second vector file, which the CI
guard allows. It needs negative cases for those three classes and one case with at least 257 chunks. For
that case, derive the plaintext from a rule and store only the hash of the container.

<a id="cl-13"></a>

**CL-13 — Two planted defects that nothing catches.** Demonstrated. New. I planted 36 defects (section
7). Neither the 1504 tests nor the lint rules notice these two:

- In `unseal_to_path` (`vault.py` 326–328), cleaning up only after `Exception` instead of in `finally`.
  Ctrl-C would then leave the plaintext in a temporary file. The code is right; no test interrupts it.
- In the seekable reader (`readers.py` 200–201), removing the length check after a read. A source that
  shrinks while a reader is open would raise `UnsealFailed` instead of `TruncatedFile`.

*Fix:* one test each: raise `KeyboardInterrupt` from the source of `unseal_to_path`, and shorten a file
between opening a reader and reading from it.

<a id="cl-14"></a>

**CL-14 — The release does not check for `main` or a green CI.** Reasoned from `release.yml`. Known as a
manual step in `contributing.md` § 9. The workflow checks the tag's signature and version, the
dependencies, the wheel and the vectors, then waits for approval. A signed tag on a commit outside
`main`, or on one whose tests failed, passes all of that. *Fix:* fail unless the commit is on `main` and
its `ci-ok` check passed. Also, `pyproject.toml` 15 still says "Development Status :: 1 - Planning", and
no M9 task mentions it.

<a id="cl-15"></a>

**CL-15 — Two places describe the reviewers less clearly than ADR-0073.** Demonstrated. New. The prompt
asks for this check, and most documents pass it.

- `README.md` 21 names Kaio Vinícios as "the sole human reviewer" without saying that he is the author
  and maintainer. A reader can take that for an outside review.
- `security.md` 130 and 292 and `roadmap.md` 28 credit the draft format review to "an independent
  agent", without saying whether that was a person or an AI. ADR-0073 says that the documents "call the
  reviews AI reviews".

*Fix:* "the maintainer, Kaio Vinícios, was the sole human reviewer", and "an AI agent" if that is what it
was. `security.md` § 10 would also be more complete with the ADR's sentence that the same model families
reviewed M2 and M4 and that Claude helped to write the code.

<a id="cl-16"></a>

**CL-16 — On macOS, `fsync` alone does not survive a power cut.** Reasoned; I did not cut the power. New.
`usage.md` 446–448 says that the journal "makes a power cut mid-write recoverable". Rotation and
`unseal_to_path` use `os.fsync`. The macOS manual, fsync(2), says that the drive may lose data or write
it out of order after `fsync`, and that this "is not a theoretical edge case". It points to `F_FULLFSYNC`
for programs that need the order, and Aegis does not use it. So on a Mac a power cut could keep a torn
record and lose its journal. *Fix:* call `fcntl.fcntl(fd, fcntl.F_FULLFSYNC)` where it exists, or limit
the promise to systems where `fsync` reaches the disk.

## 4. The six review questions

These are the questions of [contributing.md § 7](../contributing.md#7-reviewing).

1. **Can a nonce repeat under any interleaving?** No. Each seal draws a new DEK and salt
   (`vault.py` 339). The body key and nonce prefix come from both (`envelope.py` 31–37), and each chunk
   uses its own index and final flag (`stream.py` 52–53, 101–123). Every call has its own counter, so
   parallel calls share nothing. The local wrap uses a zero nonce, but under a key derived from the
   master key, the salt and the core with its commitment (`envelope.py` 51–61). Wrapping again under the
   same key and core encrypts the same DEK, so the result is the same bytes, not a reuse.
2. **Does every DEK come from `vault.py`, and is the commitment checked before the body?** Yes. The draw
   is at `vault.py` 339. The commitment is checked at `vault.py` 183–184 on every way to open a file, and
   at `rotate.py` 99–101 before every rotation. One way around it exists: `UnsealedReader(src, inputs)`
   is a public name, takes a raw body key and does not check (`readers.py` 159–168). It needs keys that
   the caller already has. See section 6.
3. **Is every byte on disk authenticated or fixed by an exact rule?** Yes, but the header does not bind
   the context (CL-01). The core is in the associated data of every chunk (`vault.py` 39–40) and of the
   wrap (`vault.py` 43–44, `envelope.py` 51–54). A local record has a GCM tag. An external payload is
   checked by the source and the commitment. Padding must be zero (`format.py` 181–182). The journal has
   only a checksum, but a record from it is used only after it unwraps and matches the commitment
   (`rotate.py` 146–155).
4. **What happens on a truncated, reordered or transplanted input?** What `file-format.md` § 6.2 and § 6.3
   promise. In 844,393 containers, most of them damaged, Aegis and my decoder gave the same result
   (section 7). The exception is a transplant to another context by a holder of the DEK
   (CL-01).
5. **Can key material reach a string?** Not through a message, a log record or a `repr()`. It can reach
   an error report that records local variables (CL-04).
6. **Is the failure path as well tested as the success path?** Mostly. Of 36 planted defects, the tests or
   the lint rules caught 32, one had no effect, one only swapped two steps that are racy in either order
   (CL-03), and two went unnoticed, both on failure paths (CL-13).

## 5. Independent decoder

I wrote a decoder and encoder from `file-format.md` alone, before I read `src/` or `tests/`. Two RFC 5869
test cases (A.1 and A.2) confirmed its HKDF. Then I ran it on `tests/vectors/v1.json`.

| Check | Result |
| --- | --- |
| Forward reader (§ 6.2) opens every case | 18/18 |
| Random access reader (§ 6.3) opens every case with the right size | 18/18 |
| Key schedule matches the three stored values | 18/18 |
| Encoder reproduces the file byte for byte | 18/18 |
| Both readers reject every negative file with the expected class | 26/26 |

The negative files matched on the first run. **Gaps in the text (CL-11).** Three are answered only in
ADRs. None made me guess wrong, but another author could:

| Gap | Where | Why it matters |
| --- | --- | --- |
| The master key's length (32 bytes) is never stated | § 3.3 | An implementation could accept other lengths |
| Which custody mismatch gives `UsageError` and which `UnknownKek` | § 6.2 step 3 | Answered only in ADR-0037, Q26 |
| "Steps 1 and 3 settle everything … before a single byte is read" is impossible, because step 3 needs the custody byte | line 467 | ADR-0037, Q23 has the right rule |
| No error class for a source that returns a DEK of the wrong length | § 3.4 | Answered only in ADR-0047 |
| Nothing about Unicode normalisation: "é" as one or as two code points gives two different contexts | § 5 | A file can become unopenable. A warning in `usage.md` § 4 would help too |
| Opening ignores the capacity of the source; only rotation needs it (CL-07) | § 3.4, § 6.4 | A strict reader could refuse a valid file |
| No references for HKDF, AES-GCM or SHA-256 (RFC 5869, NIST SP 800-38D, FIPS 180-4) | whole document | `security.md` § 4 has them, but this document is meant to stand alone |
| The journal's name and bytes appear only in ADR-0035 | § 6.4 | Later versions must still read journals that 1.0 left behind |

## 6. Permanent after 1.0.0

What users will rely on, and what I would settle now:

| Becomes permanent | What I would do now |
| --- | --- |
| The v1 bytes: 73-byte core, 64 KiB chunks, labels, suite `0x01` | Decide on CL-01. I would change nothing else |
| `KeySource` with `key_id`, `capacity`, `wrap` and `unwrap` | Settle CL-03. Aegis calls both methods with positional arguments, so parameter names stay free |
| 23 public names, among them `SealedReader` and `UnsealedReader` | Their constructors take internal inputs, and one skips the commitment check. Say that only `Vault` creates readers, or reject direct construction |
| Fields of `Receipt`, `FileInfo` and `RotationResult` | Make the constructors keyword-only, so that nobody can depend on the order of the fields |
| Exception classes, `reason` and `field` values | The classes are good. Say which values are stable and that messages are not |
| Command options, `AEGIS_MASTER_KEY`, exit codes 0–6, report lines such as `rotated recovered=no path='…'` | Good. Say whether scripts may parse the lines |
| The journal: suffix `.aegis-rotate`, label, layout | Good. It limits names to 242 bytes (CL-09) |
| Rules that can only get looser: the entropy floor for master keys, context types, capacity 1–4,078 | Keep them. A stricter rule later would lock users out of their own files |

## 7. What held

These attacks and experiments failed. Unless noted, they ran the real library code.

- **Nonces, keys, commitment.** I looked for a repeated nonce in parallel calls, rotation, rewrap, the
  zero-nonce wrap, a source that repeats payloads, and a reader that retries a chunk. I also looked for
  two keys for one header and for a commitment check that comes too late. None exists (read from the
  code and the format).
- **Damaged files.** 844,393 containers in all three custody modes. About 95% were damaged and 10% were
  opened with a wrong context. I lowered the chunk size to 64 bytes so that every boundary occurs often.
  The changes were bit flips, cuts, added bytes, swapped, repeated and dropped chunks, and headers and
  records taken from other files. Aegis and my decoder agreed on the error class and on every released
  byte, in forward and random access. For a file of another custody mode I accepted `UsageError` or
  `UnknownKek`, because the text does not say which (section 5). Only unchanged files with the right
  context opened.
- **Readers.** 5,974,680 random operations on the seekable reader matched `BytesIO`. A damaged or
  shortened file never looked like a clean end, not even after the caller swallowed the error and read
  again.
- **Rotation and power loss.** A model of the real `rotate` calls, in which a crash can lose any
  operation that is not yet synced and tear any write. After a first and a second crash, 13,974 states
  for local keys and 13,366 for external ones, no file was lost. The model finds each of three planted
  defects (no journal sync, no directory sync, journal removed first).
- **Kills and interrupts.** A real `SIGKILL` before and after every file system call of `rotate` (18
  points) and `unseal_to_path` (12 points): after `rotate` the file always opened and a second run
  finished the work. After `unseal_to_path` the target was the old or the complete new version.
  `KeyboardInterrupt`, `SystemExit`, `GeneratorExit` and `MemoryError` inside `unseal_to_path` removed
  the temporary file. A `SIGTERM` during `aegis seal` leaves an incomplete output, which every reader
  refuses.
- **Three rotations at once** over 1,500 files: every file opened and no journal remained. Some calls
  failed with `FileNotFoundError` or `FileExistsError`, as documented for unserialized writers.
- **Command line.** Exit codes 0–6 matched the documents. A full disk left no partial output and no
  stray key, and an older output stayed intact. A closed pipe gave exit 6, and an output equal to an
  input, a key or an existing file gave exit 2. Key files had mode `0600` and 32 bytes.
- **Bad sources.** Wrong IDs and capacities give `ConfigurationError`. A wrong value from `wrap()` gives
  `UsageError` before anything is written, and a wrong value from `unwrap()` gives `KeyMismatch`.
- **Bad journals**, read from the code: a valid old record, a link, a directory, an oversized file, and
  the journal of another file all end without a write.

**Planted defects.** I planted 36 defects in the priority 1 modules and `info.py`, one at a time, and ran
the whole suite against each in its own installation. "Tests" counts the failing tests and names up to
two.

| # | Planted defect | Result |
| ---: | --- | --- |
| 1 | Empty last chunk accepted, forward reader | 2 tests: `test_reference_rejection`, `test_decrypt_ending` |
| 2 | The same, seekable reader | 2: `test_reference_rejection`, `test_seekable_open_limit_and_empty_final` |
| 3 | 16-bit chunk counter | 3: `test_indexed_chunk_literal`, `test_nonce_layout` |
| 4 | Final flag from a short block | 69: `test_final_flag_near_boundaries` and others |
| 5 | A short read taken as the end | 160: `test_final_flag.py`, `test_stream.py` and others |
| 6 | `None` from `write()` taken as success | 5: `test_invalid_stream_write_count_is_io`, `test_rewrap_io_errors` |
| 7 | A read after an error looks like the end | 1: `test_failed_read_cannot_be_retried_as_eof` |
| 8 | `seek` keeps the old block | 1: `test_random_access` |
| 9 | No length check after an indexed read | **not caught** (CL-13) |
| 10 | Commitment not checked when opening | 19: `test_public_vault.py` and others |
| 11 | Commitment not checked in rotation | 2: `test_rewrap_rejects_record`, `test_rotate_rejection` |
| 12 | Rotation without directory sync | 3: `test_rotate_order`, `test_rotate_io_failure` |
| 13 | Rotation without journal sync | 3: `test_rotate_order`, `test_rotate_io_failure` |
| 14 | Rotation without target sync | 6: `test_rotate_order`, `test_reconcile_journal` |
| 15 | Journal removed before the write | 14: `test_rotate_order`, `test_rotate_p7` |
| 16 | Recovery removes the journal without a sync | 2: `test_reconcile_journal` |
| 17 | Recovery treats a source outage as a bad record | no test; the lint rule BLE001 rejects it |
| 18 | Unusable journal deleted | 2: `test_reconcile_preserves_failures` |
| 19 | `rewrap` copies with single reads | tests in `test_rewrap_io.py` failed, then a loop used all memory |
| 20 | Same key ID skips the check | 7: `test_rewrap_rejects_record`, `test_rewrap_unchanged` |
| 21 | Key ID read after `wrap()` | no test. As racy as today's order (CL-03) |
| 22 | One DEK for the whole vault | 3: `test_seal_material` |
| 23 | One salt for the whole vault | 4: `test_seal_material`, `test_caller_output_raw` |
| 24 | `unseal_to_path` without file sync | 4: `test_path_output` |
| 25 | `unseal_to_path` without directory sync | 5: `test_path_output`, `test_named_outputs_unseal` |
| 26 | Temporary file removed only after `Exception` | **not caught** (CL-13) |
| 27 | Temporary file in the system directory | 6: `test_path_output` |
| 28 | Unknown key ID falls back to the main key | 18: `test_cli_rotation.py` and others |
| 29 | Length of a DEK from a source not checked | 2: `test_external_contract_recovery` |
| 30 | `True` encoded as the integer 1 | 38: `test_typed_round_trip`, `test_distinct_bindings` |
| 31 | Padding not checked | 6: `test_parser_outcomes`, `test_bad_record_read` |
| 32 | Zero key ID accepted | 4: `test_bad_record_read`, `test_reference_rejection` |
| 33 | Core not bound to the local wrap | 22: `test_unwrap_local_literals`, `test_wrap_local_payload` |
| 34 | Capacity taken from the current source | no test, no effect: rotation already requires an equal capacity |
| 35 | Length checked before the magic | 1: `test_staged_header_errors` |
| 36 | A failed open closes the caller's source | 1: `test_failed_open_leaves_source_with_caller` |

## 8. Coverage

| File | Read |
| --- | --- |
| `docs/file-format.md` | in full |
| `src/aegis/stream.py`, `envelope.py`, `format.py`, `context.py` | in full |
| `src/aegis/vault.py`, `keys.py`, `readers.py`, `rotate.py` | in full |
| `src/aegis/info.py`, `errors.py`, `__init__.py` | in full |
| `src/aegis/cli/`: `__init__.py`, `__main__.py`, `_files.py`, `_options.py`, `_rotation.py` | in full |
| `docs/security.md`, `README.md` | in full |
| `tests/`: every Python file, with `conftest.py` files and `vectors/generate.py` | in full |
| `tests/vectors/v1.json` | by script only, never printed |
| `pyproject.toml`, `.github/workflows/release.yml`, `.github/workflows/ci.yml` | in full |

I also read `docs/usage.md` and `docs/architecture.md` in full, sections 2–5, 7, 9 and 10 of
`docs/contributing.md`, and the release parts of `docs/roadmap.md`, `docs/tests.md` and
`docs/dev/v1-todo.md`. In step 7 I read the four earlier reviews in full and these ADRs: 0014, 0026–0032,
0035–0038, 0041–0068, 0070, 0072 and 0073. I did not open the reports of the other reviewers or the
working files that the prompt excludes.

## 9. Open questions and what I did not check

- **Platforms.** I ran everything on macOS with Python 3.14.7. I did not run Linux, Windows, Python
  3.11–3.13 or `cryptography` 50.0. The hosted CI covers them, but I did not repeat my attacks there.
- **Real hardware and services.** No real power cut (CL-16), and no real KMS or HSM. All sources were
  simulated.
- **Settings outside the repository.** The rules of the `pypi` environment, the tag rules and the PyPI
  publisher are not visible to me. CL-14 depends on them.
- **CL-01.** Does the maintainer accept new v1 bytes and vectors before 1.0.0, or keep the bytes and
  correct the text? ADR-0013 freezes the bytes at M4, but 1.0.0 is the first release that promises them.
- **One file for two contexts.** Whoever knows the DEK could, with about 2⁶⁴ steps, find two contexts for
  which one file is valid, because AES-GCM does not commit to its associated data. The plaintext is the
  same in both. I see no harm in the documented uses. This is reasoned, not shown. The context tag of
  CL-01 would remove it.
- **Performance.** I did not check any performance claim.

---

**Format: publish after fixes. Release: publish after fixes.** Critical 0, High 1, Medium 3, Low 12.
