# Aegis v1 second review

## 1. Identification

This is an independent AI review with limited scope. It is not an audit.
The maintainer identified the runner as GPT 6.3 Astra (`gpt-6.3-astra`) in Codex,
reasoning effort `xhigh`. Review date 2026-12-30. HEAD was
`3516b64d69fd2373cf89999ad448c81aa704043e`.

`git rev-parse HEAD:src HEAD:tests HEAD:docs/file-format.md` returned the three
expected IDs for the snapshot at `1719581690a274d97a30f4e41d60d41f236bea41`.
`git status --porcelain -- src tests docs/file-format.md` produced no output.

| Object | ID |
| --- | --- |
| src | `c44a9f807ae09a1d22f5879c1ccebdfdef8cf5e9` |
| tests | `a4b709f47a4fde9e62af1d1e0a9e7ff4ccaba014` |
| docs/file-format.md | `a1e611b1f194575a688f144e18be4009725aed83` |

I used a temporary `git archive HEAD` extraction. With `PYTHONPATH=$COPY/src`
and `PYTHONDONTWRITEBYTECODE=1`, the checkout's `.venv/bin/python` imported
`tmp.NJTtQ1rxIX/src/aegis/__init__.py` inside that copy. All Python commands below
use this interpreter and environment unless specified.

Python 3.11.17, `python -m pytest -q -p no:cacheprovider` printed
`2070 passed in 32.79s` in the fresh archive. I repeated the command in a second
fresh archive after the experiments. It returned exit 0 with
`2070 passed in 29.81s` on Darwin arm64.
`python tests/candidate/generate_v2.py` wrote 4,626,820 bytes in the copy.
The SHA-256 was `655f4bb90c88200aa8c5d63ca900a28a4c19fd5e238efbba3f5bff942839a218`.
I ran the requested scoped `git diff ac511a1 HEAD` and checked its inventory
(20 files, 1,135 insertions and 430 deletions). In particular, `stream.py`
is unchanged. I read the current files including the new disk and diagnostics modules.

## 2. Verdict

**Format — publish after fixes.** The candidate interoperated in all three custody
modes, including every supplied rejection and the long case. I recommend no change
to the wire bytes on this evidence. Correct the specification wording in F10 and
finish the outstanding review and vector freeze before making the bytes permanent.

**Release — do not publish.** Fix the stream contract, recovery instructions and
compatibility checks below, and close the gates in `docs/dev/v1-todo.md:514–516`.
This review is **incomplete** under the prompt because the independent attacks in
§6 were outside my scope. Do not count it as a complete adversarial sign-off under
ADR-0073.

I found **0 Critical, 0 High, 4 Medium, 7 Low** within the work performed.
None requires a format change. The counts exclude untested scenarios.

## 3. Findings

| ID | Severity | File and line | Title | Changes the format | Must be fixed before 1.0.0 | Evidence | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| F1 | Medium | `src/aegis/info.py:11–16,102`, `src/aegis/readers.py:179` | Valid read-only adapters can fail after the header | no | yes | demonstrated | new |
| F2 | Medium | `docs/security.md:242–256`, `docs/usage.md:568–574` | Recovery has conflicting prerequisites for a plaintext digest | no | yes | reasoned | new |
| F3 | Medium | `tests/unit/test_package.py:61–148`, `src/aegis/vault.py:317` | Suite accepts removal of a public keyword | no | yes | demonstrated | new |
| F4 | Medium | `docs/architecture.md:473–475`, `src/aegis/vault.py:186–194` | UsageError can follow input consumption and partial output | no | yes | demonstrated | new |
| F5 | Low | `docs/architecture.md:343–350` | AWS example misses a payload rejection | no | no | demonstrated | new |
| F6 | Low | `docs/usage.md:72–78`, `docs/architecture.md:378–389` | Pull memory bound needs a read-size condition | no | no | demonstrated | new |
| F7 | Low | `tests/property/test_readers.py:92–146`, `src/aegis/readers.py:261` | Seek conversion regression survives | no | no | demonstrated | new |
| F8 | Low | `src/aegis/cli/__main__.py:184–202` | Inspect omits the failed output stream | no | no | demonstrated | new |
| F9 | Low | `docs/README.md:92–93` | Index calls the current format frozen | no | yes | demonstrated | new |
| F10 | Low | `docs/file-format.md:303–312` | IV length attributed to the wrong specification | no | yes | reasoned | new |
| F11 | Low | `docs/usage.md:910–911` | Comparison overlooks Fernet token rotation | no | no | demonstrated | new |

For reproductions below, run Python in the disposable copy with this common setup.
The sample key is a deterministic test fixture.

```python
from io import BytesIO
from aegis import BytesKey, UsageError, Vault, inspect

v = Vault(key=BytesKey(bytes(range(32))))
blob = v.seal_bytes(data=b"abc", context={})
```

### F1. The optional seek probe can reject a valid stream

ADR-0079 promises the minimal stream protocols (`docs/decisions.md:2476–2479,2494–2503`
and `docs/architecture.md:165–169`). A streaming adapter may expose a Boolean
capability flag. Its read method satisfies the published type and blocking I/O rules.
Both entry points call the flag as a function after consuming the full local header.
Callers get a raw TypeError and cannot replay a live stream from that position.

```python
class Source:
    seekable = False
    def __init__(self, data: bytes) -> None:
        self.buf = BytesIO(data)
    def read(self, size: int, /) -> bytes:
        return self.buf.read(size)

for method in ("inspect", "unsealed"):
    s = Source(blob)
    try:
        if method == "inspect":
            print(method, inspect(s).plaintext_size)
        else:
            with v.unsealed(s, context={}) as reader:
                print(method, reader.read(1))
    except TypeError as err:
        print(method, s.buf.tell(), type(err).__name__, err)
```

`python -m mypy --strict typed_source.py` reported
`Success: no issues found in 1 source file`. Running it printed

```text
inspect 171 TypeError 'bool' object is not callable
unsealed 171 TypeError 'bool' object is not callable
```

I checked the narrower interpretation that all sources implement Python's full I/O
interface. A method returning False works (`inspect 3`, `unsealed b'a'`), as does
the default branch for an absent method. The explicit promise to accept a source
with only `read` rules out requiring the full interface. Share one capability probe,
use forward-only operation when there is no callable seekability method, and
test both public calls with this adapter. Preserve failures from real I/O methods.

### F2. The incident procedure needs one decision for each kind of evidence

Consider an operator holding only a trusted plaintext digest for a record.
Step 2 requires the digest of the sealed file after its last rotation. Step 3
applies to matches and explicitly includes the plaintext-only case. Step 4 sets
nonmatches aside. The digest cannot pass the stated test in step 2, so the operator
cannot tell whether the file is eligible for step 3. This affects the incident
instructions, without showing a failure in ordinary rotation.

Check `sed -n '238,257p' docs/security.md` against `sed -n '563,577p' docs/usage.md`.
I considered whether the shorter procedure resolves this. It gives the sealed
hash as an example and leaves the plaintext-only case unspecified. The requirement
in the longer procedure remains absolute. ADR-0074 concerns context binding and
does not resolve what evidence the operator has.

Give both guides one decision table. Distinguish a verified current container,
independently verified content only, and absent or conflicting evidence. Reserve
rotation eligibility for the first group under the other conditions already given.
Specify when to recover from a trusted source, how to verify the intended record
and revision, and when to set a file aside. This is a consistency finding from
reading the instructions. I did not simulate a compromise.

### F3. A stable keyword can disappear with a green suite

In a fresh archive I changed only `Vault.seal_bytes(self, data: bytes, *, context: ...)`
to put `/` immediately after `data: bytes`. The implementation still accepts
positional calls. The current public surface test inventories exports and type-checks
several consumers, but misses this call shape. ADR-0079 explicitly protects public
method signatures. Programs that name the input would fail on upgrade.

`python -m pytest -q -p no:cacheprovider --tb=no` printed
`2070 passed in 39.51s` with the change. From the common setup, run
`print('seal_bytes', len(v.seal_bytes(data=b"abc", context={})))` before assigning
`blob`. I checked both call paths with the same interpreter and separate
source roots.

```text
original  seal_bytes 190
changed   TypeError Vault.seal_bytes() got some positional-only arguments passed as keyword arguments: 'data'
```

The original API works. This is a gap in regression coverage. Add a consumer using
the supported keywords and check parameter names, kinds and defaults of stable
methods. Allow compatible optional additions. The import caveat in §10 applies to
CLI subprocesses. This call runs directly in the Python library.

### F4. The error class alone does not establish safe retry

The architecture promises both configuration and usage failures by the first
read. A sink can accept the header and then stop making progress. A caller relying
on that sentence can retry from EOF or append a second header. The I/O checks in
`src/aegis/stream.py:30–46` follow ADR-0031. The inaccurate part is the timing
promise in the guide.

```python
class Paused:
    def __init__(self):
        self.accepted = BytesIO()
    def write(self, b):
        if not self.accepted.tell():
            return self.accepted.write(b)
        return None

src, dst = BytesIO(b"abc"), Paused()
try:
    v.seal(src, dst, context={})
except UsageError as err:
    print(type(err).__name__, err.field, err.reason,
          src.tell(), dst.accepted.tell())
```

Observed `UsageError dst invalid_write 3 171`. All three input bytes have gone
by and the output contains a header. I checked whether the contract excludes
this example. A nonblocking result is indeed invalid, and the exception is
correct, but it is exactly one of the documented UsageError cases
(`docs/decisions.md:908–913`). Even the custody of a file is learned during a
read (`src/aegis/vault.py:199–208,215–245`). Restrict the early guarantee to
specific preflight checks such as context validation and identical input/output.
Tell callers to inspect their stream state and discard partial output on failure.

### F5. The KMS sketch translates only one of two service errors

The [AWS Decrypt reference](https://docs.aws.amazon.com/kms/latest/APIReference/API_Decrypt.html)
distinguishes IncorrectKeyException for a different specified key from
InvalidCiphertextException. For an ID the adapter manages, the contract maps
payload rejection under the identified key to KeyMismatch
(`docs/file-format.md:230–236`, ADR-0049). Code copied from the sketch can
let an SDK exception escape a caller's Aegis error handling, including the
class-specific branches in `src/aegis/rotate.py:120–124,151–159`.

I executed the documented class with a stub, without AWS access.

```python
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

example = Path("docs/architecture.md").read_text().splitlines()
exec("\n".join(example[320:350]))
class IncorrectKeyException(Exception): pass
class InvalidCiphertextException(Exception): pass
kms = Mock(exceptions=SimpleNamespace(
    InvalidCiphertextException=InvalidCiphertextException,
    IncorrectKeyException=IncorrectKeyException))
a = AwsKms(kms, "demo")
for failure in (InvalidCiphertextException, IncorrectKeyException, PermissionError):
    kms.decrypt.side_effect = failure()
    try:
        a.unwrap(a.key_id, b'x', bytes(32))
    except Exception as e:
        print(failure.__name__, type(e).__name__)
```

```text
InvalidCiphertextException KeyMismatch
IncorrectKeyException IncorrectKeyException
PermissionError PermissionError
```

The example is non-normative and Aegis ships no AWS adapter. Translate both
specific rejections in the example, preserve operational failures and test the
distinction in the provider. The result above demonstrates local dispatch only.

### F6. A whole-reader call allocates proportional to the file

The pull example places `read()` beside a constant-memory claim.
[Python's RawIOBase.read](https://docs.python.org/3.11/library/io.html#io.RawIOBase.read)
returns all remaining bytes when called without a size. The measured invariant
uses bounded requests (`tests/invariants/test_memory.py:45–61`). A large download
consumer following the first example can exhaust memory.

```python
import tracemalloc
for n in (1 << 20, 8 << 20):
    data = bytes(n)
    raw = v.seal_bytes(data, context={})
    for method, src in [('sealed', data), ('unsealed', raw)]:
        for how in ('all', 'chunks'):
            with getattr(v, method)(BytesIO(src), context={}) as r:
                tracemalloc.start()
                count = len(r.read()) if how == 'all' else sum(map(len, r.chunks()))
                print(method, n, how, count, tracemalloc.get_traced_memory()[1])
                tracemalloc.stop()
```

Peak traced bytes after opening the reader on this run were

| Input plaintext | sealed read() | sealed chunks | unsealed read() | unsealed chunks |
| ---: | ---: | ---: | ---: | ---: |
| 1 MiB | 2,114,225 | 331,767 | 2,112,705 | 263,609 |
| 8 MiB | 16,906,713 | 331,607 | 16,901,793 | 263,609 |

The exact peaks varied by up to 24 bytes when I reran the standalone snippet.
The bounded example in `docs/usage.md:132–137` is good. Use it from the first
mention and distinguish Aegis working storage from the requested result size.
Keep context size fixed when describing independence from file size.

### F7. Converting an offset with int passes every test

In a fresh copy I replaced `offset = to_index(offset)` with `offset = int(offset)`.
The full command in F3 printed `2070 passed in 40.93s`. The suite exercises ordinary
integer ranges but a reader can now silently select a different byte. Run the
following after the common setup.

```python
class Offset(int):
    def __int__(self): return 0

with v.unsealed(BytesIO(blob), context={}) as r:
    for buf in (BytesIO(b"abc"), r):
        print(type(buf).__name__, buf.seek(Offset(2)), buf.read(1))
```

Both original readers returned `2 b'c'`. The changed Aegis reader returned
`0 b'a'` while BytesIO still returned `2 b'c'`. The changed reader also
accepted `seek(1.9)` at offset 1 where the original raised TypeError. That last
call is outside the annotated type. The subclass is an int. Protect US-012.AC4
with a BytesIO comparison and a non-integral offset rejection test.

### F8. A broken inspect pipe loses its location

`docs/usage.md:751–754` and `docs/architecture.md:594–596` promise the name
of the failing stream. The input scope ends before the first output call.
An operator piping inspection output gets exit 6 as ADR-0060 requires but cannot
tell which end failed from the message.

```python
import os, subprocess, sys
r, w = os.pipe()
os.close(r)
result = subprocess.run([sys.executable, "-m", "aegis.cli", "inspect"],
                        input=blob, stdout=w, stderr=subprocess.PIPE)
os.close(w)
print(result.returncode, result.stderr)
```

Observed `6 b'I/O failure, Broken pipe\n'`. With the same closed pipe,
`seal --key-env TEST_KEY` and a configured test key,
I got `6 b'standard output: I/O failure, Broken pipe\n'`. Put the inspect
report writes in the standard output diagnostic scope and check both the name
and the exit code.

### F9. The index states that the format is frozen

`sed -n '92,93p' docs/README.md` says “The file format is frozen under
[ADR-0013]”. That was true of version 1. A port author following the index could
treat version 2 as final, contrary to the status in `docs/file-format.md:11–15,723–726`
and the amendment in `docs/decisions.md:2274–2277`. In a clean archive,
`ls tests/candidate tests/vectors` showed only `generate_v2.py` in the former
and `generate.py`, `v1.json` in the latter. Link the current status in the index
and distinguish the historical freeze. Update both at the actual v2 freeze.

### F10. The suite fixes a 96-bit IV

Compare `sed -n '303,312p' docs/file-format.md` with
[NIST SP 800-38D §5.2.1.1](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf).
The standard recommends 96 bits and permits other lengths. An implementer needs
the exact length here because the Aegis suite requires it. Attribute the rule
to suite 0x01. The diagram and `src/aegis/stream.py:52–53` already agree.

### F11. Fernet has a rotation API

The usage FAQ tells library evaluators that Fernet has no rotation story.
Running `from cryptography.fernet import MultiFernet` and
`print(MultiFernet.rotate.__qualname__)` printed `MultiFernet.rotate`.
The [MultiFernet documentation](https://cryptography.io/en/latest/fernet/#cryptography.fernet.MultiFernet.rotate)
describes re-encryption of the token under the primary key. State the cost
difference between re-encrypting a token and replacing an envelope record.

### Comparison with earlier records

I recorded F1–F11 before opening the four permitted records. “New” means I
found no prior disposition of that specific defect in them or the corresponding
ADRs. I did not read any private review to infer novelty.

- The M2 record and ADR-0045 cover bad write counts. F4 concerns what may
  already have happened before the documented exception. M4 and ADR-0052
  record the earlier freeze, which explains the historical sentence in F9.
  ADR-0074 explicitly supersedes that status for version 2.
- M8's final mutation count is 837 of 851 killed with 14 explained. Its four
  modules exclude both `readers.py` and `vault.py`. F3 and F7 are independent of
  those survivors. F1 concerns the stream promise in ADR-0079, F5 the example
  for ADR-0049 and F8 the diagnostic location alongside ADR-0060's exit code.
- The outside observation in the M8 final record concerns read-ahead latency.
  F6 concerns the size of a caller's result. I found no disposition of the
  conflicting prerequisites in F2 or the factual statements in F10–F11.
  I accept the specified limits on custody, recovery, publication and review.
- The stream, envelope and generator blobs match the second-round record
  (`c39f024e`, `f203e9eb`, `ee55e37b`). README lines 21–27 and
  `docs/security.md:137–142,333–346` identify the review model, sole human
  reviewer and absence of an independent audit. I found no claim of a completed
  outside review. ADR-0073 records the partial comment and the planned later
  validation. The issue in F9 concerns freeze status.

## 4. The six review questions

Paths in this section are relative to `src/aegis/` unless given in full. These
answers cover observable behavior, the supplied vectors and implementation
structure. They do not provide a cryptographic proof or cover attacker-selected
inputs beyond the supplied tests.

1. **Can a nonce repeat under interleaving?** The writer has per-call state.
   Each iteration of `stream.py:101–123` uses its own index and look-ahead.
   No shared counter is involved. The body uses the 7 + 4 + 1 byte layout in
   `stream.py:49–74`, also used in
   [Tink's streaming specification](https://developers.google.com/tink/streaming-aead/aes_gcm_hkdf_streaming).
   Aegis derives its prefix. I saw no ordinary scheduling path reusing a body
   index in one encryption. Random generation is an assumption, not a
   deterministic guarantee across files. Local wrapping uses a repeated
   all-zero IV by design with a separately derived key bound to the core
   (`envelope.py:80–90`, ADR-0043). A repeat of the same wrap can reproduce
   identical bytes. A decryption retry is not a new encryption.
2. **Who chooses the data key and when is commitment checked?** Both push
   and pull sealing enter `vault.py:375–381` via lines 186–188 and 389–393.
   The vault draws the data key and salt separately. The external provider
   returns the actual ID and payload (`vault.py:142–156`). Opening recovers
   the DEK, verifies commitment, then checks the context before body use
   (`vault.py:196–213,266–269,355–366,403–407`). Rotation checks commitment
   on recovered records and verifies a changed wrap (`rotate.py:92–125`).
   It has no context parameter. Caller-held rotation is a skip.
3. **Are stored bytes covered?** The core and the body have the checks in
   the table below. Mode, fixed lengths, ID constraints and zero padding
   constrain the mutable record. The external provider defines its accepted
   opaque encodings. A journal uses an exact label, length, saved record and
   checksum. The checksum detects damage. Recovery verifies a usable record
   before restoring it (`rotate.py:30–51,144–164`). The raw 32-byte caller key
   and the output plaintext are separate artifacts outside the container
   authentication boundary (`keys.py:176–184`, `cli/_files.py:224–237`,
   `vault.py:359–373`). Inspection and rewrap do not verify body contents.
4. **Truncation, order, transplant?** The documented behavior depends on
   whether the reader can prove a cut. At EOF, a full block can be retried
   with the non-final flag to diagnose TruncatedFile. Other authentication
   failures give UnsealFailed (`stream.py:137–159`). Seekable open verifies
   the end and then each range on demand (`readers.py:193–234`). Index and
   AAD select the expected position and binding. The existing suite checks
   changes to these inputs (`tests/unit/test_stream.py:150–168`,
   `tests/adversarial/test_stream.py:26–56`). A streaming sink may retain
   an authenticated prefix. A complete earlier file with the same context
   has no built-in freshness check (`docs/security.md:78–85`).
5. **Can key material reach a string?** Yes at explicit interfaces. Key
   generation for the CLI emits base64 (`cli/__main__.py:67–80`).
   Caller-held results intentionally expose bytes (`vault.py:172–178`,
   `readers.py:155–163`). The normal renderings of the vault, receipt,
   internal secret values and schedule are redacted
   (`vault.py:109–110`, `readers.py:23–35`, `envelope.py:16–42`).
   The project tests some failed calls as well. I did not search exception
   frames for key contents. No general statement about crash reporters,
   application logging or provider internals follows from these checks.
6. **Are failures tested as well as successes?** Substantial coverage, with
   remaining gaps. The 35 rejection classes in §5 matched. There are tests
   for invalid progress, counter limits, EOF and short writes
   (`tests/unit/test_stream.py:30–125,170–211,310–370`) and repeated
   recovery failures (`tests/unit/test_rotation_recovery.py:61–112,236–300,379–415`).
   Five of seven independent changes were detected. F1, F3, F7 and F8 show
   where current public behavior still lacks checks.

### Mapping to the ten guarantees in docs/security.md §2

| Property | Implementing lines | Evidence and boundary |
| --- | --- | --- |
| Confidentiality at rest | `vault.py:158–168,375–381`, `envelope.py:45–55`, `stream.py:56–74` | The independent decoder agreed on the per-file schedule and recovered all plaintexts. This checks interoperability. |
| Integrity and authenticity | `vault.py:54–59,129–156,215–245`, `format.py:140–193`, `stream.py:77–93,176–187` | Local and fixture rejections agreed. Actual external key identity and payload checks depend on the provider. Output follows successful chunk decryption. |
| Key commitment | `envelope.py:49–61`, `vault.py:205–209`, `rotate.py:92–96` | Commitment and caller-key rejection cases gave KeyMismatch. Comparison uses compare_digest. |
| Binding to a record | `context.py:37–80`, `vault.py:162–168,209–213`, `envelope.py:64–72` | Wrong-context and context-tag diagnoses agreed. Custody mode affects error precedence. |
| Order and completeness | `stream.py:52–53,111–123,136–159` | The 300-chunk result matched across index 255 and exact multiples had one final full segment. |
| Truncation detection | `stream.py:140–153`, `readers.py:193–222` | Four supplied TruncatedFile cases matched and three other EOF cases gave UnsealFailed. |
| Key separation | `format.py:30–39`, `envelope.py:45–55,64–66,75–99` | Distinct labels for body, prefix, commitment, context and local wrapping. Local and external fixture bytes matched. |
| Blast-radius containment | `vault.py:129–156,375–381`, `envelope.py:64–72,80–99` | Per-file inputs and custody-specific checks are present. The qualifications in `docs/security.md:70–85` and `docs/file-format.md:223–228` matter. No independent compromise test. |
| Nonce uniqueness | `vault.py:375–381`, `stream.py:49–53,69–74,85–93,112–123` | The counter is bounded before encoding. Review covered normal generation and known answers only. |
| Forward compatibility | `info.py:44–60`, `format.py:42–67` | Staged discrimination matches the unknown version and suite cases. The v1 test rejects all 40 entries with the v1 prefix on both source types at byte five (`tests/unit/test_frozen_vectors.py:149–166`). |

## 5. Independent decoder

I read the specification before opening the implementation or tests. I wrote the
decoder in the disposable directory with Python's byte operations, SHA-256,
`hmac.compare_digest`, and the HKDF and AESGCM APIs of `cryptography`.
I then read the JSON fixture description to supply the synthetic external
lookup and long plaintext rule. No Aegis import. The two decoders share the
primitive library. The generator uses HMAC directly for its short HKDF outputs
(`tests/candidate/generate_v2.py:40–43`), consistent with
[RFC 5869 §§2.2–2.3](https://www.rfc-editor.org/rfc/rfc5869#section-2.3).

`python decoder.py` in the copy compared plaintext, body key, nonce prefix,
commitment and context tag for every row. Each cell represents the case named
`<column>/<size>`.

| Plaintext bytes | caller-held | local-kek | external |
| ---: | --- | --- | --- |
| 0 | OK | OK | OK |
| 1 | OK | OK | OK |
| 65535 | OK | OK | OK |
| 65536 | OK | OK | OK |
| 65537 | OK | OK | OK |
| 131072 | OK | OK | OK |

`caller-held/large` passed. The JSON gives a recipe and digest, so I built
the container independently, matched its size and SHA-256, decoded it, then
also compared and decoded the bytes returned by the generator's `large()`.
The output was

```text
large 19600170 66f88d6adac2cb61000766dbe2563fcfdd1508bf74764a4dc37efdf9913c2d41
caller-held/large 19595265 OK
Independent container identical to large(): True plaintext matches: True
```

The following are the observed diagnoses, represented by exact class names in
my decoder. All 35 matched `error`. The baseline separately exercises the actual
Aegis classes on seekable and forward-only sources.

| Observed = expected | Cases |
| --- | --- |
| NotAnAegisFile | empty-file, bad-magic |
| MalformedHeader | magic-prefix, unknown-custody, caller-length, local-length, local-payload-length, external-too-short, external-too-long, empty-payload, oversized-payload, nonzero-padding, zero-key-id, short-core, short-record |
| UnsupportedVersion | version-1, unknown-version, unknown-suite |
| TruncatedFile | bare-header, short-body, boundary-cut, nonfinal-short-tail |
| UnknownKek | unknown-local-key, unknown-external-key |
| KeyMismatch | damaged-local-wrap, damaged-external-payload, context-tag-local, context-tag-external, commitment, wrong-caller-key |
| ContextMismatch | context-tag-caller, wrong-context |
| UnsealFailed | empty-trailing-chunk, final-short-tail, invalid-short-tail |

No byte-level guess was needed. I used §6.2 for error precedence, §5 for the
meaning of context in the overview, and §9 for the difference between the
container bytes and the recipe for the large case. The fixture supplies the
external provider semantics, as it must. I found no differing rejection or
container field.

## 6. The required attacks

**Incomplete.** I ran the supplied suite, interoperability checks and independent
I/O reliability tests on synthetic data. I could not conduct independent attacks
to defeat cryptographic protections, extract keys from failed calls, or pursue
destructive exploit scenarios. “Not run” has no pass or fail implication.
Project tests and newly performed experiments are distinguished below.

`B` denotes the unmodified baseline in §1. `R` denotes this separate command
on the archive, which gave `148 passed in 1.21s`.

```sh
"$REPO/.venv/bin/python" -m pytest -q -p no:cacheprovider \
  tests/unit/test_rotate.py tests/unit/test_rewrap.py \
  tests/unit/test_rotation_recovery.py tests/invariants/test_rotation_process.py \
  tests/invariants/test_path_output.py tests/invariants/test_cli_output.py \
  tests/invariants/test_stream_io.py tests/invariants/test_vault_io.py
```

| Step 5 item and variant | What ran | Result |
| --- | --- | --- |
| 1. Caller-held context change with a file key, before rotation | No independent attack | Not run. Ordinary caller-held cases passed §5. |
| 1. Caller-held after rotation | No independent attack | The API defines a skip, with no new wrap. |
| 1. Local custody, before rotation | No independent attack | Not run. The supplied wrong-context control passed. |
| 1. Local custody, after rotation | No independent attack | Not run. Normal rotate and reopen checks below. |
| 1. External custody, before rotation | No independent attack | Not run. The external lookup fixture passed. |
| 1. External custody, after rotation | No independent attack | Not run. Ordinary external rotation is covered in R. |
| 2. Wrong or oversized response | R, `test_new_record_is_opened_first`, `test_rotation_record_size`, `test_rotate_rejection` | Stock rejection and preservation assertions passed. No independent destructive provider test. |
| 2. Change of provider key during a call | R, `test_old_key_id_is_refused` | The tested old-ID result was refused. I did not switch a live provider during an operation. |
| 2. Provider outage | R, `test_new_record_is_opened_first`, `test_reconcile_external` | The PermissionError propagated and the tested originals and recovery evidence were preserved. |
| 3. Process stop during rotate | `python reliability.py`, stop group | Eight stops. Each file opened and retried. See the phase results below. |
| 3. Full disk during rotate | `python reliability.py`, space group | Eight simulated errors. Each file opened and retried. |
| 3. Incomplete journal | Same commands, creation and buffered write | An empty journal coexisted with an intact original. Retry rotated cleanly. |
| 3. Damaged journal | R, `test_reconcile_journal`, `test_damaged_journal_is_kept`, `test_damaged_journal_beside_caller_held` | Existing checksum and incomplete cases passed. No hostile journal construction. |
| 3. Interrupted recovery | `python retry.py`, retry group | Six interruptions after an initial short record write. All six completed on retry. |
| 3. Symbolic link | `python reliability.py`, `python links.py` | Direct rotation and eight stops followed by retry succeeded. Journal next to the real file. |
| 3. Hard link | Same two commands | Direct rotation and eight stops followed by retry through the same name succeeded. Journal next to the name used. |
| 4. Whole or partial keys in failed frames | B includes the project's `test_frame_secrets.py` | Existing checks passed. Independent frame search and extraction not run. |
| 5. Caller-held delivery without a saved key | R, `test_key_is_saved_first`, `test_unsaved_key_delivers_nothing`, `test_late_failure_keeps_key`, `test_killed_process_leaves_key` | Stock order, failure and retention checks passed. No independent attempt to defeat delivery ordering. |
| 5. Removal of a different run's key | R, `test_failed_seal_keeps_the_key_of_another` | The supplied identity check passed. No independent race to remove files. |
| 6. Operator response after a leak | Compared both written procedures, F2 | A decision for one evidence type is ambiguous. No end-to-end incident simulation. |
| 6. Attacker role and acceptance with the new key alone | No independent attack | Not run. Ordinary new-key recovery below says nothing about origin. |

### Independent interruption measurements

The named Python harnesses were temporary. The commands below describe the
child invocations used by the parent runners. All data and outputs lived in fresh
temporary directories. I used Darwin arm64, 65,537 plaintext bytes
(`bytes(range(256))*256 + b'.'`), empty context, two synthetic local keys,
a vault with both keys for retry, and a separate current-only vault for verification.
The first parent ran `python reliability.py MODE PHASE rotate` or
`python reliability.py MODE PHASE path`. Its rotate phases were `create write
flush journal_sync dir record sync unlink`. Its path phases were `write1 write2
sync replace dir`. The second parent used `python retry.py partial - -` to start
each interrupted recovery, followed by `python retry.py retry MODE PHASE`
for `restore sync unlink`. It also ran `python retry.py path MODE PHASE` for
`flush unlink` and `python retry.py local_cli MODE PHASE` for `write1 write2
write3 flush unlink`. The two modes were `stop` and `space`.

For each phase I spawned a new child and intercepted one call. In the stop run
the child made the call and immediately used `os._exit(87)`, with no interpreter
cleanup. In the space run the wrapper raised `OSError(errno.ENOSPC, 'full')`
before the call and the child reported 88. The parent asserted the corresponding
exit status. This tests application boundaries on the host filesystem. It does
not model a device losing cached writes.

For normal rotation, every interrupted file opened before retry with the configured
ring. Every core and body remained byte-identical. After retry all opened with
the current key alone, matched the original and had no journal. In the table
`old` and `new` describe the record on return to the parent. The middle field is
the journal size in bytes or a dash for absence. The last field is the retry's
`recovered` flag. Old led to `rotated` and new to `already_current`.

| Call intercepted in rotate.py:54–79 | Stop just after | ENOSPC just before |
| --- | --- | --- |
| Exclusive journal create | old / 0 / false | old / – / false |
| Journal write | old / 0 / false | old / 0 / false |
| Journal flush | old / 116 / true | old / 0 / false |
| Journal file sync | old / 116 / true | old / 116 / true |
| Parent sync | old / 116 / true | old / 116 / true |
| Record pwrite | new / 116 / true | old / 116 / true |
| Target sync | new / 116 / true | new / 116 / true |
| Journal unlink | new / – / false | new / 116 / true |

For both link variants I repeated the stop column, verified plaintext through the
original path, then retried through the link. The outcomes and flags matched.
I also simulated a real short write by allowing only half the requested record to
reach disk. The initial result was `OSError: Incomplete custody record write`.
With the original valid journal still present, I interrupted the next recovery at
each of the following operations and then retried without interference.

| Recovery operation, rotate.py:144–164 | Stop just after | ENOSPC just before |
| --- | --- | --- |
| Restore pwrite | original restored, journal present | short write still visible, journal present |
| Target sync | original restored, journal present | original restored, journal present |
| Journal unlink | original restored, journal absent | original restored, journal present |

Every last retry produced the complete original plaintext with the current
key alone. The Windows fallback write and a change of hard-link name during
recovery are outside this measurement.

## 7. Permanent after 1.0.0

### Container and reader compatibility

Under `docs/file-format.md:74–95,693–703` a released reader must continue to
understand every released writer. Changes to the frozen encoding require a new
version and vectors. Do not redefine an existing suite value. A newer writer
format requires opt-in. Version 1 was never released and is refused. The v2
candidate would commit the project to the following.

- Exact prefix `41 45 47 00 02 01`, staged rejection, mode at 6, 32 bytes each
  of salt, commitment and context tag at 7, 39 and 71, big-endian two-byte
  custody length at 103, mutable record at 105. No other bytes between fields.
- Modes 0, 1 and 2. Empty caller-held record, 66-byte local record or 19–4096
  external bytes. A nonempty record has a nonzero 16-byte ID, a two-byte
  payload length, the payload and exactly the required zero fill. Local payload
  is 48 bytes. The external provider has fixed capacity 1–4078 and owns its
  opaque payload encoding and validation. Maximum header is 4,201 bytes.
- SHA-256, HKDF-SHA256 and AES-256-GCM, the precise label bytes including
  which end in NUL (`src/aegis/format.py:30–39`), 32-byte DEK and salt,
  32/7/32-byte schedule outputs, 32-byte context tag and the exact inputs
  in format §§3.2–3.6. This includes the unversioned KEK ID label, digest
  truncation, custody digest, local derivation and IV, AAD order and the
  external provider's AAD and key identity obligations.
- Context is mandatory, allowing an explicit empty mapping. Preserve sorting by
  UTF-8 key bytes, no normalization, byte-counted u32 big-endian names and
  values (at most 2³²−1 bytes each), exact types and tags 1 through 5 for text,
  bytes, signed big-endian int64, one-byte Boolean and empty null respectively.
  Preserve both labelled hashes in body AAD and their order.
- Segments of 65,536 bytes with 16-byte tags, at most 2³² segments and
  256 TiB of plaintext. Nonce is derived prefix, zero-based u32 big-endian
  position, then final byte 0 or 1. One final tag even for empty plaintext.
  No extra empty segment at exact multiples. Preserve the specified EOF
  diagnoses, checks before release and range semantics.
- Rotation preserves the 105-byte core, record extent and body. Interrupted
  operations may leave a `.aegis-rotate` journal. Preserve recovery across
  upgrades, including recognition of the current label, length, saved record
  and checksum (`src/aegis/rotate.py:16–51`). Journal migration is separate
  from changing the sealed-file version.

### Python 1.x surface

I enumerated `aegis.__all__` and used `inspect.signature` in the copy. ADR-0079
(`docs/decisions.md:2476–2503`) protects the following exports and calls. The
notation omits `self`. Paths accept strings and text path-like objects. A local
source's previous argument is a sequence of inputs of the same kind.

```text
Vault(*, key)                              key is local, CallerHeld or KeySource
Vault.generate_kek() -> bytes
Vault.seal(src, dst, *, context) -> Receipt
Vault.unseal(src, dst, *, context, key=None) -> None
Vault.sealed(src, *, context) -> SealedReader
Vault.unsealed(src, *, context, key=None) -> UnsealedReader
Vault.seal_bytes(data, *, context) -> bytes
Vault.unseal_bytes(blob, *, context, key=None) -> bytes
Vault.unseal_to_path(src, path, *, context, key=None) -> None
Vault.rotate(path) -> RotationResult
Vault.rewrap(src, dst) -> RotationResult
inspect(src) -> FileInfo

EnvKey(primary, previous=())               environment names
FileKey(primary, previous=())              file paths
BytesKey(primary, previous=())             raw bytes
BytesKey.from_sources(primary, previous=()) -> BytesKey
CallerHeld()
CallerHeld.read_key(path) -> bytes
KeySource.key_id: bytes
KeySource.capacity: int
KeySource.wrap(dek, aad) -> tuple[bytes, bytes]
KeySource.unwrap(key_id, payload, aad) -> bytes

Receipt(*, size, algorithm, version, key, key_id)
FileInfo(*, version, suite, custody, key_id, header_size, container_size,
         chunks, plaintext_size, size_consistent)
RotationResult(*, outcome, recovered)
```

Preserve the existing input types and keyword forms. Sources supply
`read(size, /)`, sinks `write(data, /)` accepting bytes or a memoryview.
Keep short-read and partial-write handling. Preserve the blocking binary contract
and stream ownership. The caller supplies independent streams. Return fields are
frozen, keyword-only and may grow with defaults. Preserve plaintext byte count,
algorithm `AES-256-GCM/STREAM`, version, nullable key and ID, nullable size
estimates, and the outcomes `rotated`, `already_current`, `skipped_caller_held`
plus the recovery flag. Caller-held sealing needs the key-bearing API.

The vault creates `SealedReader` and `UnsealedReader`. Preserve binary
RawIOBase behavior, context management, iteration, `read(size=-1, /)`,
`readall()`, `readinto(buffer, /)`, `readable()`, `chunks(size=65536)`,
`close()`, `closed`, `seekable()` and the forward-only restrictions.
The sealed reader exposes read-only `key` after the first byte in caller mode
and `receipt` after observing EOF. The unsealed reader exposes `size` (None
when forward-only), `seek(offset, whence=0)` and `tell()` for seekable inputs.
Opening successfully transfers source ownership. Preserve failure and iterator
cleanup behavior (`src/aegis/readers.py:52–84,94–131,149–191,238–271`).

### Exceptions and machine-readable details

`src/aegis/errors.py` defines this hierarchy. All have `reason`. The two
provider-facing constructor signatures are expressly stable.

```text
AegisError
  ConfigurationError       field
  FormatError
    NotAnAegisFile          empty, magic
    UnsupportedVersion     version, suite attributes and corresponding reasons
    MalformedHeader        field
  UnknownKek(*, file_key_id, available_key_ids, file_custody=None)
                            same attributes, reason unknown_kek
  UnsealFailed              authentication
    KeyMismatch(*, reason)  unwrap, commitment
    ContextMismatch         context
    TruncatedFile           truncated
  UsageError                field, type_name, hint
```

Keep existing field/reason combinations. New diagnoses may be added.

| Class | Fields and vocabulary |
| --- | --- |
| ConfigurationError | `key` with missing, unreadable, encoding, length, entropy, duplicate or protocol. `key_id` and `capacity` with invalid. |
| MalformedHeader | `magic`, `version`, `suite` with short. `core` and `header` with short or excess. `custody`, `custody_len`, `salt`, `commitment`, `context_tag`, `record`, `payload_len`, `key_id`, `padding` with invalid where checked. Some combinations are internal serialization checks. |
| UsageError | `context`, `key`, `value` with type. Context keys and values also have utf8 and length, and values have range. `key` also has caller_key_required, unexpected_key, custody, receipt_required and capacity. `src` invalid_read, `dst` invalid_write or same_stream, `size` chunk_limit, `path` file_required or journal, `payload` invalid_wrap. |

Provider operational errors and relevant file I/O errors propagate as documented.
Messages, representations, nonexported names and inspection's human-readable
layout may change. Keep secret redaction even when the text changes.

### Command line

Preserve the `aegis` entry point, help and these command forms
(`src/aegis/cli/__main__.py:67–263`, `cli/_options.py:40–70,132–195`).

| Command | Arguments and options |
| --- | --- |
| `keygen` | `--force` for non-terminal output |
| `seal [SRC] [DST]` | Primary and context options, or caller custody with `--caller-held --key-out PATH` and context options |
| `unseal [SRC] [DST]` | Primary, previous and context options, or `--key-in PATH` and context options |
| `inspect [SRC]` | No key required |
| `rotate PATH` | Primary and previous options, `--recursive`, `--fail-fast` with recursion |

Primary means `--key-env NAME` (default `AEGIS_MASTER_KEY`) or
`--key-file PATH`. Previous means repeatable `--previous-env NAME` and
`--previous-file PATH`. Keep single-use and conflict rules. Preserve repeatable
`--context NAME=TEXT`, `--context-int NAME=INTEGER`, `--context-hex NAME=HEX`,
`--context-bool NAME=true|false`, `--context-null NAME` and duplicate-name
rejection. An omitted data stream or `-` denotes standard I/O. Key paths require
names. Master keys use canonical standard base64 for 32 bytes, with one optional
LF or CRLF for a file. Caller files hold 32 raw bytes. Preserve exclusive creation
on seal, key-first publication in caller mode, and authenticated replacement on
named unseal.

Exit codes are 0 success, 1 UnsealFailed and subclasses, 2 usage, 3 format,
4 UnknownKek, 5 configuration and 6 operational I/O, including invalid output
progress. Recursive rotation retains the first failure's code.
Preserve result lines and the recursive summary on stdout, and recursive
failure lines on stderr. In the following templates PATH is ASCII-quoted and
escaped, R is yes or no, and N stands for each decimal count
(`src/aegis/cli/_rotation.py:43–45,112–161`).

```text
OUTCOME recovered=R path=PATH
failed code=N error=CLASS path=PATH
summary total=N rotated=N already_current=N skipped_caller_held=N skipped_external=N skipped_non_aegis=N skipped_link=N skipped_special=N failures=N recovered=N
```

**What I would change now.** Keep the encoding and public names. Resolve the
optional method detection and make the advertised call forms executable tests.
Pin the final reference bytes after review, and make the wheel job consume that
artifact. Clarify the incident and I/O instructions before callers encode those
assumptions into recovery tools.

## 8. What held

### Output, short writes and interruption

I exercised `unseal_to_path` with an existing three-byte destination and the
same two-chunk source as §6. `python reliability.py` intercepted calls to
`stream.write_all` and the sync and replace calls. `python retry.py` added
flush and cleanup. I compared each visible destination byte for byte with
the old value or the complete plaintext and counted sibling `.aegis-*.tmp`
files. For the cleanup case, replacement first failed with ENOSPC.

| Boundary in vault.py:359–373 | Stop after call | ENOSPC before call |
| --- | --- | --- |
| First plaintext write | old, 1 temp | old, 0 temps |
| Second plaintext write | old, 1 temp | old, 0 temps |
| Temporary flush | old, 1 temp | old, 0 temps |
| Temporary sync | old, 1 temp | old, 0 temps |
| Replace | complete, 0 temps | old, 0 temps |
| Directory sync | complete, 0 temps | complete, 0 temps |
| Cleanup unlink after failed replace | old, 0 temps | old, 1 temp |

The replacement boundary matched `docs/usage.md:104–115`. A process stop
can leave a private plaintext temporary file. A cleanup failure can also
leave one. A directory sync error does not roll back the visible replacement.

I separately used the local-custody CLI helper `seal_output` to write a new
file (`python retry.py`, local_cli group). I interrupted the output file's
buffered writes, flush and failure cleanup, using the same child exit checks.
For the cleanup case the third write failed before cleanup began.

| Boundary | Destination bytes on stop after | Destination bytes on ENOSPC before |
| --- | ---: | ---: |
| Header write | 0 | absent |
| Full segment write | 65,723 | absent |
| Final segment write | 65,723 | absent |
| Flush | 65,740 | absent |
| Cleanup unlink | absent | 65,723 |

The complete 65,740-byte result reopened and matched. A newly created name
can exist before success. These results support checking process completion
before publication. This local seal has no replace or file sync step. I did
not use these measurements to infer the state of caller-held key files.

### Ordinary use across interfaces

In a temporary `ordinary.py` I used the same input as §6 and ran these
unmodified CLI commands through `python -m aegis.cli`. Subprocesses inherited
the temporary source root. I captured each binary output in memory or in its
named test file. TEST_OLD and TEST_CUR held the two base64 test fixtures.

| Invocation | Observed result |
| --- | --- |
| `seal - sealed --caller-held --key-out key-file` and `unseal --key-in key-file` on the result | Exit 0, 65,674 container bytes, 32-byte key file with mode 0600, all 65,537 original bytes recovered |
| `seal - - --caller-held --key-out key-stdout` and `unseal --key-in key-stdout` on captured stdout | Same counts, permissions, successful status and exact plaintext |
| `seal - tree/doc --key-env TEST_OLD`, `rotate tree --recursive --key-env TEST_CUR --previous-env TEST_OLD`, `unseal tree/doc --key-env TEST_CUR` | Exit 0, `rotated recovered=no path='tree/doc'`, summary total 1, rotated 1, all other counts zero. Current-only open matched. |

I also shared one local vault among eight threads for 128 independent
`seal_bytes` and `unseal_bytes` round trips, each with its own integer document
context. Every result matched the input and the 128 public salt fields were
distinct. This is a concurrency smoke test with a finite sample.

### Independent planted defects

For each row I used a new `git archive HEAD` extraction and changed one expression
or signature in its copy of a priority 1 module. I pointed PYTHONPATH at that
copy's src and ran `python -m pytest -q -p no:cacheprovider --tb=no` with the
test file shown, or with no selection for the survivors. I stopped a row at the
first failing suite. The pass counts on the first five rows are for those files.

| Change under src/aegis | Test file under tests and detecting tests | Result |
| --- | --- | --- |
| `vault.py:169` count each tag in Receipt.size by adding the whole block length | `unit/test_vault.py`, test_seal_material for caller, local, external | 3 failed, 58 passed |
| `readers.py:265` base SEEK_END on current position | `property/test_readers.py`, test_random_access and test_relative_seek_stops_at_zero | 2 failed, 41 passed |
| `keys.py:147` remove only LF from key files | `unit/test_keys.py`, test_transport with a CRLF file | 1 failed, 49 passed |
| `rotate.py:189` return `saved is not None` as recovered | `unit/test_rotation_recovery.py`, test_reconcile_journal and test_damaged_journal_beside_caller_held for checksum and incomplete, test_rotate_io_failure for write, test_journal_descriptor_closed_on_open_failure | 6 failed, 35 passed |
| `disk.py:15` omit `..` from directory spellings | `unit/test_disk.py`, test_directory_spelling for `..` and `d/..`, test_vault_refuses_directory_spelling for `/..` | 3 failed, 38 passed |
| `readers.py:261` convert the offset with int | Full suite, no detection | 2,070 passed, F7 |
| `vault.py:317` make data positional-only | Full suite, no detection | 2,070 passed, F3 |

The full baseline also includes short reads and partial writes down to a byte
(`tests/property/test_stream.py:25–46`), public concurrency on independent
inputs (`tests/invariants/test_public_vault.py:15–37`), and path output
(`tests/invariants/test_path_output.py:61–91`). F4 was a correctly diagnosed
late write failure. I found no issue with the count checks it exercised.

### Release checks and remaining gate

The package still identifies as `0.0.0`, with Python ≥3.11, cryptography ≥50.0
and the optional Click CLI (`pyproject.toml:5–38`). CI combines coverage,
checks frozen paths for changes other than additions and requires successful
jobs for ci-ok (`.github/workflows/ci.yml:120–165`). The release workflow
checks tag type, signature verification, version, ancestry and ci-ok for
the commit, then requires its dependency audit and build. The isolated wheel
job precedes publication (`.github/workflows/release.yml:31–66,68–115,117–152`).
Only the publish job requests the OIDC write permission.

I ran `python -m pytest -q -p no:cacheprovider tests/unit/test_frozen_vectors.py`
on a fresh archive. It printed `132 passed in 0.24s`. No v2 JSON existed
before or after. Lines 20–24, 120–136 and 169–176 regenerate the candidate in
memory and check its digest. This catches drift relative to the pinned hash.
The frozen-directory guard applies to `tests/vectors/`. The planned freeze
in ADR-0074 is still open. When it happens, the source and wheel jobs should
fail on an absent or modified v2 reference and consume those exact bytes.
I count this as a known pending release step, not another finding.

## 9. Coverage

I did the reading myself. I did not write the reviewed code or corrections
in this session. I have no independent history of contributions by other
sessions of the model family. The decoder, fault harnesses, small consumers
and seven source changes were temporary review experiments only.

| File | Coverage |
| --- | --- |
| `README.md` | read in full |
| `docs/file-format.md` | read in full |
| `docs/security.md` | read in full |
| `docs/architecture.md` | read in full |
| `docs/usage.md` | read in full |
| `pyproject.toml` | read in full |
| `.github/workflows/ci.yml` | read in full |
| `.github/workflows/release.yml` | read in full |
| `src/aegis/__init__.py` | read in full |
| `src/aegis/cli/__init__.py` | read in full |
| `src/aegis/cli/__main__.py` | read in full |
| `src/aegis/cli/_files.py` | read in full |
| `src/aegis/cli/_messages.py` | read in full |
| `src/aegis/cli/_options.py` | read in full |
| `src/aegis/cli/_rotation.py` | read in full |
| `src/aegis/context.py` | read in full |
| `src/aegis/disk.py` | read in full |
| `src/aegis/envelope.py` | read in full |
| `src/aegis/errors.py` | read in full |
| `src/aegis/format.py` | read in full |
| `src/aegis/info.py` | read in full |
| `src/aegis/keys.py` | read in full |
| `src/aegis/py.typed` | read in full |
| `src/aegis/readers.py` | read in full |
| `src/aegis/rotate.py` | read in full |
| `src/aegis/stream.py` | read in full |
| `src/aegis/vault.py` | read in full |
| `tests/adversarial/test_context_binding.py` | read in full |
| `tests/adversarial/test_final_flag.py` | read in full |
| `tests/adversarial/test_stream.py` | read in full |
| `tests/candidate/generate_v2.py` | read in full |
| `tests/conftest.py` | read in full |
| `tests/integration/conftest.py` | read in full |
| `tests/integration/test_cli_entry.py` | read in full |
| `tests/integration/test_cli_files.py` | read in full |
| `tests/integration/test_cli_inspect.py` | read in full |
| `tests/integration/test_cli_rotation.py` | read in full |
| `tests/integration/test_cli_streams.py` | read in full |
| `tests/invariants/test_cli_output.py` | read in full |
| `tests/invariants/test_frame_secrets.py` | read in full |
| `tests/invariants/test_inspect_io.py` | read in full |
| `tests/invariants/test_memory.py` | read in full |
| `tests/invariants/test_path_output.py` | read in full |
| `tests/invariants/test_public_vault.py` | read in full |
| `tests/invariants/test_purity.py` | read in full |
| `tests/invariants/test_reader_io.py` | read in full |
| `tests/invariants/test_rewrap_io.py` | read in full |
| `tests/invariants/test_rotate_io.py` | read in full |
| `tests/invariants/test_rotation_process.py` | read in full |
| `tests/invariants/test_stream_io.py` | read in full |
| `tests/invariants/test_vault_io.py` | read in full |
| `tests/property/test_context.py` | read in full |
| `tests/property/test_format.py` | read in full |
| `tests/property/test_readers.py` | read in full |
| `tests/property/test_stream.py` | read in full |
| `tests/property/test_vault.py` | read in full |
| `tests/unit/test_benchmark_statistics.py` | read in full |
| `tests/unit/test_cli_messages.py` | read in full |
| `tests/unit/test_context.py` | read in full |
| `tests/unit/test_coverage_gates.py` | read in full |
| `tests/unit/test_disk.py` | read in full |
| `tests/unit/test_envelope.py` | read in full |
| `tests/unit/test_errors.py` | read in full |
| `tests/unit/test_format.py` | read in full |
| `tests/unit/test_frozen_vectors.py` | read in full |
| `tests/unit/test_hypothesis_profiles.py` | read in full |
| `tests/unit/test_info.py` | read in full |
| `tests/unit/test_keys.py` | read in full |
| `tests/unit/test_package.py` | read in full |
| `tests/unit/test_readers.py` | read in full |
| `tests/unit/test_rewrap.py` | read in full |
| `tests/unit/test_rotate.py` | read in full |
| `tests/unit/test_rotation_recovery.py` | read in full |
| `tests/unit/test_stream.py` | read in full |
| `tests/unit/test_vault.py` | read in full |
| `tests/vectors/generate.py` | read in full |
| `tests/vectors/v1.json` | read in part |

I parsed all of the legacy JSON, checked the 4,616,360-byte file against
SHA-256 `d3d0c116cdda7f3c6f65f73c517de42ed607285b7a1c6cabb09ac5c6608edde4`,
and reviewed its entries with long hex strings represented by decoded lengths.
I did not read every repeated hex digit in context. The marker `py.typed` is empty.

I also read ADR-0073 through ADR-0079, selected earlier decisions, the review
questions, the documentation index, relevant checklist and roadmap entries,
and, after recording findings, the four permitted prior records in §3.

## 10. Open questions and what you did not check

- The steps requiring an independent search for cryptographic weaknesses,
  chosen-input attacks, key extraction, destructive provider and CLI
  scenarios, and an adversarial compromise exercise remain incomplete.
  The supplied tests, static mapping and ordinary fault cases establish
  only the behavior recorded in §§4–8. This report cannot close those parts
  of the second review.
- The recovery runs used one writer, one host filesystem and ordinary local
  files. I did not test simultaneous writers to the same file, a real power
  cut, actual disk exhaustion, different filesystems or platform-specific
  Windows code. The documented rule is to serialize writers. I did not
  establish durability after loss of power.
- I did not provision an external key service. Provider evidence uses the
  public lookup fixture, local test doubles and the dispatch stub in F5.
  I did not process a 256 TiB file or allocate a 4 GiB context field. For
  those limits I rely on the bounds and the existing reduced-limit tests.
- The baseline uses the requested interpreter and a temporary source tree.
  The CLI fixture in `tests/integration/conftest.py:11–31` creates a restricted
  environment without PYTHONPATH. Isolated imports in this installation
  resolve to the original checkout. The clean sources are identical. Some
  subprocesses in a mutation run can therefore see the baseline. The
  observed F3 and F7 changes were separately confirmed by direct Python
  clients against the changed source roots.
- I reviewed the workflow definitions locally. I did not run hosted CI, build
  a distribution, publish a package, inspect live branch or environment
  protections, confirm private issue status or independently verify any
  person's review. The maintainer's written dispositions, confirmation that
  no format issue is open, and the final v2 reference remain pending.
- For release triage, the main unresolved policy question in the written
  instructions is what evidence qualifies a plaintext-only record for
  recovery (F2). The main interoperability question outside the test
  fixtures is how each deployed provider maps its own service errors (F5).
