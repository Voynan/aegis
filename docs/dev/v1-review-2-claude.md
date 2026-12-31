# Aegis v1 — second review, Claude

## 1. Identification

- **Model:** Claude Opus 5.6 (`claude-opus-5-6`).
- **Tool:** Claude Code (Agent SDK), one agent, no subagents, started by the maintainer.
- **Reasoning effort:** max.
- **Date:** 2026-12-30.
- **Commit:** `3516b64d69fd2373cf89999ad448c81aa704043e`.
- **Platform:** macOS (Darwin 27.2.0, arm64), CPython 3.11.17, `cryptography` 51.0.1 with OpenSSL 4.1.1,
  Click 8.5.1, pytest 9.1.1, Hypothesis 6.170.15.

This is a review by an AI model. It is not an audit. The reviewer is also not independent of the code: Claude
helped to write it, and all 46 commits since the first round name Claude Opus 5.6 as co-author (section 9).

Results of section 2 of the prompt:

| Check | Result |
| --- | --- |
| `git rev-parse HEAD:src` | `c44a9f807ae09a1d22f5879c1ccebdfdef8cf5e9`, as expected |
| `git rev-parse HEAD:tests` | `a4b709f47a4fde9e62af1d1e0a9e7ff4ccaba014`, as expected |
| `git rev-parse HEAD:docs/file-format.md` | `a1e611b1f194575a688f144e18be4009725aed83`, as expected |
| `git status --porcelain -- src tests docs/file-format.md` | no output |
| `aegis.__file__` | inside the disposable copy |
| Full suite in the copy | 2070 passed in 29.55 s |
| `tests/candidate/generate_v2.py` | wrote 4,626,820 bytes, SHA-256 `655f4bb90c88200aa8c5d63ca900a28a4c19fd5e238efbba3f5bff942839a218`, the digest that `test_frozen_vectors.py` pins |

## 2. Verdict

**Format: publish.** A decoder written from `docs/file-format.md` alone agreed with all 18 cases, the long case
and the 35 rejections on its first run, and with Aegis on 5,805 damaged files read in four ways. I found no way
to repeat a nonce, open a file under a second key, or move a wrapped file to another context. No finding below
changes a byte. Freeze the vectors before the release.

**Release: publish after fixes.** No finding is Critical or High. The recovery of `rotate`, `unseal_to_path` and the
command line held in every crash that I could model. The losses that I did find need a key source that answers
wrongly, a power cut at a bad moment, or a file under a reserved name (C-02, C-03, C-05, C-11, C-12). Two Medium
findings need an answer first, because users will act on the text from the first day. The documents promise that
error trackers see `<redacted>`, but Rollbar with its default settings receives the master key (C-01). `seal`
reports success for a file that nobody can open when a key source answers wrongly, no document says so, and the
default cannot become stricter after 1.0.0 (C-02). The README should also say what ADR-0073 says about the reviewers
(C-07). Section 7 names two smaller choices that are free only before 1.0.0: the meaning of exit code 1, and what
the command does with names that end in `.aegis-rotate`.

## 3. Findings

No Critical, no High, 2 Medium, 11 Low. None changes the format.

| ID | Severity | File and line | Title | Changes the format | Fix before 1.0.0 | Evidence | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| C-01 | Medium | `docs/security.md:290-296`, `docs/usage.md:450-457`, `src/aegis/envelope.py:16-31`, `tests/invariants/test_frame_secrets.py:55-62` | Keys reach Rollbar, Elastic APM and Raygun | no | yes | demonstrated | new |
| C-02 | Medium | `src/aegis/vault.py:142-156`, `180-194`, `docs/decisions.md:2381` | `seal` reports success for a file that nobody can open | no | yes | demonstrated | disputed (ADR-0076) |
| C-03 | Low | `docs/usage.md:328-346` | The startup check passes a source that ignores the key ID | no | no | demonstrated | new |
| C-04 | Low | `docs/architecture.md:343-350` | The AWS KMS sketch lets a provider error through, also during recovery | no | no | demonstrated with a stand-in client | new |
| C-05 | Low | `src/aegis/rotate.py:79` | A power cut can undo a rotation that reported success | no | no | demonstrated | new |
| C-06 | Low | `src/aegis/cli/__main__.py:183`, `cli/_files.py:41-56` | `aegis inspect` is silent when both outputs share one file | no | no | demonstrated | new |
| C-07 | Low | `README.md:21-27`, `docs/security.md:137-142`, `333-340` | The README and security.md do not say that a reviewer wrote part of the code | no | yes | demonstrated | known (ADR-0073 says it) |
| C-08 | Low | `src/aegis/keys.py:102-104`, `src/aegis/vault.py:93-96` | A key inside a list, tuple or dict is still shown | no | no | demonstrated | new, against the text of ADR-0075 |
| C-09 | Low | `src/aegis/keys.py:44`, `53`, `143`, `168`, `src/aegis/vault.py:81`, `100`, `src/aegis/rotate.py:42-46`, `src/aegis/readers.py:23`, `70`, `88`, `238-258`, `pyproject.toml:138-145` | Defects that no test catches | no | no | demonstrated | new |
| C-10 | Low | `tests/candidate/generate_v2.py` | The vectors skip the limits of the external record and some context values | no | no, but cheapest now | demonstrated | new |
| C-11 | Low | `src/aegis/cli/__main__.py:69-80`, `src/aegis/cli/_files.py:249-263`, `docs/usage.md:596` | New master keys and sealed containers are not synced, and no document says so | no | no | demonstrated, the loss is reasoned | new |
| C-12 | Low | `src/aegis/cli/_rotation.py:92-95`, `src/aegis/rotate.py:46-47`, `183-184` | A rotation is silent about `*.aegis-rotate` files, and can delete one that is not a journal | no | no, but partly free only now | demonstrated | disputed (ADR-0056, ADR-0066) |
| C-13 | Low | `src/aegis/stream.py:1`, `docs/architecture.md:392-394`, `408-409` | Three small errors in the texts | no | no | demonstrated | new |

The scripts below run in the disposable copy of section 2, with its two variables set. Keys are random and local
to each script. I shortened printed keys.

### C-01 Keys reach Rollbar, Elastic APM and Raygun

**What happens.** `security.md` § 7 says: "Sentry and similar tools record the local variables of every frame by
default. Keys inside Aegis show there as `<redacted>`". `usage.md` § 6 repeats it. It is true for Sentry. A key
inside Aegis is a `Secret`, a subclass of `bytes` that is redacted only by its `repr()`. Rollbar and Elastic APM do
not call `repr()` on bytes. Rollbar writes bytes that are not UTF-8 as base64. Elastic APM decodes bytes as UTF-8
text. Raygun calls `str()`, which `keys._Name` does not redact.

I ran the 56 failing calls of the project's own test through each SDK, with default settings and the network
blocked:

| SDK | Calls that record a key | Which |
| --- | --- | --- |
| sentry-sdk 2.78.0 and 3.1.0 | 0 of 56 | |
| Rollbar 1.5.0 | 45 of 56 | old master key 18, new master key 4, data key 16, body key 10, nonce prefix 12 (one call can show several) |
| Elastic APM 6.26.3 | 9 of 56 | the base64 text of a master key in 7, a weak master key in 2 |
| Raygun 8.0.0 | 4 of 56 | a master key passed as a variable name or a path |

Honeybadger 1.3.0 records no variables by default, and Bugsnag 4.9.2 never does. I did not test Datadog, New Relic
or Airbrake.

**Who is affected.** A service that reports to Rollbar with its default settings. One damaged file sends the
current master key to a third party, and the master key opens every file. Whoever can submit a file can cause it,
although only people with access to the reports can read it. The documents told this user that nothing had to be
switched off.

**Guarantee.** `security.md` § 7 and ADR-0075. It is not one of the guarantees of § 2, which is why I rate it
Medium and not High.

**Why no test sees it.** `_rendered()` in `test_frame_secrets.py:55` says that it renders a variable "as trackers
do" and uses `repr()`.

**Reproduce.** With the source of `rollbar` 1.5.0 unpacked in a temporary directory:

```python
# rollbar_min.py ROLLBAR_SRC AEGIS_SRC
import base64, json, os, re, sys
sys.path[:0] = sys.argv[1:]
import rollbar
from aegis import BytesKey, UnsealFailed, Vault

master = os.urandom(32)
vault = Vault(key=BytesKey(master))
damaged = bytearray(vault.seal_bytes(b"report", context={"id": 7})); damaged[130] ^= 1

sent = []
rollbar.init("token", "production", handler="blocking")
rollbar._post_api = lambda path, payload, access_token=None: sent.append(payload)   # nothing is sent
try: vault.unseal_bytes(bytes(damaged), context={"id": 7})
except UnsealFailed: rollbar.report_exc_info()

body = json.loads(sent[0])["data"]["body"]
frames = [f for t in body.get("trace_chain", [body.get("trace")]) for f in t["frames"]]
for f in frames:
    for name, value in (f.get("locals") or {}).items():
        if (m := re.search(r"Secret\) base64:\((.*?)\)", str(value))) and base64.b64decode(m[1]) == master:
            print(f["method"], name, "=", value.replace(m[1], m[1][:6] + "..."), "-> equals the master key")
```

```text
unwrap_local kek = <Undecodable type:(Secret) base64:(TcDZJC...)> -> equals the master key
unwrap_local kek = <Undecodable type:(Secret) base64:(TcDZJC...)> -> equals the master key
```

The line appears twice because Rollbar also sends the frames of the `InvalidTag` behind the error.

**Suggested fix.** At least, before 1.0.0: name Sentry alone, say that Rollbar, Elastic APM and Raygun do show
keys, and give the setting that turns variables off in each (`locals={"enabled": False}`,
`COLLECT_LOCAL_VARIABLES=off`, `transmit_local_variables=False`). Better: keep a key in an object that is neither
`bytes` nor `str`, and take the bytes out only inside the call to `cryptography`. Then the test should look for the
key in the value itself, not in its `repr()`. `Secret` is private, so the better fix can also come in a 1.0.x.

**Attempt to refute.** The script uses only the public API and default settings, and the decoded base64 equals the
key. The finding stands.

### C-02 `seal` reports success for a file that nobody can open

**What happens.** With an external key source, `seal`, `sealed` and `seal_bytes` store the record that `wrap()`
returned and do not check that it opens. If the record is wrong, the caller gets a normal `Receipt`. The data key
existed only during that call, so the content is lost. `rotate` and `rewrap` got this check in ADR-0076, and it held
against every wrong answer that I tried. The same answers make `seal` return a file that cannot be opened: random
bytes, a wrap of another data key or for another `aad`, a wrap under a key that the source does not manage or under
another key than the one it names, and a payload one byte short.

**Why I dispute the reason.** ADR-0076 rejects a check on every seal because "a service that only seals may lack the
permission, and the source of the data still exists". The first half justifies a way to switch the check off. The
second half is wrong for the main use in the documents: `usage.md` § 10.1 seals an upload straight into storage, and
after the response nobody has the content. The loss shows up at the first download, for every file since the fault
began.

**Would a user learn about it in time?** Not plainly. `security.md` § 3 does not list it. `usage.md:320` says
"Sealing only wraps". The startup check of § 5.2 runs once, so it cannot find a source that goes wrong later.

**Who is affected.** Users with their own `KeySource`. Local keys and caller-held files are not affected.

**Guarantee.** None of § 2. The user loses data after a call that reported success.

**Reproduce.**

```python
import os
from io import BytesIO
from aegis import KeyMismatch, Vault

class Source:                          # healthy at startup, wrong later
    key_id, capacity, healthy = os.urandom(16), 32, True
    saved = {}
    def wrap(self, dek, aad):
        token = os.urandom(32)
        if self.healthy: self.saved[token] = dek, aad
        return self.key_id, token
    def unwrap(self, key_id, payload, aad):
        dek, bound = self.saved.get(payload, (None, None))
        if dek is None or bound != aad: raise KeyMismatch(reason="unwrap")
        return dek

source = Source(); vault = Vault(key=source); source.healthy = False
stored = BytesIO()
print(vault.seal(BytesIO(b"an upload"), stored, context={"id": 7}))
try: vault.unseal_bytes(stored.getvalue(), context={"id": 7})
except KeyMismatch as error: print(type(error).__name__, error.reason)
```

```text
Receipt(size=9, version=2, key=None)
KeyMismatch unwrap
```

**Suggested fix.** Decide the default now, because a stricter one after 1.0.0 breaks services that may not unwrap.
Either open the new record in `seal` as `rotate` does, with an explicit way to switch it off, at the price of one
more call to the KMS for each file. Or keep the behaviour, correct the reason in the ADR, and say in `security.md`
§ 3, `usage.md` § 5.2 and the docstring of `Vault.seal` that Aegis does not check the record and that a file with a
wrong one is lost.

**Attempt to refute.** A cloud KMS returns an error rather than a wrong blob, so this needs a bug or a wrong setting
in the user's own source. That keeps it below High. It does not remove it: the loss is total and silent, and ADR-0076
found the same risk real enough for `rotate`, where the old record still exists on disk.

### C-03 The startup check passes a source that ignores the key ID

**What happens.** `check_source` in `usage.md` § 5.2 wraps and unwraps under one ID. A source that takes the ID from
its settings, while the service uses another key, passes. `rotate` then reports `rotated` and later
`already_current` for a record that is still under the old key. When the old key is deleted, the file is lost.

**Who is affected.** Authors of a source over a service that finds the key by the blob and needs no key name to
decrypt. AWS KMS works like this for symmetric keys when `KeyId` is left out of `Decrypt`. The text above the check
does demand "Open with the file's key". The check gives a false pass on exactly that rule.

**Guarantee.** None of § 2. The check is the only defence that the documents offer against a wrong source.

**Reproduce.** The script runs the check as printed:

```python
import os, pathlib, tempfile
from aegis import KeyMismatch, Vault

text = pathlib.Path("docs/usage.md").read_text()
exec(text[text.index("import os\nfrom aegis import KeyMismatch, KeySource"):].split("`" * 3)[0])   # check_source
keys, current = {"old": {}, "new": {}}, "old"        # a KMS that finds the key by the blob

class Source:
    capacity = 32
    def __init__(self, label): self.key_id = label   # comes from the settings
    def wrap(self, dek, aad):
        token = os.urandom(32); keys[current][token] = dek, aad
        return self.key_id, token
    def unwrap(self, key_id, payload, aad):          # does not look at key_id
        for held in keys.values():
            if held.get(payload, (0, 0))[1] == aad: return held[payload][0]
        raise KeyMismatch(reason="unwrap")

path = pathlib.Path(tempfile.mkdtemp()) / "f"
path.write_bytes(Vault(key=Source(b"1" * 16)).seal_bytes(b"data", context={}))
source = Source(b"2" * 16)                           # new label, but the KMS still uses the old key
print("check:", check_source(source))
print(Vault(key=source).rotate(path).outcome, "->", Vault(key=source).rotate(path).outcome)
keys["old"].clear()                                  # every file is "current", so the old key goes
try: Vault(key=source).unseal_bytes(path.read_bytes(), context={})
except KeyMismatch as error: print("KeyMismatch", error.reason)
```

```text
check: None
rotated -> already_current
KeyMismatch unwrap
```

**Suggested fix.** Add a third step to the check: `unwrap` with another nonzero 16-byte ID must raise `UnknownKek`
or `KeyMismatch`. If it returns the key, the source ignores the ID.

### C-04 The AWS KMS sketch lets a provider error through, also during recovery

**What happens.** The sketch in `architecture.md` § 6 turns `InvalidCiphertextException` into `KeyMismatch`. When the
blob belongs to another key than the `KeyId` of the request, AWS answers `IncorrectKeyException`, which the sketch
does not catch. A record with the ID of one managed key and the blob of another then raises an error that is not an
`AegisError`. In `rotate` the same error stops the recovery, although the journal beside the file is intact, because
only `MalformedHeader`, `UnknownKek` and `KeyMismatch` lead to the saved record (`rotate.py:19`).

**Who is affected.** Whoever copies the sketch. Anyone who can submit a file can send such a record, and code that
catches `AegisError` misses it. The effect on recovery is unlikely: the write must stop between byte 16 and byte 23
of the record, inside one disk sector. In my run over a 530-byte record, the other 523 cuts were repaired.

**Guarantee.** `usage.md:325-326`: "Raise ... `KeyMismatch` when your KMS rejects the payload as an invalid
ciphertext."

**Reproduce.** I had no AWS account. The client below follows the
[API reference of `Decrypt`](https://docs.aws.amazon.com/kms/latest/APIReference/API_Decrypt.html), which lists the
two exceptions separately.

```python
import hashlib, os, pathlib, tempfile, types
from aegis import *

text = pathlib.Path("docs/architecture.md").read_text()
sketch = text[:text.index("class AwsKms:")].rindex("import hashlib")
exec(text[sketch:].split("`" * 3)[0])                 # AwsKms
class InvalidCiphertextException(Exception): pass
class IncorrectKeyException(Exception): pass

class Client:                                         # the blob names its key, and decrypt() compares it with KeyId
    exceptions = types.SimpleNamespace(InvalidCiphertextException=InvalidCiphertextException,
                                       IncorrectKeyException=IncorrectKeyException)
    blobs = {}
    def encrypt(self, KeyId, Plaintext, EncryptionContext):
        blob = hashlib.sha256(KeyId.encode()).digest() + os.urandom(100)
        self.blobs[blob] = Plaintext; return {"KeyId": KeyId, "CiphertextBlob": blob}
    def decrypt(self, CiphertextBlob, KeyId, EncryptionContext):
        if CiphertextBlob[:32] != hashlib.sha256(KeyId.encode()).digest(): raise IncorrectKeyException
        if CiphertextBlob not in self.blobs: raise InvalidCiphertextException
        return {"Plaintext": self.blobs[CiphertextBlob]}

client, path = Client(), pathlib.Path(tempfile.mkdtemp()) / "f"
sealed = Vault(key=AwsKms(client, "arn:a")).seal_bytes(b"data", context={})
source = AwsKms(client, "arn:b", previous=["arn:a"]); both = Vault(key=source)
mixed = sealed[:105] + source.key_id + sealed[121:]    # the ID of one managed key, the blob of the other
try: both.unseal_bytes(mixed, context={})
except Exception as error: print("unseal:", type(error).__name__, "| AegisError:", isinstance(error, AegisError))
record = sealed[105:105 + int.from_bytes(sealed[103:105], "big")]
body = b"aegis-rotate-v1\0" + len(record).to_bytes(2, "big") + record
path.write_bytes(mixed); path.with_name("f.aegis-rotate").write_bytes(body + hashlib.sha256(body).digest())
try: print("rotate with an intact journal:", both.rotate(path))
except Exception as error: print("rotate with an intact journal:", type(error).__name__)
```

```text
unseal: IncorrectKeyException | AegisError: False
rotate with an intact journal: IncorrectKeyException
```

**Suggested fix.** Catch both exceptions in the sketch, and say in `usage.md` § 5.2 that a wrong key must also become
`KeyMismatch`.

### C-05 A power cut can undo a rotation that reported success

**What happens.** `rotate` deletes the journal last and does not sync the directory after that (`rotate.py:79`, also
`163` and `184`). After a power cut the journal can be there again, although the call had returned `rotated`. A later
`rotate` with both keys removes it. A later `rotate` with only the old key restores the old record from it and
reports `already_current`. The new key alone then does not open the file. If the old key was retired on the strength
of the first result, the file is lost.

**Who is affected.** Someone who has a power cut within seconds of a rotation and also a job that still knows only
the old key. Both are needed, so this is Low.

**Guarantee.** `usage.md:520-522` and the outcome `rotated`. ADR-0054 names the danger itself: "Always restoring the
old record could undo a completed rotation."

**Reproduce.** The script puts back the journal that the file system could bring back:

```python
import os, tempfile, pathlib
from hashlib import sha256
from aegis import BytesKey, UnknownKek, Vault

old, new = os.urandom(32), os.urandom(32)
path = pathlib.Path(tempfile.mkdtemp()) / "f"
path.write_bytes(Vault(key=BytesKey(old)).seal_bytes(b"data", context={}))
record = path.read_bytes()[105:171]
print(Vault(key=BytesKey(new, previous=[old])).rotate(path))
body = b"aegis-rotate-v1\0" + len(record).to_bytes(2, "big") + record        # the unlink was never synced
path.with_name("f.aegis-rotate").write_bytes(body + sha256(body).digest())
print(Vault(key=BytesKey(old)).rotate(path))
try: Vault(key=BytesKey(new)).unseal_bytes(path.read_bytes(), context={})
except UnknownKek: print("the new key does not open the file")
```

```text
RotationResult(outcome='rotated', recovered=False)
RotationResult(outcome='already_current', recovered=True)
the new key does not open the file
```

**Suggested fix.** Sync the directory after the journal is deleted, which costs one more sync for each file.
Otherwise, tell the user in `usage.md` § 8 to end with a run that has only the new key. Every file must then report
`already_current`, and that run also removes such a journal.

### C-06 `aegis inspect` is silent when both outputs share one file

**What happens.** `aegis inspect FILE > log 2>&1` exits 2 and writes nothing, not even an error. The command applies
the rule that protects a container on standard output from diagnostics. Here the output is text for people. A
missing file gives the same silent 2 instead of its own message.

**Who is affected.** Cron jobs and scripts that keep one log. `architecture.md:584` accepts "exit 2 as the only
signal" for a conflict, but `usage.md` § 9 does not mention `inspect`.

**Guarantee.** `usage.md:751`: "Each diagnostic names the cause".

**Reproduce.**

```sh
export AEGIS_MASTER_KEY=$(openssl rand -base64 32); printf data > f; aegis seal f f.aegis --context id=1
aegis inspect f.aegis > log 2>&1;     echo "exit $?, $(wc -c < log) bytes"    # exit 2, 0 bytes
aegis inspect f.aegis > out 2> err;   echo "exit $?, $(wc -c < out) bytes"    # exit 0, 370 bytes
aegis inspect missing > log 2>&1;     echo "exit $?, $(wc -c < log) bytes"    # exit 2, 0 bytes
```

**Suggested fix.** In `inspect`, check only that the input is not one of the two outputs. Allow both outputs to be
the same file.

### C-07 The README and security.md do not say that a reviewer wrote part of the code

**What happens.** ADR-0073 says: "AI models can share blind spots. The same model families reviewed M2 and M4, and
Claude helped to write the code." The README and `security.md` §§ 4.1 and 10 mention "three AI reviews" and "an
independent AI agent", and neither of these two facts. The history confirms the ADR: 25 of the 44 commits that touch
`src/` name Claude as co-author, among them six that change `stream.py` or `envelope.py`. Claude also co-wrote seven
of the 13 commits of `docs/file-format.md`. It is one of the three reviewers of the release.

**Who is affected.** Someone who decides on the strength of the README, which is also the page on PyPI. The rest of
the status is honest: it says "not audited", "sole human reviewer" and "no person outside the project".

**Guarantee.** None. The prompt asks for documents that are less honest than the ADR.

**Reproduce.** `git log --format='%(trailers:key=Co-Authored-By,valueonly)' -- src | sort | uniq -c`, and
`grep -rn "helped to write" README.md docs`, which finds only `docs/decisions.md:2237`.

**Suggested fix.** Add one sentence to the README status and to `security.md` § 10: Claude, one of the three
reviewing models, helped to write the code, and AI models can share blind spots.

### C-08 A key inside a list, tuple or dict is still shown

**What happens.** ADR-0075 says that a value passed where Aegis expects a key source "becomes empty or renders as
`<redacted>` before anything can fail". `without_key` looks only at the value itself. `Vault(key=[raw])`,
`Vault(key=(raw,))` and `Vault(key={"primary": raw})` raise with the key visible in `Vault.__init__`.
`BytesKey.from_sources(ring, previous=raw)` splits the key into 32 integers and raises `AttributeError`.

**Who is affected.** Someone who makes this mistake once, while configuring, with a tracker that records variables.
Sentry records these too. 27 other misplaced keys that I tried stayed hidden.

**Guarantee.** `security.md:291` and ADR-0075.

**Reproduce.**

```python
import os, traceback
from aegis import AegisError, BytesKey, Vault

raw = os.urandom(32); ring = BytesKey(os.urandom(32))
calls = {"Vault(key=[raw])": lambda: Vault(key=[raw]),
         "BytesKey.from_sources(ring, previous=raw)": lambda: BytesKey.from_sources(ring, previous=raw)}
for name, call in calls.items():
    try: call()
    except (AegisError, AttributeError) as error:
        for frame, _ in traceback.walk_tb(error.__traceback__):
            for var, value in list(frame.f_locals.items()):
                if frame.f_code.co_name != "<module>" and value in ([raw], [*raw]):
                    print(f"{name}: {type(error).__name__}; {frame.f_code.co_name}() shows {var} = {repr(value)[:40]}...")
```

```text
Vault(key=[raw]): ConfigurationError; __init__() shows key = [b'h\x81\x80\x03\x9fU\x13\xcdK\x07\xf8\x...
BytesKey.from_sources(ring, previous=raw): AttributeError; from_sources() shows previous = [104, 129, 128, 3, 159, 85, 19, 205, 75,...
```

**Suggested fix.** Replace the argument by an empty value unless it is one of the accepted kinds of source, instead
of listing the kinds of raw key. In `from_sources`, refuse a `previous` that is itself bytes or text.

### C-09 Defects that no test catches

**What happens.** The mutation run of the project covers `stream.py`, `envelope.py`, `format.py` and `context.py`
(`pyproject.toml:138-145`). No record mentions one for the five modules that handle the vault, keys, readers, rotation
and the disk. I ran a smaller one over them: 491 changes of one place each, with the whole suite, in copies with their own
environment. Tests caught 432, among them all 14 in `disk.py`. Of the 59 others, 38 change nothing that a user can
see. These 21 break something that the documents or a docstring promise, and all 2,070 tests still pass:

| Change | Effect | Promise |
| --- | --- | --- |
| `keys.py:143`: read 46 bytes instead of 47 | a key file with more text after a CRLF is accepted | `usage.md:285`: "one optional trailing LF or CRLF" |
| `rotate.py:42`: `>=`, or `rotate.py:45`: `limit - 1` | a torn record of the largest size, 4,096 bytes, is never repaired, although its journal is intact | `usage.md:544-545` |
| `vault.py:100`: either limit moved by one (3 changes) | a source with capacity 1 or 4,078 is refused | `usage.md:310-311` |
| `rotate.py:46`: `<=` | a complete journal with an empty record is deleted, not reported | ADR-0056 |
| `keys.py:53`: either limit of printable text moved by one (4 changes) | text keys with a `~` are accepted, or a few other keys are refused | `usage.md:266-268` |
| `vault.py:81`, `keys.py:44`, `168`, `readers.py:23`: not frozen | a vault, a key ring or a receipt can be changed | `usage.md:63` for the vault |
| `readers.py:70`: `size <= 1` | `chunks(1)` is refused | its docstring |
| `readers.py:247`, `248` | `tell()` on a pipe returns a number instead of `UnsupportedOperation` | its docstring |
| `readers.py:88`, `238`, `258` | `readable()`, `seekable()` and `seek()` work on a closed reader | the rules of `io` |

**Who is affected.** Nobody today, because the code is right in all these places. I checked the first three rows
against it. A later change can break them unseen, and the second row is about losing a file.

**Guarantee.** None directly. Each row is a documented rule without a test.

**Reproduce.** The first row. `usage.md` allows nothing after the line ending:

```python
import base64, os, pathlib, tempfile
from aegis import ConfigurationError, FileKey

path = pathlib.Path(tempfile.mkdtemp()) / "key"
path.write_bytes(base64.b64encode(os.urandom(32)) + b"\r\n" + b"a second line")
try: print("loaded:", FileKey(path))
except ConfigurationError as error: print("refused:", error.reason)
```

```text
refused: encoding                                  # the code as it is
loaded: FileKey(key=<redacted 32 bytes>)           # with read(46), and 2070 tests pass
```

**Suggested fix.** Add one case for each row. For the first, add `b"\r\nX"` to the list in
`tests/unit/test_keys.py:40`. For the second and third, use one external source with capacity 4,078 in the tests of
the vault and of the recovery. Then add the five modules to `[tool.mutmut]`.

### C-10 The vectors skip the limits of the external record and some context values

**What happens.** All six external cases use one shape: capacity 40 and a payload of 32 bytes, so `custody_len` is
always 58. No accepted file has the smallest record (19), the largest (4,096) or a payload that fills its record.
There are two contexts in the 18 cases, one of them empty. The other has no `False`, no empty key or value, no limit
of the 64-bit integers and no positive integer above 255. A reader in another language can pass every vector and
still refuse valid files, or give `False` or a large integer the wrong bytes.

The suite has the same gap at one place: `Vault` accepts a capacity from 1 to 4,078, and no test builds a vault with
either number (C-09).

**Who is affected.** Whoever writes a second implementation, and users of a source with a large blob if a later
change moves a limit by one. Aegis itself handles all these values correctly today. I checked the external limits
and the context values against my decoder.

**Guarantee.** `file-format.md` § 8 builds the compatibility promise on the frozen vectors.

**Reproduce.** In a copy where `tests/candidate/v2.json` was generated:

```python
import json
d = json.load(open("tests/candidate/v2.json"))
print({c["capacity"] for c in d["cases"] if "capacity" in c}, "|", len({str(c["context"]) for c in d["cases"]}), "contexts")
print([e[1:] for e in d["cases"][1]["context"]])
```

```text
{40} | 2 contexts
[['bool', True], ['int', 1], ['bytes', '00ff'], ['str', 'café'], ['str', 'é'], ['null', None], ['int', -42]]
```

**Suggested fix.** Before the freeze, add to the generator two external cases of a few bytes, with capacity 1 and
4,078 and a payload that fills them, and one case whose context holds `False`, an empty key, an empty `str` and
`bytes`, and both limits of the integers. A later file of vectors could also add them, so this does not block the
release.

### C-11 New master keys and sealed containers are not synced, and no document says so

**What happens.** `aegis unseal` to a file, `aegis rotate` and the key file of `--caller-held` are synced to the disk.
Two other outputs are not:

- *A new master key.* `usage.md:596` creates it with `aegis keygen --force > "$master"`. Neither `keygen` nor a later
  `aegis rotate` syncs that file. `rotate` does sync the files that it wraps under the new key. If the power fails
  before the system has written the key file, which Linux does after about 30 seconds, the files need a key that is
  gone, and the old key no longer opens them.
- *The container* that `aegis seal SRC DST` creates. After a power cut it can be empty or cut short, although the
  command returned 0.

**Who is affected.** Someone who makes a key and rotates a small directory at once, or who seals a file and deletes
the original, and then has a power cut within seconds. The short time makes this Low. For the key of one caller-held
file, ADR-0078 already avoids the same loss with two syncs.

**Guarantee.** None that is written down. `security.md:88` says that a lost key cannot be recovered, and no document
tells the user to keep a second copy of the master key.

**Reproduce.** I replaced `os.fsync` and `fcntl.fcntl` by versions that print the file, then ran each command. The
loss itself is reasoned: with `new.key` emptied by hand, neither key opens `f.aegis`.

```text
keygen --force > new.key
rotate f.aegis --key-file new.key --previous-file old.key
  F_FULLFSYNC f.aegis.aegis-rotate
  F_FULLFSYNC <directory>
  F_FULLFSYNC f.aegis
seal f f.aegis --key-file new.key
seal f g.aegis --caller-held --key-out key
  F_FULLFSYNC key
  F_FULLFSYNC <directory>
unseal f.aegis plain
  F_FULLFSYNC .aegis-m7jbtevh.tmp
  F_FULLFSYNC <directory>
```

**Suggested fix.** In `aegis rotate`, sync each key file and its directory before the first file changes. In `keygen`,
sync standard output when it is a regular file. Sync a finished container that has a name, and its directory. In
`usage.md` § 9, tell the user to keep a second copy of a new key before the first use.

### C-12 A rotation is silent about `*.aegis-rotate` files, and can delete one that is not a journal

**What happens.** `aegis rotate DIR --recursive` skips every name that ends in `.aegis-rotate` without a line and
without counting it. That includes a journal whose file was moved, and a container that somebody gave such a name.
The summary then looks complete. Beside a file `x`, every rotation takes `x.aegis-rotate` for its journal. If that
file has at most 4,146 bytes and no valid checksum, it is deleted as a damaged journal, whatever it holds. A small
container or a text file disappears with `recovered=no` and exit 0.

**Who is affected.** Someone who retires the old key after a clean summary, or who has a file under such a name.
`usage.md:538` and `722` reserve the names, but do not say what happens to a file that is already there, and
`aegis seal` accepts such a name for its output. ADR-0066 excludes journals because the vault may remove one during the
run, and ADR-0056 discards a journal with a bad checksum. Neither is a reason to stay silent, or to delete a file
that cannot be a journal.

**Guarantee.** `usage.md:505-506`: "Check the summary and exit code before retiring the old key." `usage.md:734-735`:
"The final `summary` counts each processed entry once, including skips".

**Reproduce.**

```sh
export OLD=$(openssl rand -base64 32) NEW=$(openssl rand -base64 32); mkdir tree; printf data > f
aegis seal f tree/a.aegis --key-env OLD
aegis seal f tree/a.aegis.aegis-rotate --key-env OLD
aegis seal f tree/b.aegis-rotate --key-env OLD
aegis rotate tree --recursive --key-env NEW --previous-env OLD; echo "exit $?"
ls tree
aegis unseal tree/b.aegis-rotate --key-env NEW > /dev/null; echo "exit $?"
```

```text
rotated recovered=no path='tree/a.aegis'
summary total=1 rotated=1 already_current=0 skipped_caller_held=0 ... failures=0 recovered=0
exit 0
a.aegis
b.aegis-rotate
No configured key for file key ID cbbd3f6a4b86cde62f3575bbf3554aa0
exit 4
```

**Suggested fix.** Refuse a name that ends in `.aegis-rotate` as the output of `aegis seal`. Delete a damaged
journal only if it can be one: shorter than the label, or beginning with the label or with zeros. Otherwise raise
the existing `UsageError(journal)`. Print a line for a journal that has no file. The refusal and a new counter in
the summary change what ADR-0079 freezes, so they are free only before 1.0.0.

### C-13 Three small errors in the texts

- `src/aegis/stream.py:1` says "the v1 STREAM body". The library writes and reads version 2 only.
- `docs/architecture.md:392-394` gives the fixed cost of a file as "three HKDF derivations" and "two hashes". Version 2
  has four derivations from the data key, and one more for a local wrap.
- `docs/architecture.md:408-409` says "run whole `seal` calls in a `ProcessPoolExecutor`". A vault with local keys
  cannot be sent to a worker: `pool.submit(vault.seal_bytes, ...)` gives
  `TypeError: cannot pickle 'mappingproxy' object`. It works when each worker builds its own vault, and the errors of
  Aegis come back correctly.

**Suggested fix.** Correct the first two texts, and add to the third that each worker builds its own vault, for
example in the `initializer` of the pool.

## 4. The six review questions

1. **Can a nonce repeat under any interleaving of these changes?** No. Each seal draws a new DEK and a new 32-byte
   salt (`vault.py:378`). The body key and the prefix derive from both (`envelope.py:49-55`). The nonce holds the
   counter and the final flag (`stream.py:52-53`), one generator owns the counter of one body (`stream.py:112-123`),
   and it stops at 2³² (`stream.py:72-73`). `rotate` and `rewrap` never encrypt a body. The local wrap uses a zero
   nonce, but its key derives from the KEK, the salt and the digest of the core (`envelope.py:80-90`), and the core
   commits to the DEK. Before a new wrap, rotation checks that commitment (`rotate.py:94-96`). The same key therefore
   always encrypts the same 32 bytes. Changing the capacity of a file, or its context, changes the core and the key.
2. **Is every data key still drawn by `vault.py`, and is the key commitment still checked before the body?** Yes.
   `vault.py:378` is the only place that draws one, and no public call accepts one for sealing. The commitment is
   checked at `vault.py:208` and the context tag at `vault.py:211-212`, before any byte of the body is read.
   `rotate.py:96` checks the commitment of the old record, and again of the new one (`rotate.py:122`). The planted
   defects V1, V2, V3 and O7 removed or moved these checks, and tests caught all four.
3. **Is every byte written to disk either authenticated, or pinned by an exact rule?** Yes. The core is in the
   associated data of every chunk (`vault.py:54-55`) and of the local wrap (`envelope.py:81-83`). The record is
   checked by `format.py:140-149` and `188-191`: length, nonzero ID and zero padding. GCM authenticates a local
   payload together with its ID. An external payload is opaque, and the DEK that it gives must match the commitment.
   Each chunk has its tag. The journal has a checksum, and its record must open before it is used
   (`rotate.py:144-160`). I flipped every bit of a small file in each mode, and every flip was refused. In an
   external payload it is the source that refuses.
4. **What does this do on a truncated, reordered or transplanted input?** It raises the class that the format names,
   after releasing at most the authenticated chunks before the damage. Pipe: `stream.py:126-159`. Seekable source:
   `readers.py:193-226`, which authenticates the last chunk before it returns anything. Transplanted header, record
   or chunk: `vault.py:206-213`. On 5,805 damaged files read in four ways, Aegis and my decoder never disagreed
   (section 8).
5. **Can key material reach a string?** Not through `repr()`, `str()`, a message or a log of Aegis: the keys are
   `Secret` (`envelope.py:16-31`), and names that may be a key are `_Name` (`keys.py:28-41`). It can through a tool
   that turns bytes into text without `repr()` (C-01), and through a key inside a container (C-08). Also, `_Name`
   redacts only `repr()`, so `str()` of a misplaced key shows it.
6. **Is the failure path as well tested as the success path?** Yes, and better than usual. Of 41 defects that I
   planted by hand, tests caught 39, most of them on failure paths. Of 491 small changes to the five modules that the
   project's mutation run leaves out, tests caught 432, and 38 of the other 59 change nothing. C-09 lists the 21 that
   matter. The weak point is the test of question 5, which looks at `repr()` only.

## 5. Independent decoder

I wrote it from `docs/file-format.md` alone, before I opened `src/`, `tests/` or the generator. It uses `cryptography`
for HKDF and AES-GCM, and `hashlib` and `hmac`. I looked at the structure of `v2.json` for the names of its fields.
It ran correctly the first time.

| Case | 0 | 1 | 65535 | 65536 | 65537 | 131072 |
| --- | --- | --- | --- | --- | --- | --- |
| caller-held | ok | ok | ok | ok | ok | ok |
| local-kek | ok | ok | ok | ok | ok | ok |
| external | ok | ok | ok | ok | ok | ok |

"ok" means the same plaintext, the same body key, nonce prefix, commitment and context tag, and the same plaintext
through the random access of § 6.3. `large` was rebuilt from its description: 300 chunks, `container_size` and
`container_sha256` equal, decoded correctly.

All 35 rejections gave the class in `error`:

| Class | Entries |
| --- | --- |
| `NotAnAegisFile` | `empty-file`, `bad-magic` |
| `UnsupportedVersion` | `version-1`, `unknown-version`, `unknown-suite` |
| `MalformedHeader` | `magic-prefix`, `unknown-custody`, `caller-length`, `local-length`, `local-payload-length`, `external-too-short`, `external-too-long`, `empty-payload`, `oversized-payload`, `nonzero-padding`, `zero-key-id`, `short-core`, `short-record` |
| `UnknownKek` | `unknown-local-key`, `unknown-external-key` |
| `KeyMismatch` | `damaged-local-wrap`, `damaged-external-payload`, `context-tag-local`, `context-tag-external`, `commitment`, `wrong-caller-key` |
| `ContextMismatch` | `context-tag-caller`, `wrong-context` |
| `TruncatedFile` | `bare-header`, `short-body`, `boundary-cut`, `nonfinal-short-tail` |
| `UnsealFailed` | `empty-trailing-chunk`, `final-short-tail`, `invalid-short-tail` |

**Gaps in the text.** None made me guess a byte or a class. Two things are only in the JSON, which § 9 says: how the
external source answers (`external_fixture`) and how the content of `large` is made (`plaintext_rule`). C-10 lists
the values that the text defines and no vector shows. I also sealed 528 files at those values (capacity 1, 2, 512,
4,077 and 4,078, and 22 contexts with `False`, empty keys and values, and both limits of the integers). My decoder
opened all of them, and no two contexts had the same encoding.

**Construction.** I checked it against RFC 5869, NIST SP 800-38D and the STREAM layout that Tink uses:

- *Nonces and limits.* A body key encrypts at most 2³² chunks of 4,096 AES blocks, each under its own nonce. An
  attacker who chooses the salt cannot make two honest files share a key, because the DEK is random.
- *Key separation.* The five HKDF labels differ, have a fixed length, and are followed by nothing or by exactly 32
  bytes, so no two inputs can be equal. The KEK is never an input of the schedule of a file.
- *Commitment.* Two DEKs that open one header need a collision of HMAC-SHA256. A KEK holder who wraps a second DEK for
  the same core gets `KeyMismatch(commitment)`, from `unseal_bytes` and from `rotate`.
- *Binding.* The wrap authenticates the core, the core holds the salt, the commitment and the context tag, and every
  chunk authenticates the core and the context.
- *Order and end.* The counter fixes the position, and the flag fixes the end. The empty final chunk is allowed only
  as the first chunk, so each content has one framing.

## 6. The required attacks

Each run used the disposable copy with random keys. The scripts were in
a temporary folder on the maintainer's machine. "Refused" means
that the class in brackets was raised and no content was released.

### With the data key of one file, make a file that opens under another context (`forge_context.py`)

The attacker holds the DEK, the file and the code. "After" is after `rotate` to a new key. "Pushed" means that the
forged file itself goes through `rewrap`.

| Custody | Header kept, body sealed for B | Context tag rewritten for B | New salt, all values computed again | Own DEK put into the wrap by XOR | Custody byte changed |
| --- | --- | --- | --- | --- | --- |
| Local, before and after | refused (`ContextMismatch`) | refused (`KeyMismatch`) | refused (`KeyMismatch`) | refused (`KeyMismatch`) | refused (`UsageError`, `UnknownKek`) |
| Local, pushed | copied, then refused | refused by `rewrap` | refused by `rewrap` | refused by `rewrap` | to 0: copied, then refused. To 2: refused |
| External that binds `aad`, before and after | refused (`ContextMismatch`) | refused (`KeyMismatch`) | refused (`KeyMismatch`) | refused (`KeyMismatch`) | refused (`UsageError`, `MalformedHeader`) |
| External that binds `aad`, pushed | copied, then refused | refused by `rewrap` | refused by `rewrap` | refused by `rewrap` | to 0: copied, then refused. To 1: refused |
| External that ignores `aad` | refused (`ContextMismatch`) | **opens as B** | **opens as B** | refused | refused |
| Caller-held, no rotation exists | refused (`ContextMismatch`) | **opens as B** | **opens as B** | refused (`KeyMismatch`) | refused (`MalformedHeader`) |

The four cells that open are the limits that `security.md` § 3 and `file-format.md` § 3.6 state. Local custody, and a
source that binds `aad`, refused every variant.

### Destroy a file with a key source that answers wrongly, changes or fails (`hostile_sources.py`)

37 sources, each against `rotate`, `rewrap` and `seal`, judged afterwards by an honest source. A second script checks
six capacities that change after construction.

| Variant | `rotate` and `rewrap` | `seal` |
| --- | --- | --- |
| `wrap` returns no pair, an empty or oversized payload, a zero or short ID, a `bytearray`, or `bytes` that lie about their length (8) | `UsageError(invalid_wrap)`, file unchanged, nothing written to the copy | the same error, nothing written |
| `wrap` returns random bytes, a wrap of another DEK or for another `aad`, under an unmanaged key or another key than named, or one byte short (6) | `UsageError(invalid_wrap)`, file unchanged | **success, and the file cannot be opened** (C-02) |
| `unwrap` returns `None`, 31 bytes, a random key, text, or `bytes` that lie (5) | `KeyMismatch`, unchanged | not called |
| `key_id` changes at every access | `already_current`, unchanged | success, and the file cannot be opened, because this source labels its own wrap wrongly (C-02) |
| The source announces the new key and wraps with the old one, with an honest ID | `UsageError(invalid_wrap)`, unchanged | opens |
| `key_id` becomes invalid during the call | error of the source, unchanged | the same error |
| `UnknownKek`, `KeyMismatch`, `TimeoutError` or `KeyboardInterrupt` at the first, second or third call (12) | that error, or `UsageError(invalid_wrap)` when the new record does not open. Always unchanged | the first call: that error. Later calls do not happen |
| The capacity changes after construction to 0, 59, 61, 5000, `"60"` or `None` | `UsageError(capacity)`, unchanged | 61 seals correctly. The others raise `MalformedHeader`, `UsageError` or `TypeError` |
| The source tries every key and labels honestly | `rotated`, opens | opens |
| The source remembers its own answer and stores garbage | **`rotated`, and the file is lost** | the same |
| The source ignores the ID and wraps with the old key under the new label | **`rotated`, then `already_current`, lost when the old key is deleted** (C-03) | the same |

The last two hide the fault from any check that Aegis can make, because the source vouches for its own record.

### Lose data with a crash, a full disk or a damaged journal in `rotate`, and through a link

| What I ran | Result |
| --- | --- |
| `crash_rotate.py local`: a model of the file system that stops before and after every system call and keeps, tears, zeroes or drops each write that was not synced, also during the recovery itself, until no new state appears | 2,246 states. The next call with both keys repaired all of them. In between, readers got the content or an error, never wrong content |
| The same with an external source and a record of 78 bytes | 2,335 states, all repaired |
| `full_disk.py`: a real limit on the file size from 0 to 199 bytes, for a fresh rotation and for a recovery | 55 and 65 torn records, all repaired by the next call |
| `EIO` from each of the 11 system calls of a rotation and the 15 of a recovery | `OSError` each time, all repaired by the next call |
| `kill_rotate.py`: `SIGKILL` at 200 random moments | every file opened after the next call |
| `journals.py`: 233 damaged journals (cut after every byte, one bit changed in every byte, one byte added), each beside a current, an old, a torn and a caller-held record | never applied. Current and old: the journal is deleted and the file opens with the new key. Torn: `KeyMismatch`, file and journal stay. Caller-held: skipped, both stay |
| Journals with a valid checksum: record of another file, wrong length, wrong length field, other label, empty record. Also 5,000 random bytes, a directory, a link and a pipe | the record of another file is never written. It is deleted beside a record that opens and kept beside a torn one. All others give `UsageError(journal)` and change nothing |
| `links.py`: stop through the real name, an absolute link, a link to a link or a linked directory, then retry through each of them (16 pairs) | all repaired |
| The same through a hard link (9 pairs) | the other name gives `KeyMismatch`, the first name repairs it. `usage.md:539` says so |
| File renamed after the crash | `KeyMismatch` until the journal is renamed too, then repaired |
| The journal comes back after a finished rotation, and a caller has only the old key | **the rotation is undone** (C-05) |
| `to_path.py`: `unseal_to_path` with damaged input, `EIO` at each of 6 calls, a full disk, and 60 `SIGKILL`s | the target is always the old or the complete new file. 29 kills left a `.aegis-*.tmp` file with mode 0600, which the documents announce |

### Find a key in the variables of a failed call

| What I ran | Result |
| --- | --- |
| `trackers.py`: the 56 failing calls of the project's test through five real SDKs | **Rollbar 45, Elastic APM 9, Raygun 4** (C-01). Sentry 2.78.0 and 3.1.0: 0 |
| `misplaced.py`: 40 ways to put a key in the wrong argument | **7 show it** (C-08). 5 more show what was passed as a path or a context, which are not places for a key. 28 are clean |
| `frames_every_line.py`: an exception injected at each line that Aegis runs, as a time limit or a signal would do, over 26 operations (10,287 faults) | a plain key is visible only in the moments between its arrival and its redaction, for example `key` in `unseal` before `vault.py:266`, `key` in `generate_kek`, and `key` in the command's `unseal`. Not a finding: it needs an asynchronous exception at one exact line |

### Deliver a caller-held container without its key, or remove the key of another run

| What I ran | Result |
| --- | --- |
| `cli_key.py`: `aegis seal --caller-held`, named output (15 system calls) and standard output (12), each call stopped before, halfway or after, failed, half written, or interrupted | no container byte left before the key was complete, synced, and its directory synced. No case lost a key |
| `cli_race.py`: 30 pairs of processes with one `--key-out` | one winner each time. The loser exits 2 and leaves no container |
| The key file is removed and created again by another run before the first run fails | the second key survives, for a named output and for standard output |
| 19 odd names for `--key-out` (links, `/dev/fd/1`, directories, names of the input and the output, other spellings), 2 destinations | refused, or the key was saved. None lost |

### Follow `security.md` § 5.2 after a key leak (`leak.py`)

The attacker has the old key and had write access. He changed one file, replaced one, added one, planted two
journals, and kept copies of two files.

| Step | Result |
| --- | --- |
| Before step 1 | his files open with the leaked key, as the text says |
| Step 2, compare with hashes kept elsewhere | the changed, replaced and new files are set aside |
| Step 3 | the copied file is sealed again, the others are rotated. One planted journal is removed by the recovery. The other gives `UsageError(journal)`, and the rotation works after the user deletes it |
| Step 5, the old key is removed | all files of the user open with the new key alone. The files of the attacker give `UnknownKek` |
| The attacker writes again: old copies, today's header with his own body, records of other files | refused in every combination for the files that were sealed again or never copied |
| A file that he had copied, but the user believed that he had not, and rotated | **his content opens with the new key alone**. The text warns about this case: "When in doubt, seal again" |

## 7. Permanent after 1.0.0

**Needs a new format version:**

- the core of 105 bytes: magic, version `2`, suite `1`, the three custody values, a salt, a commitment and a context
  tag of 32 bytes each, and `custody_len`;
- the record: a key ID of 16 bytes that is not zero, `payload_len`, zero padding, 66 bytes for a local key and 19 to
  4,096 for an external one;
- the nine labels: `aegis-body-key-v2`, `aegis-nonce-prefix-v2`, `aegis-commitment-v2`, `aegis-context-v2`,
  `aegis-dek-wrap-v2`, `aegis-hdr-v2`, `aegis-ctx-v2`, `aegis-custody-v2` and `aegis-kek-id`. The last one has no
  version, so the ID of a master key stays the same in every later version;
- segments of 64 KiB, the nonce layout, the associated data, the limit of 2³² chunks, and the rule that only the first
  chunk may be empty;
- the encoding of the context: five types with their tags, 64-bit integers, order by UTF-8 bytes, no normalization;
- the class that each kind of damage gives (§ 6.2);
- the journal: its name, its label `aegis-rotate-v1` and its layout, because a later version must finish a rotation
  that 1.0.0 began. The name costs 13 characters, so a file name above 242 bytes can never be rotated in place.

**Needs a new major version** (ADR-0079):

- the 24 exported names, the ten public methods of `Vault`, `BytesKey.from_sources`, `CallerHeld.read_key`, and the
  members of the two readers;
- the protocol of `KeySource`: `key_id`, `capacity`, `wrap(dek, aad)` that returns a pair, and
  `unwrap(key_id, payload, aad)`;
- the 12 error classes with their inheritance and attributes, the constructors of `KeyMismatch` and `UnknownKek`, and
  about 45 pairs of `field` and `reason`;
- the fields of `Receipt`, `FileInfo` and `RotationResult`, the three values of `outcome`, and in practice the text
  `AES-256-GCM/STREAM` in `Receipt.algorithm`, which programs will store;
- the five commands, their options, `AEGIS_MASTER_KEY`, the exit codes 0 to 6, the two key file formats, and the lines
  of `aegis rotate`;
- in practice also the test for weak master keys (`keys.py:53`). It can become looser, never stricter, because a
  stricter one would lock out keys in use.

ADR-0079 leaves the message texts, the output of `aegis inspect` and every `repr()` free to change. That is right.

**What I would change now:**

1. *Nothing in the bytes.*
2. *The default of `seal` for an external source*, or at least the text (C-02). A stricter default is a breaking
   change later.
3. *Names that end in `.aegis-rotate`* (C-12): refuse them as the output of `aegis seal`, and count them in the summary
   of `aegis rotate`. Both change frozen behaviour later.
4. *Exit code 1.* It means "the file is damaged, forged or not yours", and Python also gives 1 for every uncaught
   error. With a broken `cryptography` package, `aegis unseal` on a good file printed a traceback and exited 1, the
   same code as for a damaged file. A script that moves files away on 1 would move good ones. ADR-0060 rejected 1 for
   storage errors for this very reason. A free number for the first meaning, such as 7, would separate them. If 1
   stays, `usage.md` § 9 should say that it can also mean a crash.
5. *The vectors:* add the cases of C-10 before the freeze.

One step is done by hand and nothing enforces it: no job of `release.yml` checks that the version 2 vectors were
frozen, or that `file-format.md` stopped saying "version 2 can still change". The bytes cannot change silently,
because `test_frozen_vectors.py` pins the digest of the candidate.

## 8. What held

**Other attacks that failed:**

| What I ran | Result |
| --- | --- |
| `differential.py`: 5,805 damaged files in the three modes, each read by `unseal` from a pipe with short reads, `unseal_bytes`, a seekable reader in random order, and `unseal_to_path`, against my decoder. Every bit of a small file, every cut, extra bytes, odd length fields, every order and selection of four chunks, repeated chunks, chunks and header parts of another file, cuts near each boundary | 0 differences in class or content. In 6 cases the seekable reader says `TruncatedFile` where the pipe says `UnsealFailed`, which follows from § 6.3: it looks at the end first. Bytes released before an error were always a true prefix |
| A KEK holder wraps a second DEK for the same core, moves the record of another file, or moves the core | `KeyMismatch` with `commitment`, `unwrap` and `unwrap` |
| 150 pairs of rotations of one file without a lock, and 9,229 reads during rotations | no file lost, every read correct. 18 calls raised `FileNotFoundError`, which the rule "serialize" covers |
| `rotate` on a directory, `/dev/zero`, a loop of links, a dangling link, an empty file and a text file | an error each time, no journal left. On a named pipe the library and the command wait for ever, as `open()` does. A recursive run skips it |
| `rotate` in a directory that cannot be read (mode 0300) | `PermissionError` after the journal was written. The file is unchanged, and the next call repairs it |
| The example of the README and every command of `usage.md` § 9 | work as printed |
| The command without `click` | exits 2 and says how to install it |
| `release.yml` | the tag must be annotated, signed, equal to the version, on `main`, and on a commit where `ci-ok` passed. The job `vectors` really imports the installed wheel: pytest gets `-I`, and no setting adds `src/` to the path. Actions are pinned by hash |

**Planted defects.** 41 defects, each in a fresh copy with its own environment and the whole suite. Tests caught 39.

| ID | File | Defect | Failures | Tests |
| --- | --- | --- | --- | --- |
| V1 | `vault.py` | commitment not checked on open | 22 | `test_frame_secrets`, `test_public_vault`, `test_vault`, `test_frozen_vectors` |
| V2 | `vault.py` | context tag checked before the commitment | 8 | `test_frame_secrets`, `test_public_vault`, `test_frozen_vectors`, `test_vault` |
| V3 | `vault.py` | context tag not checked for caller-held files | 19 | `test_context_binding`, `test_vault`, `test_frozen_vectors` |
| V4 | `vault.py` | provider length taken from `len()` alone | 0 | **none** |
| V5 | `vault.py` | rotate does not resolve a link | 3 | `test_rotation_recovery` |
| V6 | `vault.py` | `unseal_to_path` does not sync the file | 4 | `test_path_output` |
| V7 | `vault.py` | `unseal_to_path` does not sync the directory | 5 | `test_cli_files`, `test_path_output` |
| V8 | `vault.py` | all-zero key id from a provider accepted | 2 | `test_vault` |
| K1 | `keys.py` | weak keys with 15 distinct bytes accepted | 1 | `test_keys` |
| K2 | `keys.py` | key file reads 46 bytes | 0 | **none** |
| K3 | `keys.py` | `read_key` ignores extra bytes | 5 | `test_cli_files`, `test_frame_secrets`, `test_cli_messages`, `test_keys` |
| K4 | `keys.py` | duplicate keys accepted | 12 | `test_cli_streams`, `test_frame_secrets`, `test_public_vault`, `test_cli_messages`, `test_keys` |
| K5 | `keys.py` | base64 with non-zero spare bits accepted | 2 | `test_keys` |
| R1 | `readers.py` | a failed reader can be read again | 4 | `test_readers` |
| R2 | `readers.py` | final chunk not authenticated at open | 10 | `test_frame_secrets`, `test_reader_io`, `test_frozen_vectors`, `test_readers` |
| R3 | `readers.py` | empty final chunk after others accepted on seek | 2 | `test_frozen_vectors`, `test_readers` |
| R4 | `readers.py` | short tail reported as truncation without proof | 5 | `test_frozen_vectors`, `test_readers` |
| R5 | `readers.py` | boundary cut not told apart | 4 | `test_final_flag`, `test_frozen_vectors`, `test_readers` |
| R6 | `readers.py` | seek keeps the old block | 2 | `test_readers` |
| O1 | `rotate.py` | recovery prefers the journal | 8 | `test_rotation_process`, `test_rotation_recovery` |
| O2 | `rotate.py` | recovery does not sync the record on disk | 2 | `test_rotation_recovery` |
| O3 | `rotate.py` | journal name not synced | 3 | `test_rotate_io`, `test_rotation_recovery` |
| O4 | `rotate.py` | journal deleted before the record is written | 18 | `test_rotate_io`, `test_rotation_process`, `test_rotation_recovery` |
| O5 | `rotate.py` | record under the old id reported as rotated | 2 | `test_rotate` |
| O6 | `rotate.py` | new record not opened | 12 | `test_frame_secrets`, `test_rewrap`, `test_rotate` |
| O7 | `rotate.py` | rotation skips the commitment | 4 | `test_rewrap`, `test_rotate` |
| O8 | `rotate.py` | damaged journal applied | 4 | `test_rotation_recovery` |
| O9 | `rotate.py` | short record write ignored | 1 | `test_rotation_recovery` |
| O10 | `rotate.py` | damaged journal deleted first | 6 | `test_rotation_recovery` |
| O11 | `rotate.py` | capacity of the source not compared | 4 | `test_frame_secrets`, `test_rewrap`, `test_rotate` |
| D1 | `disk.py` | every sync error falls back to fsync | 3 | `test_disk` |
| D2 | `disk.py` | directory never synced | 10 | `test_cli_files`, `test_path_output`, `test_rotate_io`, `test_disk`, `test_rotation_recovery` |
| D3 | `disk.py` | directory spelling accepted | 3 | `test_disk` |
| S1 | `stream.py` | empty final chunk after others accepted on a pipe | 2 | `test_frozen_vectors`, `test_stream` |
| S2 | `stream.py` | one chunk too many | 2 | `test_stream` |
| E1 | `envelope.py` | key id left out of the local wrap | 22 | `test_envelope`, `test_frozen_vectors` |
| F1 | `format.py` | only the first padding byte checked | 2 | `test_format`, `test_info` |
| C1 | `context.py` | integers up to 2⁶³ accepted | 1 | `test_context` |
| L1 | `cli/_files.py` | CLI key file not synced | 1 | `test_cli_output` |
| L2 | `cli/_files.py` | CLI key directory not synced | 1 | `test_cli_output` |
| L3 | `cli/_files.py` | CLI key file not held open | 4 | `test_cli_output` |

V4 is harmless, so no test can fail: the code still uses the real bytes and checks their number afterwards. K2 is a
real gap, and C-09 lists it with the 20 others that the run over 491 smaller changes found.

## 9. Coverage

| Files | Read |
| --- | --- |
| `docs/file-format.md`, `tests/candidate/generate_v2.py` | in full |
| `src/aegis/`: `stream.py`, `envelope.py`, `format.py`, `context.py`, `vault.py`, `keys.py`, `readers.py`, `rotate.py`, `disk.py`, `info.py`, `errors.py`, `__init__.py` | in full |
| `src/aegis/cli/`: `__init__.py`, `__main__.py`, `_files.py`, `_messages.py`, `_options.py`, `_rotation.py` | in full |
| `docs/security.md`, `README.md` | in full |
| `tests/`: all modules of `unit`, `property`, `adversarial`, `invariants` and `integration`, the `conftest.py` files, `vectors/generate.py` | in full |
| `tests/vectors/v1.json`, the generated `v2.json` | read by scripts only |
| `pyproject.toml`, `release.yml`, `ci.yml` | in full |

Outside section 3 I read in full: `docs/usage.md`, `docs/architecture.md`, `docs/contributing.md`, `docs/tests.md`,
`docs/roadmap.md`, `SECURITY.md`, `tools/coverage_gates.py`, ADR-0035, 0049, 0052 to 0054, 0056, 0060 to 0063, 0065,
0066 and 0073 to 0079, and, after my own findings were written down, the four earlier reviews. In part:
`docs/dev/v1-todo.md`, `docs/stack.md` and the other ADRs.

**Parts that I helped to write.** Claude co-wrote this project. The history names Claude in 25 of the 44 commits
that touch `src/`, in seven of the 13 commits of `docs/file-format.md`, and in all 46 commits since the first round.
That includes the context tag, `Secret`, the check of a new wrap, the recovery rules, the caller's key before the
container, and the texts that describe them. I have no memory of that work and did not look at notes about it. A
model can still miss in its own code what it missed while it wrote it. Give more weight to the two other reports,
and to the decoder and the scripts, which give the same answer whoever runs them.

**The checkout.** I created only this report. My first run of the suite, as section 2 of the prompt gives it, also
left an ignored cache folder, `src/aegis/cli/__pycache__`, in the checkout. The reason matters to the other
reviewers: the tests of the command start it in a new process without `PYTHONPATH`, so in a copy that borrows this
`.venv` they run the code of the checkout and not the code of the copy. A defect planted in a copy can therefore
look uncaught. I gave each copy a private environment for the planted defects of section 8 and the changes of C-09.
All 2,070 tests pass there.

## 10. Open questions and what I did not check

- **Platforms.** Everything ran on macOS arm64 with CPython 3.11.17. I read the branches for Linux and Windows and did
  not run them: `fsync` instead of `F_FULLFSYNC`, no directory sync, and replacing or deleting an open file.
- **Power cuts** are a model of the file system, not real ones. It lets every write that was not synced be kept, torn,
  zeroed or lost, in any combination. It does not model a disk that lies about a sync.
- **A real KMS.** I had none. C-04 rests on the public API reference and a stand-in client. The question to settle with
  a real key is which of the two exceptions AWS raises for a blob of another key.
- **Other error trackers.** Datadog, New Relic and Airbrake are not tested.
- **`cryptography` and OpenSSL** are assumed to be correct, as `security.md` § 1 says. I did not measure timing.
- **The limit of 256 TiB** was checked by reading and with a reduced limit.
- **Performance objectives.** Not measured. Two other reviews ran on this computer at the same time.
- **GitHub settings.** I cannot see from a checkout whether the `pypi` environment asks for a reviewer, who can push
  tags, or how trusted publishing is set up. `release.yml` relies on all three.
- **Private reports.** `m8-public-review.md` says that the status of private vulnerability reports is unconfirmed. I
  cannot see it.
