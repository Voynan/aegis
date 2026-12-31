# Usage

The checkout implements sealing, opening, readers, inspection and key
rotation. See [the CLI](#9-cli) for the available shell commands.

---

## 1. Install

The published `0.0.0` reserves the package name. For the current API, run
`uv sync --locked --all-extras` from the repository root. Run the Python examples
with `uv run python`. Keep the key from § 2 if you need to reopen the file.

The following commands are for the planned release.

```bash
pip install aegis-voynan              # core — one dependency: cryptography
pip install "aegis-voynan[cli]"       # + the aegis command
```

The PyPI name is `aegis-voynan`; everything else is `aegis` — `import aegis`, the `aegis`
command. Do not install it next to the unrelated `aegis` distribution (an aiohttp auth
library): both ship a top-level `aegis` package and would overwrite each other.

Aegis needs `cryptography` 50.0 or later, which no longer supports Intel Macs or 32-bit Windows
([stack.md § 3.2](stack.md#32-cryptography)).

A Django adapter is planned for V2 ([dev/v2-django.md](dev/v2-django.md)). § 10 shows how to use the
core from Django, FastAPI and S3 today.

## 2. Sixty seconds

```bash
# Run once for a new example. Keep the existing key to open earlier files.
AEGIS_MASTER_KEY="$(uv run aegis keygen --force)" && export AEGIS_MASTER_KEY
```

```python
from aegis import Vault, EnvKey

vault = Vault(key=EnvKey("AEGIS_MASTER_KEY"))

with open("contract.pdf", "rb") as src, open("contract.aegis", "wb") as dst:
    receipt = vault.seal(src, dst, context={"user_id": 42, "file_id": 7})

with open("contract.aegis", "rb") as src, open("out.pdf", "wb") as dst:
    vault.unseal(src, dst, context={"user_id": 42, "file_id": 7})
```

That is the whole library. The rest of this document is about the two decisions inside it:
where the key comes from, and what goes in `context`.

## 3. The mental model

**A vault configured once, used everywhere.** You make one decision — where the key comes
from — and then stop thinking about cryptography.

```python
vault = Vault(key=EnvKey("AEGIS_MASTER_KEY"))
```

Build it once at startup (module level, a Django setting, a FastAPI dependency) and share
it. A `Vault` is immutable and safe to use from multiple threads.

### 3.1 Seal and unseal, in three shapes

```python
# push — you own the destination stream; constant memory
receipt = vault.seal(src, dst, context={...})
vault.unseal(src, dst, context={...})

# pull — you get a stream to read from; constant memory if you read in parts
reader = vault.sealed(src, context={...})       # read(size) returns part of the sealed container
reader = vault.unsealed(src, context={...})     # read(size) returns plaintext; seekable if src is

# bytes — you already hold everything; O(n) memory, by definition
blob = vault.seal_bytes(data, context={...})
data = vault.unseal_bytes(blob, context={...})
```

Push when you write to a file or a socket you own. Pull when an API wants something to *read
from*: a storage backend, an HTTP response, a boto3 upload. Give `read()` a size, or iterate over
`reader.chunks()`. As with every Python stream, `read()` without a size returns the whole rest at once.

Use independent streams for input and output. Passing the same object to both
arguments raises `UsageError` before any I/O. Aegis cannot detect two different
wrappers over the same storage. [ADR-0048](decisions.md#adr-0048-keep-input-and-output-streams-independent)

`src` and `dst` are binary file-like objects, including real files, `BytesIO`, a Django
`UploadedFile` and an S3 body. Short reads and partial writes are handled; segment boundaries never
depend on how much one `read()` returned. Non-blocking and text streams are rejected with
`UsageError`.

On a live pipe or socket, the output runs one full block behind the input. Aegis writes a 64 KiB
block only when the next one has arrived in full or the input has ended, because the last block
carries a mark that reveals a cut file. A source that pauses holds back that block
([ADR-0070](decisions.md#adr-0070-read-one-block-ahead)).

### 3.2 And one safety helper

```python
vault.unseal_to_path(src_stream, "out.pdf", context={...})
```

The temporary file is private (mode `0600` on POSIX), and the result keeps that mode. Authentication
and file sync finish before replacement. An earlier failure preserves any existing
destination. If syncing the directory fails on POSIX, the new file is already
visible and durability is uncertain. Windows has no directory sync here, so
rename durability depends on the filesystem. See § 7 for the streaming trust boundary.

Three details to know:
- **A killed process can leave plaintext behind**, in a file named `.aegis-<random>.tmp` beside the
  destination. Look for such files after a crash and delete them.
- **A link is replaced, not followed.** If the path is a symbolic link, the new file takes its place
  and the old target stays as it was. Other hard links to the old file keep the old content.
- **The path must name a file.** `out/` and `out/.` raise `UsageError` before anything is read.

### 3.3 The receipt

```python
receipt = vault.seal(src, dst, context={...})
receipt.size        # plaintext bytes processed
receipt.algorithm   # "AES-256-GCM/STREAM"
receipt.version     # 2
receipt.key_id      # the 16-byte id of the key that wrapped the DEK; None when caller-held
receipt.key         # bytes, in CallerHeld mode only; None otherwise
repr(receipt)       # "Receipt(size=1024, …, key=<redacted 32 bytes>)" — never the key
```

### 3.4 The readers

```python
with vault.unsealed(src, context={...}) as reader:
    reader.size                  # the authenticated plaintext size if src is seekable, else None
    reader.seek(1_000_000)       # random access, when src is seekable
    part = reader.read(4096)
    for chunk in reader.chunks():    # up to 64 KiB each
        ...

reader = vault.sealed(src, context={...})
s3.upload_fileobj(reader, "bucket", "contract.aegis")
receipt = reader.receipt         # available once the reader has been read to the end
reader.key                       # CallerHeld only: available once the first byte was read
```

- **Check for completion.** `reader.receipt` is read-only and remains `None` until
  the sealed reader observes EOF. Closing early leaves it unset. If a read fails
  while obtaining the next chunk, discard the reader. Further reads raise
  `ValueError` so a failed operation cannot look complete.
- **Errors come early.** Opening an unsealed reader checks the header, recovers the key and
  verifies the key commitment and the context tag. With a seekable source, it also authenticates the final chunk.
  `UnknownKek`, `KeyMismatch`, `ContextMismatch` and a truncated seekable file raise at open, before you read a
  byte.
- **A reader owns its source after opening.** Closing the reader closes `src`. If
  opening fails, the caller still owns the stream and its position may have changed.
- **`chunks()` closes the reader** on exhaustion or abandonment, even if no bytes
  have been requested. Call `close()` on the iterator for immediate cleanup.
- **Readers have no `name`.** Pass the filename and content type to your framework yourself;
  a ciphertext's name would give the wrong size.
- **One reader, one thread.** Readers are not thread-safe.

### 3.5 Inspection

```python
from aegis import inspect

with open("contract.aegis", "rb") as src:
    info = inspect(src)
    print(info.version, info.suite, info.custody, info.key_id)
    print(info.header_size, info.container_size, info.size_consistent)
```

Inspection reads the header without a key, seeks to the end when possible and
otherwise counts bytes to EOF. All metadata is unauthenticated. If the length
is impossible, `size_consistent` is false and `chunks` and `plaintext_size` are
both `None`. Plausible lengths alone cannot detect tampering. To authenticate a
file, unseal it completely. [ADR-0047](decisions.md#adr-0047-define-inspection-provider-and-reader-results)

## 4. `context`: the one thing to get right

`context` is mandatory and becomes the AEAD's associated data. It binds the blob to its
record: a ciphertext belonging to user 42 will not open as user 99 — authentication simply
fails. If your database is swapped row-for-row, or a blob is copied to a record with a
different context, decryption stops rather than succeeding on the wrong file.

To open a file you must reproduce the same context. **Losing it means not opening the
file, and that is the intent.**

### 4.1 Three rules

1. **Reproducible.** You must be able to rebuild the exact same dictionary at read time,
   from data you still have.
2. **Immutable for the life of the blob.** Bind to things that never change. `owner_id` is
   a trap if ownership can be transferred; the file becomes unopenable the moment it is.
   Prefer an immutable surrogate: the row's primary key, a UUID assigned at creation, a
   tenant id that never moves.
3. **Not secret.** The context is not stored in the file and only its hash is used, so it
   leaks nothing — but it is also not a second password. Its job is binding, not secrecy.

```python
# good — immutable identifiers of this file and this version of it
context={"tenant": "acme", "document_id": str(doc.uuid), "revision": doc.revision}

# risky — every file of one owner is interchangeable, and a transfer breaks them all
context={"user_id": doc.owner_id}

# broken — not reproducible
context={"read_at": time.time()}   # also rejected: floats raise UsageError
```

### 4.2 Name the file, not only its owner

Two blobs sealed under equal contexts are interchangeable. Successful opening authenticates
the content under the supplied key and context. Sender identity and which version is current
require application-level evidence. An
attacker with write access to your storage could:
- restore an older version of a document (rollback);
- swap two documents of the same user, when the context names only the user.

Include an identifier of the file, and a revision if files are replaced under the same
identifier, and keep it in your database ([security.md § 3](security.md#3-what-aegis-does-not-defend-against)).

### 4.3 Accepted types

| Type | Notes |
|---|---|
| `str` | keys must be `str`; encoded as UTF-8 |
| `bytes` | used verbatim |
| `int` | signed 64-bit range |
| `bool` | distinct from `0` / `1` — the encoding tags types |
| `None` | a legitimate value |

Types must match **exactly**. Subclasses are rejected with `UsageError`: `IntEnum`, `StrEnum`,
Django's `SafeString`. So are `bytearray` and `memoryview`. Convert explicitly with `int(v)`,
`str(v)` or `bytes(v)`.

`float` is **rejected** with `UsageError`: its representation is not stable enough to be a
cryptographic input. So are `dict`, `list`, `tuple`, `set`, `Decimal`, `datetime` and
`Enum`. Convert them yourself, deliberately, so the encoding is visible in your code rather
than guessed by ours.

Ordering does not matter: `{"a": 1, "b": 2}` and `{"b": 2, "a": 1}` produce the same bytes
([file-format.md § 5](file-format.md#5-canonical-serialization-of-context)).

If a payload genuinely has no record to bind to, pass `context={}` explicitly. Python raises
`TypeError` if you omit the required keyword. Passing `None` raises `UsageError`.
Both errors occur before any read.

## 5. Key custody: the only knob

The `key` argument is the only thing that changes between the three modes.

### 5.1 Your server holds the key

```python
vault = Vault(key=EnvKey("AEGIS_MASTER_KEY"))                  # base64 in an environment variable
vault = Vault(key=FileKey("/run/secrets/aegis_master_key"))    # base64 in a mounted secret file
vault = Vault(key=BytesKey(secrets_client.get("aegis-kek")))   # 32 bytes you fetched yourself
receipt = vault.seal(src, dst, context={...})
receipt.key   # None — the data key is wrapped inside the file
```

The server can read every file it stores. This is what you want for a normal product where
the application renders, indexes or processes user documents.

All three validate at construction, so a bad key fails at startup with `ConfigurationError`,
never in the middle of an upload. Each raw key must be exactly 32 bytes long,
contain at least 16 distinct byte values and include a byte outside printable
ASCII. Each key may appear only once across `primary` and `previous`.

Use `Vault.generate_kek()` for a fresh 32-byte key accepted by `BytesKey`.
To combine already configured sources, pass the primary ring first.

```python
ring = BytesKey.from_sources(
    FileKey("/run/secrets/current"),
    previous=[EnvKey("PREVIOUS_KEY"), FileKey("/run/secrets/oldest")],
)
vault = Vault(key=ring)
```

The first ring supplies the primary key. All previous keys remain available
without reopening files or reading the environment again. Duplicate keys
across sources raise `ConfigurationError`.

`FileKey` accepts one optional trailing LF or CRLF. In production, prefer
`FileKey` or `BytesKey` to `EnvKey`: environment variables are inherited by child processes and
readable through `/proc` ([security.md § 5.1](security.md#51-choosing-a-key-source)).

### 5.2 Your KMS holds the key

```python
class MyKms:                 # satisfies aegis.KeySource; no import needed at runtime
    key_id: bytes            # 16 bytes identifying the KMS key in use
    capacity: int            # the most bytes wrap() ever returns

    def wrap(self, dek: bytes, aad: bytes) -> tuple[bytes, bytes]: ...   # (key_id, payload)
    def unwrap(self, key_id: bytes, payload: bytes, aad: bytes) -> bytes: ...

vault = Vault(key=MyKms(...))
```

- **Aegis draws the data key.** Your source only wraps and unwraps it, and stores up to
  `capacity` bytes in the header.
- **Name the key you used.** `wrap` returns the 16-byte ID of the key that made the payload. Take it
  from the answer of your KMS where it has one, so that a change of key cannot mislabel a file.
- **Open with the file's key.** Advertise the current wrapping key in `source.key_id`.
  In `unwrap`, resolve the supplied ID to its backend key, including an earlier key you
  still manage. Request that key explicitly or verify the key the backend used before
  returning the DEK. Aegis checks the recovered DEK against the file's commitment.
- **Check your provider.** Use a nonzero 16-byte ID and integer capacity of
  1 through 4,078. Invalid configuration raises `ConfigurationError`. A wrap
  must return such an ID and 1 through `capacity` bytes, or sealing raises
  `UsageError` before writing the header. Return exactly 32 bytes from `unwrap` or Aegis raises
  `KeyMismatch`. Operational failures propagate unchanged.
- **Bind `aad`.** You must pass it as the encryption context or additional authenticated data when
  your KMS supports one. Without it, a leaked data key can make files for other contexts
  ([security.md § 3](security.md#3-what-aegis-does-not-defend-against)).
- **Prefer a symmetric key.** A wrap with RSA or an elliptic curve is open to a future quantum computer.
  [security.md § 4.2](security.md#42-quantum-computers) shows the alternatives.
- **Keep the capacity.** Rotation needs a source with the capacity of the one that sealed the file.
  Choose it with room for later keys. The maximum is 4,078 bytes.
- **Permissions.** Sealing wraps, and then unwraps once to prove that the new file can be opened. It
  does this before it reads your data or writes a byte. If the record does not open, it raises
  `UsageError` with the reason `invalid_wrap`. For a service that may not unwrap, use
  `Vault(key=MyKms(...), check_wraps=False)`
  ([ADR-0081](decisions.md#adr-0081-open-the-wrapped-key-before-sealing)). Rotation always unwraps,
  with the old key and with the new one, because it opens each new record before it replaces the old one.
- **When sealing or rotation raises `UsageError` with the reason `invalid_wrap`.** The new record did not open, or
  `wrap` used the key that the file already has while `key_id` names another. The old record stays.
  Refresh the source and retry.
- **Errors from `unwrap`.** Raise `UnknownKek` for a key id you do not manage, and
  `KeyMismatch` when your KMS rejects the payload, as an invalid ciphertext or as one of another key.
  AWS KMS has an error of its own for each of the two.

Run this check once at startup. It finds a source that cannot open what it wraps, or that ignores
`aad` or the key ID. It needs permission to unwrap. A service that seals with `check_wraps=False` should run it
elsewhere, for example at deployment:

```python
import os
from aegis import KeyMismatch, KeySource, UnknownKek

def check_source(source: KeySource) -> None:
    dek, aad = os.urandom(32), os.urandom(32)
    key_id, payload = source.wrap(dek, aad)
    if source.unwrap(key_id, payload, aad) != dek:
        raise RuntimeError("the key source does not return the key it wrapped")
    try:
        source.unwrap(key_id, payload, os.urandom(32))
    except KeyMismatch:
        pass
    else:
        raise RuntimeError("the key source ignores aad")
    try:
        source.unwrap(os.urandom(16), payload, aad)
    except (UnknownKek, KeyMismatch):
        return
    raise RuntimeError("the key source ignores the key ID")
```

A source that ignores the key ID can report a file as rotated while its record still needs the old key.

The master key never enters your process. A worked sketch over AWS KMS is in
[architecture.md § 6](architecture.md#6-the-custody-seam).

### 5.3 The caller holds the key

```python
from aegis import Vault, CallerHeld

vault = Vault(key=CallerHeld())
receipt = vault.seal(src, dst, context={...})
receipt.key      # 32 bytes — give these to the user; Aegis stores nothing

vault.unseal(src, dst, context={...}, key=user_key)   # required in this mode
```

**Save the key before you send the container.** The receipt exists only at the end. If the process
dies before that, the container has left and its key is lost. A sealed reader gives the key with the
first byte ([ADR-0078](decisions.md#adr-0078-save-the-callers-key-before-the-container)):

```python
from itertools import chain

def download(upload, record):
    reader = vault.sealed(upload, context={"file_id": record.id})
    first = reader.read(1)            # the key exists now, and nothing was sent
    save_for_user(record, reader.key) # your code; it must not return before the key is safe
    return StreamingResponse(chain([first], reader.chunks()))
```

The vault stores no key. **If the user loses it, the file is gone.**
Use `CallerHeld.read_key(path)` to read a saved data key. This method
requires exactly 32 raw bytes and preserves final newlines. A bad length
raises `UsageError` and file access errors propagate. Opening with a
wrong 32-byte key raises `KeyMismatch` before any byte of the body is read.

`seal_bytes` raises `UsageError` in this mode: it returns only the blob, so the key would be
lost. Use `seal` or `sealed`, whose `Receipt` carries the key.

### 5.4 Password-derived keys

Aegis 1.0 has no password-based key derivation of its own. If you need one, derive 32 bytes with
Argon2id yourself and use them as a **KEK**:

```python
kek = argon2id(password, salt=user_salt, length=32)   # your Argon2id library and parameters
vault = Vault(key=BytesKey(kek))
```

A KEK wraps a fresh data key for every file. Never use a derived key as a caller key (§ 5.3):
a caller key *is* the data key, and one key would then encrypt every file.

The header's `key_id` lets an attacker who holds a file test password guesses offline at
Argon2id's cost per guess. Choose Argon2id parameters with that in mind.

## 6. Errors, and what to do about each

```
AegisError
├── ConfigurationError    → your startup is wrong. Fix the key or its source. Raised only when a key
│                           source or a vault is built.
├── FormatError
│   ├── NotAnAegisFile    → this is not an Aegis file. Wrong path, or a double-decrypt.
│   ├── UnsupportedVersion→ written by a newer Aegis: upgrade the library. Version 0 or 1: no release
│   │                       wrote it.
│   └── MalformedHeader   → the header is truncated or inconsistent.
├── UnknownKek            → you are missing a key, not looking at a broken file.
│                           "No configured key for file key ID a3f1…". The IDs that you have are in
│                           `available_key_ids`.
├── UnsealFailed          → damaged or changed data. The key and the context are already verified.
│   ├── KeyMismatch       → the key does not belong to this file: a wrong caller key,
│   │                       or a custody record copied from another file.
│   ├── ContextMismatch   → the key is right, but this is not the context the file was sealed with.
│   └── TruncatedFile     → the file is provably incomplete. A failed upload, a partial copy.
└── UsageError            → your call is wrong. A float in context, CallerHeld without a key.
```

**How Aegis tells them apart.** AES-GCM alone cannot tell a wrong key from a wrong context from a
flipped bit. Aegis checks the key first, against the commitment in the header, and then the
context, against the context tag. Once the body is being read both are known to be right, and only
the data can be at fault. `except UnsealFailed` still catches all of them.

**Truncation.** A body shorter than a tag raises `TruncatedFile`. So does an authenticated
non-final chunk followed by zero to 15 bytes. Extra bytes after a full final chunk raise
`UnsealFailed`, as does a cut inside a chunk that leaves at least 16 bytes of that chunk.
Seekable open checks the ending immediately. A pipe detects the error as it is read.

**Debugging a `ContextMismatch`.** Compare the context with the one you sealed with: the same keys,
the same types, `42` and not `"42"`. Text must have the same code points. "é" can be one or two, and
Aegis does not normalize it. In a caller-held file, a damaged header gives this error too.

**Debugging an `UnsealFailed`, in order:**
1. Is the file complete? `inspect(src).size_consistent` is false for impossible sizes. A
   complete file is exactly `header + n + 16 × max(1, ceil(n / 65536))` bytes, where the header is
   171 bytes for a local KEK and 105 for caller-held.
2. Has the file been through anything text-oriented — a `TextIOWrapper`, a JSON round-trip, git
   without `-b`?

**Custody mismatches** raise before any decryption:
- a caller-held file opened by a server-custody vault, a server-custody file opened by
  `CallerHeld()`, or `key=` passed to a server-custody vault → `UsageError`;
- a file wrapped by your KMS opened with a local key, or the reverse → `UnknownKek`.

**Sending errors to a tracker.** The keys inside Aegis did not show in the variables that Sentry, Rollbar,
Elastic APM and Raygun recorded. A tool that opens the closures of functions would still find them
([security.md § 7](security.md#7-secret-hygiene-in-the-library)). Your plaintext and your own
variables, such as a `key` that you pass to `unseal()`, stay visible. Turn off captured variables
where that matters:

```python
sentry_sdk.init(dsn=..., include_local_variables=False)                        # sentry-sdk 2
sentry_sdk.init(dsn=..., data_collection={"stack_frame_variables": False})     # sentry-sdk 3
rollbar.init(..., locals={"enabled": False})                                   # rollbar 1.5
elasticapm.Client(..., collect_local_variables="off")                          # elastic-apm 6.26
raygunprovider.RaygunSender(..., config={"transmit_local_variables": False})   # raygun4py 8.0
```

**What you can rely on.** In every 1.x version the error classes, their attributes, and each `field` and
`reason` keep their meaning. Message texts can change, so branch on the class and on `reason`. New
reasons can appear. `Receipt`, `FileInfo` and `RotationResult` accept keyword arguments only.
[ADR-0079](decisions.md#adr-0079-settle-the-public-contract-of-10)

## 7. The streaming trust boundary — read this one

A forward-only `unseal` emits plaintext chunk by chunk. Every chunk it emits is authentic, but
**the file is only proven complete when `unseal()` returns without raising.** If the file was
truncated, your destination already holds a valid prefix of the plaintext when the exception
arrives.

This is inherent to every streaming AEAD over a stream that cannot seek, not a defect of
Aegis. Four ways to live with it:

```python
# 1. Replace a path only after the complete file authenticates and syncs (§ 3.2).
vault.unseal_to_path(src, "out.pdf", context={...})

# 2. Best when the source can seek: truncation is caught at open, before any byte.
with vault.unsealed(open("contract.aegis", "rb"), context={...}) as reader:
    ...

# 3. Small payloads: all-or-nothing by construction.
data = vault.unseal_bytes(blob, context={...})

# 4. Streaming from a non-seekable source to a client: do not act on bytes until the end.
#    An HTTP client may receive a truncated file with a 200 status. If that matters,
#    unseal from a seekable source or to a path first.
```

## 8. Rotating your master key

`Vault.rotate` and `Vault.rewrap` return the frozen `RotationResult`.

Rotation preserves the encrypted body. In-place rotation reads only the header.

```python
vault = Vault(key=EnvKey(primary="AEGIS_KEY_V2", previous=["AEGIS_KEY_V1"]))
result = vault.rotate("report.aegis")
```

For an object store, use the old object's binary stream as `src` and an
independent upload stream as `dst`. Finalize the upload only after
`vault.rewrap(src, dst)` succeeds.

For a directory of local files, rotate with the CLI. Check the summary
and exit code before retiring the old key.

```bash
# 1. add AEGIS_KEY_V2 to the environment and deploy with previous=[...]
# 2. re-wrap every file
aegis rotate ./bucket --recursive --key-env AEGIS_KEY_V2 --previous-env AEGIS_KEY_V1
# 3. resolve errors and verify all relevant files before retiring AEGIS_KEY_V1
```

Rotation changes the stored file. If you keep a hash of it, record the hash again.

Rotation unwraps each data key with the old KEK and re-wraps it with the new one. Where it
happens depends on the storage:

- **Local and network filesystems:** `vault.rotate(path)` or `aegis rotate` rewrites the custody
  record — 66 bytes for a local KEK — in place. A small journal makes a power cut mid-write
  recoverable.
- **Object stores** (S3, GCS, Azure Blob) cannot overwrite part of an object. Use
  `vault.rewrap(src, dst)`: it streams a new copy with the record re-wrapped and the body copied
  byte for byte, never decrypted.

| `result.outcome` | `rotate(path)` after recovery | `rewrap(src, dst)` |
| --- | --- | --- |
| `rotated` | Replace the custody record | Write the new header and copy the original body |
| `already_current` | Keep the verified current record | Copy the entire input unchanged |
| `skipped_caller_held` | Leave the file in caller custody | Copy the entire input unchanged |

Give `rewrap` independent binary streams. It leaves both open and returns
`recovered=False`. Publish the destination only after the call succeeds.
An I/O failure can leave partial output. A successful copy does not verify
body integrity. [Streaming outcomes](decisions.md#adr-0053-always-emit-a-complete-copy-on-successful-rewrap)

For `rotate`, serialize writers to the same file and reserve the name
`<file>.aegis-rotate`. Through a symbolic link, this name is beside the real file. A hard link has
its own journal name, so retry an interrupted rotation through the same name. The journal's name is
13 characters longer than the file's. Where a name can have 255 bytes, as on most Linux
filesystems, `rotate` fails for a file name above 242 bytes and changes nothing.

If interrupted, keep the journal and retry with the relevant keys available. Until that retry, the file may fail to
open. Its content is not lost: keep the file, the journal and the old key. The next call prefers a verified on-disk record
and restores the saved record if needed. A successful call reports
`recovered=True` when it resolved a valid journal, even if only cleanup
remained. A journal that a crash left incomplete is never applied. Aegis deletes it once the
record on disk opens, and the flag stays false. Aegis takes a file under that name for such a journal when its
checksum fails and its first 16 bytes, without the zero bytes at their end, are the start of the label
`aegis-rotate-v1`. An empty file is one too. Any other file stays, and rotation fails with `UsageError` and
the reason `journal`. Never keep a file of your own under that name.
[Recovery](decisions.md#adr-0054-reconcile-interrupted-rotation-before-a-new-write)

If neither record verifies, you get the original error for the file on disk.
For `UsageError` with reason `journal`, keep both files and check that the
sibling is a regular journal of the right length for this file. If it is another file, move it away. Provider
outages propagate. [Recovery errors](decisions.md#adr-0056-diagnose-an-unusable-rotation-journal)

**Plan by file count, not by size.** Each file costs a few syncs on a filesystem, or one object
copy on an object store, whatever its size.

During step 2, keep the previous and current keys available. A reader racing
an in-place update may see a partial record and fail. Coordinate readers or
publish a separate replacement when readers require a consistent snapshot.

**After a suspected key leak, do not rotate first.** Whoever has a key, including any key in
`previous`, can create files that open. Rotation accepts them and wraps them under your new key. The
safe order is:

1. Make a new key the primary, and move the leaked one to `previous`.
2. When the attacker can no longer write to the storage, check every file against something kept outside
   it, such as a hash in your database.
3. Treat each file by the evidence that you have. When in doubt, seal again. Record the new hash. Do not
   use `--recursive` over files that you have not checked.

   | What you kept outside the storage | What to do |
   |---|---|
   | A hash of the sealed file, recorded after its last rotation, and it matches | The file is yours. Seal it again if the attacker may have had a copy. Rotate it only if it was never copied |
   | Only a hash of the plaintext, and it matches | The content is yours, but the attacker may have sealed it with a known data key. Seal it again, and never rotate it |
   | A hash that does not match, or none | Keep the file aside |

4. Leave the files that you kept aside as they are. Purge or seal again old backups, object versions and
   replicas, which still open with the leaked key.
5. Only then remove the leaked key.

[security.md § 5.2](security.md#52-what-rotation-does-and-does-not-do) explains each step.

Rotation does not re-encrypt file contents, so it does not help against an attacker who has the
data key of a file. Whoever had the KEK and a copy of the file has it. Rotation protects the files that
were never copied, and sealing again protects the others.

## 9. CLI

After `uv sync --locked --all-extras`, run `uv run aegis --help` or
`uv run python -m aegis.cli --help`. The examples use the installed
`aegis` command. Use `aegis COMMAND --help` for the options of each command.

In this Bash example, `$HOME/.aegis` is an existing private directory
[separate from storage](security.md#5-key-management). Generate the KEK
once, using [Bash redirection with `noclobber`](https://www.gnu.org/software/bash/manual/bash.pdf#page=49)
to avoid overwriting an existing regular file. Continue only on success.

```bash
master="$HOME/.aegis/master.key"
(umask 077 && set -o noclobber && aegis keygen --force > "$master")
```

Make a second copy of the new key on another device before you seal or rotate anything with it. Without
the key, nobody can open the files. The command waits until the key is on the disk, but a disk can fail.

Use that same file for both operations. Inspection needs no key.
In a pipeline, check the status of each command before using its output.

```bash
aegis seal --key-file "$master" --context-int file_id=7 < in.pdf |
    aegis unseal --key-file "$master" --context-int file_id=7 > copy.pdf
```

Standard output may contain an [authenticated prefix](security.md#6-the-streaming-trust-boundary)
when a later chunk fails. Use a named destination for authenticated replacement.

```bash
aegis seal in.pdf out.aegis --key-file "$master" --context user_id=42
aegis unseal out.aegis out.pdf --key-file "$master" --context user_id=42
aegis inspect out.aegis
```

Omit the input or use `-` to read stdin for `seal`, `unseal` and `inspect`.
Omit the output or use `-` to write stdout for `seal` and `unseal`.
Key paths cannot be `-`. Use a file name for each output, key file
and single-file rotation target. A trailing separator or final `/.`
exits 2. Choose a new output path for `seal`. An existing
destination causes exit `2` before any input is read. Shell redirection such as `> out.aegis`
can truncate a file before the CLI starts. For `unseal`, a named output
gets the [authenticated replacement guarantee](#32-and-one-safety-helper).
[ADR-0061](decisions.md#adr-0061-create-sealed-output-exclusively)

**Keys.** The primary KEK comes from `--key-env NAME` (default `AEGIS_MASTER_KEY`) or
`--key-file PATH`. For `unseal` and `rotate`, mix and repeat `--previous-env NAME`
and `--previous-file PATH` as needed. Use `--key-env`, `--key-file`,
`--key-in` or `--key-out` at most once each. Repeating one exits 2.
The CLI combines these sources with
`BytesKey.from_sources(primary, previous=())`. Each source is a configured
`EnvKey`, `FileKey` or `BytesKey`. All its keys are retained in order.
The first source supplies the primary and duplicates fail configuration.
`keygen` uses `Vault.generate_kek()`, which retries an entropy rejection,
and prints the result in standard base64.
It is the only command that prints a key and requires a TTY unless you pass
`--force`. Pass key inputs by name or path.

```bash
dek="$HOME/.aegis/user.key"
aegis seal in.pdf personal.aegis --caller-held --key-out "$dek" --context user_id=42
aegis unseal personal.aegis personal.pdf --key-in "$dek" --context user_id=42
```

Caller custody ignores `AEGIS_MASTER_KEY`. Omit all local key options,
including previous keys. The CLI creates `user.key` exclusively, with mode
`0600` on POSIX. It holds
the exact 32 bytes of [`Receipt.key`](#53-the-caller-holds-the-key). Keep it
separate from the sealed file. `CallerHeld.read_key(path)` reads those bytes
verbatim, without base64 decoding or trimming a final newline. An incorrect
length raises `UsageError`. File access failures propagate.
[ADR-0063](decisions.md#adr-0063-define-the-three-key-methods)

Keep data and key paths distinct. The CLI checks for aliases, including
hard links and standard streams redirected to regular files. Use a
directory whose contents you control. Both named outputs are reserved before
sealing reads input. An existing key output exits 2. The key file is complete and
synced before the first encrypted byte leaves. If the key cannot be saved, nothing
is sent. If sealing fails later, the key stays when the container goes to standard
output, and both unfinished files are removed when the container has a name. If only
syncing or closing the finished container fails, the key stays there too. The directory of the
key file must be readable, because the command also syncs the directory. Check the
exit code before using either output, especially when piping data.
[ADR-0078](decisions.md#adr-0078-save-the-callers-key-before-the-container)

**Context.** `--context key=value` is always a `str`. The typed forms reproduce every other
accepted type:

| Option | Value type |
|---|---|
| `--context-int user_id=42` | `int` |
| `--context-hex tenant=0a1b` | `bytes` |
| `--context-bool archived=false` | `bool` |
| `--context-null parent` | `None` |

Without context options, the CLI passes `context={}`. Supply record
identifiers when you need [record binding](#42-name-the-file-not-only-its-owner).
Use a nonempty name without `=` and supply it only once across all types.
Use decimal integers, pairs of hex digits, literal `true` or `false`, or
a bare name for `--context-null`. Only the first `=` separates
the name from the value. For example, `--context token=a=b` gives the
string `a=b`. Invalid values or conflicting custody options exit 2.
[ADR-0064](decisions.md#adr-0064-interpret-cli-paths-and-context)

Mixing up `--context` and `--context-int` is the most likely cause of a `ContextMismatch`
from the command line.

`aegis inspect` is the fastest way to understand the format before writing any code:

```
$ aegis inspect contract.aegis
file              contract.aegis
version           2
suite             1  (AES-256-GCM / HKDF-SHA256 / STREAM / 64 KiB)
custody           local KEK
key_id            a3f1c0de9b7742e1cf06372430b74d6b
header            171 bytes
size consistent   yes
chunks            1632  (from the file size, not authenticated)
plaintext         106954752 bytes  (from the file size, not authenticated)
```

`inspect` never decrypts and needs no key. It reports sizes derived from the file's length and
says when that length is impossible for a valid container. It reads only the
header and seeks to the end on a seekable input. On a pipe it counts bytes
to EOF. [ADR-0062](decisions.md#adr-0062-measure-seekable-inputs-through-the-public-inspection-api)

**Rotation.** Once a new master key is available, pass the old key as a
previous source. Follow the [rollout procedure](#8-rotating-your-master-key).
Supply a nonempty path. To select the current directory explicitly, use
`aegis rotate . --recursive`. An empty shell variable as the path exits 2.

```bash
aegis rotate report.aegis --key-file "$HOME/.aegis/new.key" --previous-file "$master"
aegis rotate ./bucket --recursive --key-file "$HOME/.aegis/new.key" --previous-file "$master"
```

Caller-held files, non-Aegis files and files wrapped by a KMS each get
one report line and do not fail a recursive run. Use the Python API and
your `KeySource` to rotate KMS files. The CLI visits entries in name order,
depth first. It reports and skips symbolic links, directory junctions and
special files. The vault owns `*.aegis-rotate` journals, including equivalent
spellings on a case-insensitive volume. A run reports each one that is still there after its file was
handled as `skipped_journal`. Look at it before you retire the old key: it is a leftover, or a file
that somebody gave this name. If the file itself failed with `code=2 error=UsageError`, rotation cannot use
the content as a journal. Move it out of the tree and run again. `aegis seal` refuses such a name for its outputs
([ADR-0082](decisions.md#adr-0082-delete-only-journals-and-report-reserved-names)). Keep key files
outside the tree and away from journal names. File and traversal errors
count as failures. The run continues
unless you pass `--fail-fast`, which requires `--recursive`. Even an early
stop prints a summary of the entries processed.
[ADR-0066](decisions.md#adr-0066-traverse-rotation-trees-in-a-defined-order)

Results go to stdout. For example, a file recovered from a valid journal
and moved to the current key yields `rotated recovered=yes path='report.aegis'`.
Paths use quoted ASCII with escapes so a filename cannot add a report line.
Recursive errors go to stderr with the code, exception class and path.
The final `summary` counts each processed entry once, including skips and
`failures`. The separate `recovered` count overlaps successful outcomes.
Running `rotate` on one non-Aegis file returns 3.

Keep reports and diagnostics outside the rotation tree and separate
from data, key files and journals. With stdout or stderr redirected to
a regular file, recursive rotation checks file identities across the
tree before making changes. A known collision exits 2 and can suppress
diagnostics to avoid writing to the conflicting file. The shell may
already have truncated a file opened with `>` or `2>`.

Scripts receive `0` on success, `2` for usage, `3` for format, `4` for an unknown KEK, `5` for
configuration, `6` for operational I/O failures and `7` for unseal failures (including `KeyMismatch`
and `TruncatedFile`). Aegis never uses `1`. Python exits with it when the command crashes, for example
because of a broken installation ([ADR-0084](decisions.md#adr-0084-give-damaged-files-an-exit-code-of-their-own)). A missing configured KEK
file is a configuration error. A failed target sync, an unavailable
required stream or a write reporting invalid progress is an I/O failure.

Each diagnostic names the cause, and the option where one is at fault: `--key-env: The variable is
not set.` An I/O failure names the file or the standard stream: `'out.pdf': I/O failure, No space
left on device`. A diagnostic never shows the value of an option or an argument that the command does
not expect, because it may be a key. The texts can change, so scripts should use the exit code.

A recursive run exits with the code of its first failure. If a report
pipe breaks, an earlier failure keeps its code. Check the exit status
even if a diagnostic or the summary could not be written.
[ADR-0060](decisions.md#adr-0060-report-operational-io-failures-with-exit-code-6)

## 10. Django and other web frameworks

The Django adapter is planned for V2 ([dev/v2-django.md](dev/v2-django.md)). Until then, the readers of
§ 3.4 connect Aegis to any framework with constant memory. The examples below are sketches of
that wiring; authorization is always yours.

### 10.1 Storing an upload (Django)

```python
from django.core.files import File
from django.core.files.storage import default_storage

def store(upload, doc):
    context = {"document_id": str(doc.uuid), "revision": doc.revision}
    sealed = vault.sealed(upload, context=context)
    return default_storage.save(f"docs/{doc.uuid}.aegis", File(sealed))
```

Name stored objects with an opaque identifier, not the user's filename: storage keys and object
metadata are not encrypted. Keep the original name in a model field if you need it.

### 10.2 Serving a file under WSGI (Django)

```python
from django.http import FileResponse
from django.shortcuts import get_object_or_404

def download(request, pk):
    doc = get_object_or_404(Document, pk=pk, owner=request.user)      # authorization is yours
    context = {"document_id": str(doc.uuid), "revision": doc.revision}
    reader = vault.unsealed(default_storage.open(doc.blob_name, "rb"), context=context)
    return FileResponse(reader, as_attachment=True, filename=doc.filename,
                        content_type=doc.content_type)
```

When the storage file is seekable, `FileResponse` takes `Content-Length` from the reader's
authenticated size, and a truncated file fails before the response starts.

### 10.3 Serving a file under ASGI (Django)

Under ASGI, Django consumes a *synchronous* response iterator completely before sending it — its
documentation says so, and `FileResponse` is no exception. A 10 GB file would sit in memory.
Give Django an asynchronous iterator that reads one chunk per thread hop:

```python
from asgiref.sync import sync_to_async
from django.http import StreamingHttpResponse

async def aiter_chunks(reader, size=65536):
    read = sync_to_async(reader.read)
    try:
        while chunk := await read(size):
            yield chunk
    finally:
        await sync_to_async(reader.close)()

def open_plaintext(doc):
    context = {"document_id": str(doc.uuid), "revision": doc.revision}
    return vault.unsealed(default_storage.open(doc.blob_name, "rb"), context=context)

async def download(request, pk):
    doc = ...                                                            # look up and authorize
    reader = await sync_to_async(open_plaintext)(doc)                    # storage I/O off the loop
    response = StreamingHttpResponse(aiter_chunks(reader), content_type=doc.content_type)
    if reader.size is not None:
        response["Content-Length"] = str(reader.size)
    return response
```

### 10.4 FastAPI and Starlette

```python
from fastapi.responses import StreamingResponse

@app.get("/documents/{doc_id}")
def download(doc_id: str):
    doc = ...                                                            # look up and authorize
    reader = vault.unsealed(open(doc.path, "rb"), context={"document_id": doc_id})
    headers = {"Content-Length": str(reader.size)} if reader.size is not None else {}
    return StreamingResponse(reader.chunks(), media_type=doc.content_type, headers=headers)
```

Starlette runs a synchronous iterator in its thread pool, one chunk at a time. Pass
`reader.chunks()`, not the reader itself: iterating a binary file object yields *lines*, and a
file without newlines is a single line.

### 10.5 S3 with boto3

```python
s3.upload_fileobj(vault.sealed(open("video.mp4", "rb"), context=context), bucket, key)

body = s3.get_object(Bucket=bucket, Key=key)["Body"]      # not seekable: a forward-only reader
with vault.unsealed(body, context=context) as reader, open("video.mp4", "wb") as out:
    shutil.copyfileobj(reader, out, 65536)
```

boto3 buffers multipart parts itself; memory stays bounded by its transfer settings, not by the
file size. A forward-only download has the trust boundary of § 7 — prefer `unseal_to_path`
when the destination is a file.

## 11. Pitfalls checklist

- [ ] The key comes from a mounted secret file, a secret manager or a KMS in production — never
      from the repository, never from `settings.py`, never from the database that holds the
      ciphertext.
- [ ] The context is built from immutable, reproducible fields, and names the file, not only its
      owner.
- [ ] `context` values have the same **types** at seal and unseal time (`42` ≠ `"42"`).
- [ ] Files are opened in **binary** mode (`"rb"` / `"wb"`). A `TextIOWrapper` will corrupt
      ciphertext.
- [ ] `unseal_to_path` or a seekable `unsealed` reader is used wherever truncation would matter.
- [ ] Nothing acts on forward-only `unseal` output before the call returns.
- [ ] `receipt.key` is not logged, not stored server-side in caller-held mode, and not put
      in a URL.
- [ ] The blob is stored as **binary** (`BinaryField`, `bytea`, a bucket object) — not
      base64 in a text column, which would undo the 0.024 % overhead.
- [ ] Storage names are opaque identifiers, not user filenames.
- [ ] A `previous=[...]` key list exists in the deployment before you need to rotate.
- [ ] Under ASGI, responses stream through an asynchronous iterator (§ 10.3).

## 12. FAQ

**Can I encrypt a database column with this?** Technically yes via `seal_bytes`, but Aegis
is shaped for files. For short values consider whether an application-level solution with
searchability is what you actually need.

**Can I search or index encrypted files?** No. Aegis is not searchable encryption. Index
the metadata you keep in cleartext.

**Can I read part of a file without decrypting all of it?** Yes, when the source is seekable:
`vault.unsealed(src, …)` supports `seek()` and decrypts only the chunks a read covers, after
authenticating the last one.

**Can two servers share a vault?** Yes — they need the same KEK, or access to the same KMS key.

**Is the output deterministic?** No, and it must not be: the data key and the salt are random
per file. Sealing the same file twice yields different bytes. Compare plaintexts, not
ciphertexts.

**Does it work with S3 / GCS?** Yes. Upload with `vault.sealed(...)` as the readable body, and
download through `vault.unsealed(...)` (§ 10.5). Rotation there uses `vault.rewrap`, because an
object cannot be edited in place (§ 8).

**Does it work with a KMS?** Yes: implement `KeySource` (§ 5.2). The header stores whatever your
KMS returns, up to 4,078 bytes.

**How much larger are my files?** 16 bytes per 64 KiB — about 0.024 % — plus the header: 171
bytes for a local KEK, 105 for caller-held, 123 plus your source's capacity for a KMS.

**Why not just use Fernet?** It loads the whole file into memory, has no envelope
encryption and no associated data, and base64-encodes its output (+33 %). `MultiFernet` can rotate a
key, but it encrypts the whole token again.

**Can I compress first?** You can, and Aegis will not do it for you: compressing before
encrypting leaks information about the plaintext through the ciphertext length. If you
understand that trade-off for your data, compress before calling `seal`.
