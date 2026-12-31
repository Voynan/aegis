# How Aegis works, in diagrams

Pictures of what the other documents specify, for a reader who wants the mechanism before the
details. **Not normative:** where a diagram and a document disagree, the document wins —
[file-format.md](file-format.md) for bytes, [architecture.md](architecture.md) for code,
[security.md](security.md) for claims.

The diagrams are [Mermaid](https://mermaid.js.org). GitHub renders them in place; in VS Code,
use a Mermaid-capable Markdown preview. Colours mean the same thing in every figure:

| Colour | Means |
|---|---|
| amber | secret material — never stored in the clear |
| blue | stored at rest — safe to leak |
| red | where the cryptographic risk lives, or an error being raised |

---

## 1. The big picture

**Plaintext and keys meet only inside your process; what reaches storage is self-contained
ciphertext, and the master key is never stored next to it.**

```mermaid
flowchart LR
    subgraph proc["Your application process"]
        app["Your code<br/>Django · FastAPI · a job · the CLI"]
        vault["aegis.Vault"]
    end

    subgraph custody["Master key — chosen once, in the constructor"]
        localkek["Local KEK<br/>EnvKey · FileKey · BytesKey"]
        kms["Your KMS or HSM<br/>any KeySource"]
        enduser["The end user<br/>CallerHeld"]
    end

    subgraph rest["At rest — what a leak exposes"]
        store[("Disk or object store<br/>.aegis files")]
        db[("Your database<br/>context fields")]
    end

    app -- "plaintext + context" --> vault
    localkek -- "loaded once, at startup" --> vault
    vault -- "wrap a DEK or unwrap a record" --> kms
    vault -. "hands back the DEK in the Receipt" .-> enduser
    vault -- "writes header + encrypted chunks" --> store
    app -- "keeps document_id, revision" --> db

    classDef secret fill:#fff8c5,stroke:#9a6700,color:#1f2328
    classDef atrest fill:#ddf4ff,stroke:#0969da,color:#1f2328
    class localkek,kms,enduser secret
    class store,db atrest
```

- **What a leak shows.** Someone who steals the bucket and the database learns file sizes, file
  count, and which key id sealed each file — nothing about content. The context fields in your
  database are not secret: they bind, they do not encrypt.
- **Where the key ends up.** With a local KEK, the key sits in process memory. With a KMS, only
  per-file data keys ever do. With `CallerHeld`, the application receives the DEK.
  The [CLI](usage.md#9-cli) writes it to the caller's separate
  `--key-out` file. Keep that file outside the storage shown in blue.
- **What Aegis cannot fix.** A server compromised at runtime sees what the process sees, which is
  why Aegis does not claim to stop it
  ([security.md § 3](security.md#3-what-aegis-does-not-defend-against)).

## 2. Inside the package

**Every import points downward, the cryptographic risk sits in two small pure modules, and
randomness enters in exactly one place.**

```mermaid
flowchart TB
    cli["aegis.cli<br/>adapter — public API only"]
    api["aegis/__init__.py<br/>the public API"]

    subgraph orchestration["Orchestration"]
        vault["vault.py<br/>draws the DEK and the salt"]
        rotate["rotate.py (M5)<br/>in-place rotation · rewrap"]
    end

    subgraph ioshape["I/O shape and configuration"]
        readers["readers.py<br/>pull and seekable readers"]
        info["info.py<br/>inspect — never decrypts"]
        keys["keys.py<br/>key sources"]
        ctx["context.py<br/>canonical context"]
    end

    subgraph cryptofmt["Crypto and format — pure"]
        stream["stream.py<br/>chunks · nonces · truncation"]
        envelope["envelope.py<br/>key schedule · commitment<br/>DEK wrap"]
        fmt["format.py<br/>header bytes ↔ records"]
    end

    lib[("cryptography<br/>OpenSSL")]

    cli --> api
    api --> vault
    vault --> rotate
    vault --> readers & info & keys & ctx
    rotate --> keys & envelope & fmt
    readers --> stream
    keys --> envelope
    info & ctx --> fmt
    stream -- "AES-256-GCM" --> lib
    envelope -- "HKDF · AES-256-GCM" --> lib

    classDef risk fill:#ffebe9,stroke:#cf222e,color:#1f2328
    class stream,envelope risk
```

- **Reading the arrows.** Every arrow reads "imports", and every one points down; nothing
  points up or sideways, and a test enforces it.
- **What is left out.** Only the main paths are drawn. `vault.py` and `rotate.py` also import the
  bottom layer directly. `errors.py`, the leaf every module imports, and `disk.py`, which syncs
  files for `vault.py` and `rotate.py`, are omitted.
- **Where randomness and the environment enter.** Only `vault.py` calls `os.urandom`
  (two calls per seal). Only `keys.py` reads the environment and key files.
  [M6](decisions.md#adr-0059-keep-cli-key-operations-on-public-classes) keeps
  master key generation in the vault and adds mixed local sources and
  caller-held key input to `keys.py`.
- **Why the vectors need no mocks.** The two red modules receive every key, salt and nonce as a
  parameter, so the frozen vectors can pin their output without patching anything
  ([architecture.md § 4](architecture.md#4-the-purity-boundary-randomness-lives-at-the-edges)).

## 3. From one master key to every chunk

**One master key protects any number of files, but every file gets its own data key and salt —
and therefore its own body key, nonce prefix, key commitment and context tag.**

```mermaid
flowchart TB
    kek["KEK — 32 B<br/>yours, or inside your KMS"]
    dek["DEK — 32 B<br/>random per file<br/>drawn by Aegis"]
    salt["salt — 32 B<br/>random per file<br/>stored in the header"]

    wrapkey["local wrapping key<br/>HKDF-SHA256"]
    custodyAAD["custody_aad<br/>SHA-256 of custody label and 105-byte core"]
    wrapped["wrapped DEK<br/>in the custody record"]
    schedule{{"HKDF-SHA256"}}

    bodykey["body key — 32 B"]
    prefix["nonce prefix — 7 B"]
    commit["commitment — 32 B<br/>in the header"]
    context["context hash<br/>SHA-256 of the canonical context"]
    tag["context tag — 32 B<br/>in the header"]
    chunks["every chunk<br/>AES-256-GCM"]

    kek -- "ikm" --> wrapkey
    salt -- "salt" --> wrapkey
    commit & tag -- "fields in core" --> custodyAAD
    context -- "info = context label ‖ hash" --> tag
    custodyAAD -- "info = wrap label ‖ digest" --> wrapkey
    wrapkey -- "encrypts" --> wrapped
    dek -- "is wrapped into" --> wrapped
    dek -- "ikm" --> schedule
    salt -- "salt" --> schedule
    schedule --> bodykey & prefix & commit & tag
    bodykey -- "encrypts" --> chunks
    prefix -- "nonce = prefix ‖ counter ‖ last flag" --> chunks
    commit & tag -. "checked before any chunk is decrypted" .-> chunks

    classDef secret fill:#fff8c5,stroke:#9a6700,color:#1f2328
    classDef atrest fill:#ddf4ff,stroke:#0969da,color:#1f2328
    class kek,dek,wrapkey,bodykey,prefix secret
    class salt,wrapped,commit,tag atrest
```

- **The custody modes change only the left branch.** It is drawn for a local KEK. A KMS performs
  its own wrap there instead; with `CallerHeld` there is no wrap, and the user keeps the DEK.
- **Rotation changes the custody record.** The key ID and wrapped payload can
  change. The DEK, salt and body stay the same. In-place rotation skips the
  body. Streaming `rewrap` copies it byte for byte.
- **What the commitment buys.** A header opens under exactly one DEK, and a wrong key fails
  before the body: `KeyMismatch`, not a vague error
  ([file-format.md § 3](file-format.md#3-key-hierarchy)).
- **What the context tag buys.** The wrap authenticates the core, and the core names one context.
  A leaked DEK cannot move a wrapped file to another context
  ([ADR-0074](decisions.md#adr-0074-bind-each-file-to-its-context-in-the-header)).

## 4. A sealed file

**Everything rotation must change sits in one rewritable record; everything else is fixed at
sealing time and authenticated by every chunk.**

```mermaid
flowchart LR
    subgraph header["Header"]
        core["Core — 105 B, immutable<br/>magic · version · suite<br/>custody · salt · commitment<br/>context_tag · custody_len"]
        record["Custody record<br/>custody_len B, rewritable<br/>key_id · payload_len<br/>wrapped DEK · padding"]
    end

    subgraph body["Body — N ≥ 1 chunks"]
        c0["chunk 0<br/>65 552 B"]
        c1["chunk 1<br/>65 552 B"]
        cdots["…"]
        clast["final chunk<br/>16 – 65 552 B"]
    end

    rotation(["rotation"])

    core --- record --- c0 --- c1 --- cdots --- clast
    core -. "in the AAD of every chunk" .-> body
    rotation -- "rewrites only" --> record

    classDef atrest fill:#ddf4ff,stroke:#0969da,color:#1f2328
    class core,record,c0,c1,clast atrest
```

- **Size.** The custody record is 66 bytes for a local KEK, absent for caller-held files, and up
  to 4 096 bytes for a KMS wrap. Each chunk adds 16 bytes of tag to its 64 KiB of plaintext.
- **What the nonce detects.** Every chunk's nonce carries its position and a final-chunk flag, so
  reordering, dropping or appending chunks fails to authenticate, and so does a body that ends
  early ([file-format.md § 4](file-format.md#4-chunks)).

## 5. Sealing, step by step

**The context is checked before any I/O, the header is written before any plaintext is read,
and then the body streams through, one segment behind the read.**

```mermaid
sequenceDiagram
    autonumber
    participant App as Your code
    participant V as vault.py
    participant C as context.py
    participant E as envelope.py
    participant K as Your KMS
    participant S as stream.py
    participant D as Destination

    App->>V: seal(src, dst, context=context)
    Note over V: reject src is dst before any I/O
    V->>C: canonicalize(context)
    C-->>V: canonical bytes, or UsageError before any I/O
    Note over V: draw DEK and salt — os.urandom, 32 B each
    V->>E: schedule(DEK, salt)
    E-->>V: body key, nonce prefix, commitment
    V->>E: context_tag(DEK, salt, context hash)
    E-->>V: context tag
    alt local KEK
        V->>E: wrap the DEK with the KEK, salt and custody digest of this core
    else external custody
        V->>K: wrap(DEK, custody AAD)
        V->>K: unwrap(key ID, payload, custody AAD), to prove that the record opens
    else caller-held
        Note over V: no custody record — the DEK goes back in the Receipt
    end
    V->>D: header core + custody record
    loop each 64 KiB segment, once the next one has been read
        V->>S: request the next block from iter_encrypt
        S-->>V: ciphertext + 16-byte tag
        V->>D: write_all for this block
    end
    V-->>App: Receipt(size, key_id, key if caller-held)
```

- **CLI output.** Before reading plaintext, `seal` reserves the named
  ciphertext and any `--key-out` file. In caller custody it uses the pull form: it reads the first
  byte, then writes, syncs and closes the key file, and only then sends the container.
  [Order of the two outputs](decisions.md#adr-0078-save-the-callers-key-before-the-container)
- **Memory.** At most two segments are in flight at any time, which is what keeps memory constant
  for a file of any size.
- **Reading ahead.** The writer must know whether a segment is the last before encrypting it, so
  it reads the next one first. An empty next segment makes the current one final
  ([ADR-0070](decisions.md#adr-0070-read-one-block-ahead)).
- **The pull form.** `vault.sealed(src, context=…)` emits the header on demand. Its receipt
  stays `None` until the reader reaches EOF successfully
  ([file-format.md § 6.1](file-format.md#61-sealing)). In caller custody `reader.key` gives the key
  with the first byte.

## 6. Unsealing: every check, in order

**Each failure is reported by the first check that can prove it: argument errors before a byte
is read, key errors before a chunk is decrypted, and truncation only where it is provable.**

```mermaid
flowchart TD
    start(["unseal · unsealed · unseal_bytes · unseal_to_path"])

    subgraph before["Before a byte is read"]
        args{"context and<br/>arguments valid?"}
    end

    subgraph fromheader["From the header, before any chunk"]
        magic{"magic<br/>matches?"}
        vers{"version known?"}
        suite{"suite known?"}
        wellformed{"header<br/>well formed?"}
        mode{"custody mode<br/>fits the vault?"}
        kid{"key_id<br/>available?"}
        keyok{"key recovery and<br/>commitment OK?"}
        ctxok{"context tag<br/>matches?"}
    end

    subgraph inbody["The body, chunk by chunk"]
        chunkok{"chunk authentic<br/>and canonical?"}
        more{"more<br/>chunks?"}
        cut{"cut<br/>provable?"}
    end

    UE["UsageError"]
    NAF["NotAnAegisFile"]
    UV["UnsupportedVersion"]
    MH["MalformedHeader"]
    UK["UnknownKek"]
    KM["KeyMismatch"]
    CM["ContextMismatch"]
    TF["TruncatedFile"]
    UF["UnsealFailed<br/>damaged or changed data"]
    ok(["complete, authentic plaintext"])

    start --> args
    args -- no --> UE
    args -- yes --> magic
    magic -- "empty or mismatch" --> NAF
    magic -- "matching prefix cut short" --> MH
    magic -- yes --> vers
    vers -- "unknown" --> UV
    vers -- "missing" --> MH
    vers -- yes --> suite
    suite -- "unknown" --> UV
    suite -- "missing" --> MH
    suite -- yes --> wellformed
    wellformed -- no --> MH
    wellformed -- yes --> mode
    mode -- "caller-held vs server custody" --> UE
    mode -- "local KEK vs KMS" --> UK
    mode -- "caller-held with caller key" --> keyok
    mode -- "matching local or external custody" --> kid
    kid -- no --> UK
    kid -- yes --> keyok
    keyok -- no --> KM
    keyok -- yes --> ctxok
    ctxok -- no --> CM
    ctxok -- yes --> chunkok
    chunkok -- yes --> more
    more -- yes --> chunkok
    more -- no --> ok
    chunkok -- no --> cut
    cut -- "body shorter than a tag, or<br/>0–15 B after authenticated non-final block" --> TF
    cut -- "no: inside a chunk" --> UF

    classDef err fill:#ffebe9,stroke:#cf222e,color:#1f2328
    class UE,NAF,UV,MH,UK,KM,CM,TF,UF err
```

- **Header boundary.** The reader validates the core before reading the record. It passes
  exactly `105 + custody_len` bytes to `Header.from_bytes` and keeps the body separate
  ([ADR-0042](decisions.md#adr-0042-parse-exactly-one-header)).
- **What `UnsealFailed` still means.** By the time the body is read, the key has passed the
  commitment check and the context has passed its own. So `UnsealFailed` itself means damaged or
  changed data — never a wrong key or a wrong context.
- **The order of checks.** It is what makes errors actionable: `UnknownKek` means "you are missing
  a key", not "your file is broken".
- **Seekable readers.** `unsealed()` over a seekable source runs the truncation check at open,
  on the final chunk, before returning any byte
  ([file-format.md § 6.3](file-format.md#63-random-access)).

## 7. Reading at an offset

**A seekable reader authenticates the final chunk before it returns anything, so it knows the
exact size and that nothing was cut; afterwards it decrypts only the chunks a read covers.**

```mermaid
sequenceDiagram
    participant App as Your code
    participant R as UnsealedReader
    participant Src as Seekable source

    App->>R: vault.unsealed(src, context=context)
    R->>Src: read the header
    Note over R: recover the DEK, check the commitment and the context tag
    R->>Src: seek to the final chunk and read it
    Note over R: authenticate it as final — the plaintext size is now proven
    R-->>App: reader, with reader.size set
    App->>R: seek(offset), then read(n)
    R->>Src: read only the chunks covering offset to offset + n
    Note over R: each chunk is authenticated at its own index
    R-->>App: authentic plaintext
```

- **Where this matters.** HTTP Range requests, media players and libraries that seek (`zipfile`,
  Pillow, PDF readers) work without decrypting the whole file.
- **Opening costs one chunk.** One extra chunk decryption buys the guarantee that a truncated file
  never yields a single byte.
- **A non-seekable source** — a socket, an S3 body — gets a forward-only reader instead, with the
  streaming trust boundary of [security.md § 6](security.md#6-the-streaming-trust-boundary).

## 8. Rotating a key

**In-place rotation rewrites one small record per file and never reads the body.
A journal makes an interrupted write recoverable.**

```mermaid
flowchart TD
    start(["vault.rotate(path)"])
    leftover{"journal left<br/>by a crash?"}
    recover["reconcile journal<br/>prefer verified disk record"]
    held{"caller-held?"}
    skip(["skipped_caller_held"])
    check["recover the DEK<br/>check the commitment"]
    untouched["file left untouched"]
    current{"already under<br/>the primary key?"}
    noop(["already_current<br/>no new write"])
    opens{"new record opens,<br/>under another key ID?"}
    step1["1 · journal the old record and sync it<br/>also sync the directory on POSIX"]
    step2["2 · write the new record<br/>at offset 105 · sync"]
    step3["3 · delete the journal<br/>and sync the directory on POSIX"]
    rotated(["rotated —<br/>core and body unchanged"])

    start --> header["validate core and read declared record"] --> leftover
    leftover -- yes --> recover
    recover -- "neither verifies or journal conflicts" --> stop(["fail and retain both files"])
    recover -- "resolved, or damaged and not applied" --> held
    leftover -- no --> held
    held -- yes --> skip
    held -- no --> check
    check -- "UnknownKek or KeyMismatch" --> untouched
    check -- ok --> current
    current -- yes --> noop
    current -- "no: wrap again" --> opens
    opens -- "UsageError, or an error of the source" --> untouched
    opens -- yes --> step1 --> step2 --> step3 --> rotated
```

- **Recovery.** Serialize writers per file. Resolving a valid journal sets
  `recovered=True`. A journal that a crash left incomplete is never applied. It is deleted once the
  record on disk opens, and the flag stays false. Any file under its name that a crash could not
  have left stays, and rotation fails.
  [ADR-0054](decisions.md#adr-0054-reconcile-interrupted-rotation-before-a-new-write)
- **Cost.** In-place rotation costs a few syncs per changed file.
- **Recursive CLI runs (M6).** The CLI visits regular files in name order,
  depth first. It leaves journals to the vault and reports skipped links,
  special files, non-Aegis files, caller or external custody, and each journal name that
  remains. Its summary
  covers the processed entries even after an early stop.
  [ADR-0066](decisions.md#adr-0066-traverse-rotation-trees-in-a-defined-order)
- **Object stores.** `vault.rewrap(src, dst)` emits a complete copy on every
  successful call. Only `rotated` changes the record. Both other outcomes copy
  every input byte unchanged. The body is never decrypted and `recovered` is
  always false. [ADR-0053](decisions.md#adr-0053-always-emit-a-complete-copy-on-successful-rewrap)
- **What rotation does not undo.** Copies made before rotation — backups, object versions — still
  open with the old key ([security.md § 5.2](security.md#52-what-rotation-does-and-does-not-do)).
