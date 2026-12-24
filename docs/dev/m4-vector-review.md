# M4 v1 vector review

**Validation closed on 2026-12-19.** Kaio Vinícios, the maintainer and sole human
reviewer, accepted the v1 reference and authorized recording it in Git. He reported
three AI reviews using **Grok 4.7**, **GPT Astra 6.3** and **Opus 5.5**. Each used
subagents and the highest effort available in its respective harness. The model
identifiers and execution settings are recorded as supplied by the maintainer.
[ADR-0052](../decisions.md#adr-0052-accept-the-m4-vector-review)

| Artifact | Value |
| --- | --- |
| [Reference JSON](../../tests/vectors/v1.json) | 4,616,360 bytes |
| Original review-branch commit containing the JSON | `7eed2ec41169f82ee27d36f04609a118560159b2` |
| SHA-256 of the JSON file | `d3d0c116cdda7f3c6f65f73c517de42ed607285b7a1c6cabb09ac5c6608edde4` |
| Contents | 18 valid containers and 26 rejection cases |
| Provenance | [Standalone manual generator](../../tests/vectors/generate.py) |
| Consumer | [Known-answer tests for the checkout and wheel](../../tests/unit/test_frozen_vectors.py) |

To verify the reference in a checkout containing M4, run `git show HEAD:tests/vectors/v1.json | shasum -a 256`
and compare the output with the digest above.

## Byte offsets

Offsets below are zero-based and endpoints are inclusive. For each positive case, decode
`expected_container_hex`. Bytes 0–3 are `41 45 47 00`, 4 and 5 are each `01`, and
6 is the custody mode. Compare bytes 7–38 with `salt_hex` and 39–70 with
`commitment_hex`. Read bytes 71–72 as the big-endian record length. Independently check
the three derived fields against the case's DEK and salt using [format § 3.2](../file-format.md#32-per-file-key-schedule-and-commitment).

| Mode | Byte 6 | Bytes 71–72 | Custody record | First body byte |
| --- | --- | --- | --- | ---: |
| Caller-held | `00` | `00 00` | Empty | 73 |
| Local KEK | `01` | `00 42` | KEK ID at 73–88, `00 30` at 89–90, wrapped DEK at 91–138 | 139 |
| External fixture | `02` | `00 3a` | Source ID at 73–88, `00 20` at 89–90, token at 91–122, eight zero bytes at 123–130 | 131 |

For local custody check the wrap with the supplied KEK and the core digest. The external
case uses a public lookup fixture with a 40-byte capacity. Its token convention is in the
JSON. In the typed context, U+FF5E sorts before U+1F600. [Record and context definitions](../file-format.md)

| Plaintext bytes | Chunk plaintext lengths, in order | Body bytes including tags |
| ---: | --- | ---: |
| 0 | 0 | 16 |
| 1 | 1 | 17 |
| 65,535 | 65,535 | 65,551 |
| 65,536 | 65,536 | 65,552 |
| 65,537 | 65,536 + 1 | 65,569 |
| 131,072 | 65,536 + 65,536 | 131,104 |

Check the final flag at the last listed chunk, including exact multiples. For each
negative vector, use the named positive case's inputs and the explicit caller key override
where present. Compare its expected exception with the [rejection table](../tests.md#3-layer-1--frozen-vectors-kat).
The A3 cases distinguish a proven missing final chunk from extra bytes after a full final
chunk. [EOF decision](../decisions.md#adr-0050-classify-a-short-tail-after-checking-the-preceding-block)

## Verification evidence

- GitHub Actions passed all 17 jobs on PR #28 at `0bf11c5`, including the 12
  Linux, macOS and Windows cells on Python 3.11–3.14, dependency-floor tests,
  coverage, the frozen-vector guard and `ci-ok`. [Hosted CI run](https://github.com/Voynan/aegis/actions/runs/50544984827)

- A read-only comparison using Node.js 26.7.0 and OpenSSL 3.6.4 reproduced all
  985,485 container bytes across 18 cases and 24 chunks from the published inputs.
  It used the built-in HKDF and AES-GCM functions, with its own UTF-8 context encoder,
  header, custody record and chunk framing. It checked all three derived fields per
  case, each record and encrypted chunk at its specified offset, and the ending offset.
  It imported neither Aegis nor the Python vector generator.
- With Git's `core.autocrlf=true`, the inventory test originally accepted a
  4,617,040-byte checkout. Checking the raw SHA-256 made that checkout fail.
  Pinning LF for vector JSON in [Git attributes](../../.gitattributes) made the same
  check pass at 4,616,360 bytes with the digest above.
- All 837 tests passed locally on macOS on each of CPython 3.11, 3.12, 3.13 and 3.14.
  The 3.14 coverage gates passed for all ten modules. Ruff, strict mypy and the offline
  release-workflow check passed. The trace matrix covered 73/73 criteria.
- All 107 vector tests passed against the isolated, installed wheel built from the sdist.
  The sdist included the exact JSON, generator and test consumer. An additional offset
  check decoded the fields and verified the body length of each of the 18 containers.
- In disposable copies, changing a derived value, a plaintext expectation and the
  rejection inventory caused the corresponding tests to fail. The generator refused
  an existing reference. The CI guard accepted additions and rejected modifications,
  deletions and renames in disposable Git trees.

## Implementation review

These answers cover the M4 diff and the six questions in the
[contributing guide](../contributing.md#7-reviewing).

| Question | Evidence for this candidate |
| --- | --- |
| Nonces and concurrent calls | The M4 reader change decrypts a preceding block on a short tail. The writer derives the per-file prefix from the DEK and salt and owns its chunk counter within each call. The 24 reference chunks matched at their specified index and final flag. |
| Data keys and commitment | Public sealing draws the DEK and salt in `Vault._start_seal`. On open, `Vault._open_body` checks the recovered key against the commitment before constructing either reader. Fixed keys enter through the private test seam. |
| On-disk fields | Each chunk authenticates the immutable core. The parser checks record sizes and zero padding. Local custody authenticates the wrap using the core digest and KEK ID. External custody delegates identification of the wrapping key and validation of the opaque payload to the provider. |
| Truncation, reordering and transplanting | The A3 tests distinguish a short tail following an authenticated non-final block from one after a final or invalid block. The stream suite covers reordered blocks, and the envelope suite covers a local wrap presented with another core. |
| Key material in strings | The reader change adds no rendering or logging. The public secret-hygiene test checks logs, object representations and errors. The keys written as hex in the vectors are public test inputs. |
| Failure and success paths | Both public reader paths opened the 18 valid cases and returned the exact documented exception for each of the 26 rejection cases. The deterministic writer reproduced the 18 containers. |

The [closure record](milestone-validation.md#closure-on-2026-12-24) documents
the formal close of M4 after M2 and M3.
