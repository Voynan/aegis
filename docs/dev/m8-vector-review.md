# M8 version 2 vector review

**The version 2 vectors are frozen since 2026-12-30.** The maintainer accepted them after the second round of AI
reviews, which read version 2 ([ADR-0086](../decisions.md#adr-0086-accept-and-freeze-the-version-2-vectors)). From then on, a change to
these bytes needs a new format version. There was no independent audit.

| Artifact | Value |
| --- | --- |
| [Reference JSON](../../tests/vectors/v2.json) | 5,052,274 bytes |
| SHA-256 of the JSON file | `c0397ab778a2570efde6f76ba9c3557b56ff0f260e82a4d5ca1b42004646efc6` |
| Contents | 21 valid containers, 60 rejections and one file of 300 chunks |
| Provenance | [Standalone generator](../../tests/vectors/generate_v2.py), run once by hand |
| Consumer | [Known-answer tests for the checkout and the wheel](../../tests/unit/test_frozen_vectors.py) |

To verify the file in a checkout, run `git show HEAD:tests/vectors/v2.json | shasum -a 256` and compare the output
with the digest above.

## What the reviewers read

The three models read the candidate at commit `3516b64`, with SHA-256
`655f4bb90c88200aa8c5d63ca900a28a4c19fd5e238efbba3f5bff942839a218`. The frozen file compares with it like this:

| Part | At the review | Frozen | Difference |
| --- | ---: | ---: | --- |
| Valid containers | 18 | 21 | **Three added.** The other 18 are equal in every field |
| Rejections | 35 | 60 | **25 added.** The first 35 are equal in every field |
| File of 300 chunks | 1 | 1 | None |
| Rule of the external fixture | — | — | The token is repeated and cut at `payload_len`. It gives the same 32 bytes in the reviewed cases |
| `generated` and `note` | — | — | The date, and `FROZEN` instead of `CANDIDATE` |

The second review asked for the three cases: `external/capacity-1`, `external/capacity-4078` and
`caller-held/context-limits`. They cover the smallest and the largest external record and the limits of the context
values. No reviewer read them, but the decoders of all three open them.

**The 25 rejections come from a check just before the freeze.** One Claude agent wrote a decoder from the format text and
broke it one rule at a time. Several broken decoders passed every vector. For example, nothing noticed one that called each
damaged final chunk a cut file, or one without the limit of 4,096 bytes. Now each row of the
[reading steps](../file-format.md#62-unsealing) that a file can show has a rejection.

| Broken decoders | Count |
| --- | ---: |
| Noticed by the valid containers or the first 35 rejections | 19 |
| Noticed only by the 25 new rejections | 24 |
| Not noticed: a counter that wraps at 65,536 chunks, which needs a file of 4 GiB | 1 |

Each new rejection stops at least one of the 44.

## Independent decoders

Four programs read the frozen file. Each one was written from the [format text](../file-format.md) and imports no Aegis
code. They follow the two rules of the new cases: the token above, and the decimal strings for the limits of an integer.
A fifth decoder, by the agent that checked the freeze, agrees with the whole file too.

| Decoder | Valid containers | File of 300 chunks | Rejections |
| --- | --- | --- | --- |
| Node.js 26.7.0, by Claude | 21 written and opened | written and opened | 60 |
| Python, by Claude in the second round | 21 opened | opened | 60 |
| Python, by GPT 6.3 Astra in the second round | 21 opened | opened | 60 |
| Python, by Grok 4.7 in the second round | 21 written and opened | opened | 56, and 60 after a correction |

**The new rejections found a mistake in a real decoder.** The one by Grok does not compare the kind of the file with a
caller-held vault, so it gives another error for four of them. The [table of the format](../file-format.md#62-unsealing)
is clear about them. With that table, the decoder agrees with all 60. The decoders are not in Git.

## Byte offsets

Offsets start at zero, and both ends are included. In every valid container, bytes 0–3 are `41 45 47 00`, byte 4 is `02`, byte 5
is `01`, and byte 6 is the custody mode.

| Bytes | Field | Compare with |
| --- | --- | --- |
| 7–38 | salt | `salt_hex` |
| 39–70 | commitment | `commitment_hex` |
| 71–102 | context tag | `context_tag_hex` |
| 103–104 | length of the custody record, big-endian | the table below |

| Mode | Byte 6 | Bytes 103–104 | Custody record | First body byte |
| --- | --- | --- | --- | ---: |
| Caller-held | `00` | `00 00` | Empty | 105 |
| Local KEK | `01` | `00 42` | KEK ID at 105–120, `00 30` at 121–122, wrapped DEK at 123–170 | 171 |
| External, capacity 40 | `02` | `00 3a` | Source ID at 105–120, `00 20` at 121–122, token at 123–154, eight zero bytes at 155–162 | 163 |
| External, capacity 1 | `02` | `00 13` | Source ID at 105–120, `00 01` at 121–122, token at 123 | 124 |
| External, capacity 4078 | `02` | `10 00` | Source ID at 105–120, `0f ee` at 121–122, token at 123–4200 | 4201 |

## Checks

- The digest of `v1.json` is still `d3d0c116cdda7f3c6f65f73c517de42ed607285b7a1c6cabb09ac5c6608edde4`.
- The generator refuses to write over the file. A test compares its output with the file.
- Aegis gives the exact error for each of the 60 rejections, from a pipe and from a seekable source.
- The tests failed before the file and before the new rejections existed.
- The tests also pass against an installed wheel, with the command of `release.yml`.
