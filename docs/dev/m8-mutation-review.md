# M8 mutation review

On 2026-12-26 we measured the four [configured modules](../../pyproject.toml)
in disposable checkouts of the working files. The library and the frozen vectors
match commit `ac8e65d8be8f82c17e6fd2fde2092880794664d5`. The following Git blob
IDs identify the local inputs that differ from that commit.

| Input | Git blob |
| --- | --- |
| `pyproject.toml` | `2aeb9e145db9e08b4d61308a13eb10a7c0cf5ef8` |
| [Context tests](../../tests/unit/test_context.py) | `185bb05bf0463891cd568d909576e3a6dd4a309e` |
| [Stream tests](../../tests/unit/test_stream.py) | `64a75c4638e7df2dac880c06b25dc2471d9e1054` |

The first four-module run killed 754 of 803 mutations, with 47 survivors and
two timeouts. Each row below identifies an initially outstanding change by
function and suffix. For example, `x__length` 17 in `context.py` stands for
`aegis.context.x__length__mutmut_17`. We replayed each changed behaviour in
isolation and checked the failing test against the unchanged source.
All 468 selected cases passed with the final assertions. The intermediate
run still had one EOF timeout, resolved by the bounded source below.
“Explained” means the mutation survived and preserves the documented behaviour.

## context.py

[US-006](../stories/US-006-canonical-context.md) covers encoded byte lengths,
types and key order. The [unit tests](../../tests/unit/test_context.py) and
[independent decoder](../../tests/property/test_context.py) check literal bytes
and recovery of the original mapping.

| Function | Suffixes | Disposition |
| --- | --- | --- |
| `x_canonicalize` | 33, 36, 37 | Killed. `test_canonical_length_overflow[key-a]` simulates the first out-of-range encoded key length. A missing or altered `key` field fails the structured error assertion. |
| `x_canonicalize` | 42, 45, 46 | Killed. The `[value-bc]` case checks the corresponding `value` field and `length` reason without allocating 4 GiB. |
| `x__length` | 17 | Explained. `int.to_bytes` defaults to big-endian on Python 3.11 and later. `test_length` checks the four bytes. |
| `x__encode_value` | 45 | Explained. The signed eight-byte conversion retains the same byte order. See `test_literal_encoding`. |
| `x__utf8` | 3 | Explained. `UTF-8` and `utf-8` name the same codec. Literal encodings include multibyte strings. |
| `x_canonicalize` | 27 | Explained. Valid mappings have unique string keys. Their UTF-8 bytes are distinct, so tuple sorting never compares the tag or value. See `test_utf8_key_order`. |

## format.py

The [header tests](../../tests/unit/test_format.py) check exact lengths and
serialization under [US-005](../stories/US-005-exact-headers.md).

| Function | Suffixes | Disposition |
| --- | --- | --- |
| `x__check_size` | 7 | Explained. The outer inequality excludes equality before short versus excess is selected. See `test_core_length` and `test_header_boundary`. |
| `xǁCoreǁto_bytes` / `xǁCoreǁfrom_bytes` | 9 / 22 | Explained. Omitting the byte order still writes and reads the two-byte custody length as big-endian on every supported interpreter. See `test_core_bytes`. |
| `xǁHeaderǁto_bytes` / `xǁHeaderǁfrom_bytes` | 31 / 21 | Explained. The same defaults preserve the payload length in both directions. See `test_exact_header` and the [frozen vectors](../../tests/unit/test_frozen_vectors.py). |

## envelope.py

`xǁFileKeysǁ__repr__` 1, 2 and 3 are explained. They wrap the redaction
label in extra letters or change its case. All three return a constant
without the key material. [US-007.AC1](../stories/US-007-local-envelope.md)
requires redaction. [`test_schedule_rendering`](../../tests/unit/test_envelope.py)
checks both renderings for the secret values in hex and bytes form.
The precise spelling of a private label is outside that contract.

## stream.py

[US-008](../stories/US-008-authenticated-stream.md) covers blocking I/O,
counter limits and canonical framing. The [unit cases](../../tests/unit/test_stream.py)
check the following differences. [Boundary round trips](../../tests/property/test_stream.py)
and [overhead checks](../../tests/invariants/test_stream_io.py) cover empty,
partial, exact and multi-segment inputs.

| Function | Suffixes | Disposition |
| --- | --- | --- |
| `x_read_exactly` | 10, 11, 14–17 | Killed. `test_stream_rejects_invalid_read[None]` requires `src` and `invalid_read`. |
| `x_read_exactly` | 18 | Killed. Inverting the EOF check caused a timeout even on serial retry. A bounded source now fails on the second EOF read in `test_stream_read_exactly`, `test_encrypt_framing[0]` and `test_decrypt_ending[bare]`. |
| `x_write_all` | 7, 12, 13 | Killed. `test_stream_rejects_text_sink` checks `invalid_write` after a text sink raises `TypeError`. |
| `x_write_all` | 29, 30, 33–36 | Killed. `test_stream_rejects_invalid_write[0]` checks `dst` and `invalid_write` when a nonempty write makes no progress. |
| `x_write_all` | 28 | Explained. A count equal to the buffer length has already returned before this comparison. `test_stream_write_all` exercises partial and final writes. |
| `x__nonce` | 6 | Explained. The four-byte index keeps the big-endian default. See `test_indexed_chunk_literal` and `test_encrypt_framing`. |
| `x_encrypt_chunk` | 9, 10, 13–16 | Killed. `test_chunk_counter_rejection[-1-2]` requires `size` and `chunk_limit`. |
| `x_iter_encrypt` | 28 | Killed after an initial timeout. `test_encrypt_framing[0]` requests one more item after the expected final chunk and requires `StopIteration`. |
| `x_iter_encrypt` | 29, 30, 33–36 | Killed. `test_encrypt_framing_limit` requires `size` and `chunk_limit` when one byte exceeds the reduced limit. |

### Earlier results

[M2](v1-todo.md#m2--envelopepy-and-streampy) measured two modules and reported
310 killed, 37 survivors and three timeouts out of 350. The three rendering
changes and the index byte order still survive for the reasons above.
The six read diagnostics, three text sink diagnostics and twelve counter
diagnostics now fail assertions. After [the boolean count correction](m2-implementation-review.md),
the two write checks changed. The old `x_write_all` 20, 21, 24–27 and 31,
32, 35–38 correspond to the type and progress diagnostics now covered by
`test_stream_rejects_invalid_write`. The former `x__read_block` 17 timeout
was killed in the first M8 run. The other two timeouts are identified above.
Totals below come from a fresh run with all four modules.

## Accounting before the read-ahead change

On macOS arm64, CPython 3.11.17 and mutmut 3.8.1, copy `src/`, `tests/`,
`pyproject.toml`, `uv.lock`, `README.md`, `LICENSE` and `SECURITY.md` into a
new empty directory. In that directory run the following commands.

```sh
uv sync --python 3.11 --locked --all-extras
uv run mutmut run
uv run mutmut results --all true > results.txt
awk -F ': ' '{print $2}' results.txt | sort | uniq -c
```

The clean suite and forced failure check both completed. The 803 distinct IDs
match the run summary. There were no skipped, uncovered, timed-out or
unclassified results. The 14 explanations above apply to the supported Python
versions and the current contracts.

| Module | Killed | Explained survivors | Total |
| --- | ---: | ---: | ---: |
| `context.py` | 185 | 4 | 189 |
| `format.py` | 261 | 5 | 266 |
| `envelope.py` | 99 | 3 | 102 |
| `stream.py` | 244 | 2 | 246 |
| **All** | **789** | **14** | **803** |

## Accounting after the read-ahead change

[ADR-0070](../decisions.md#adr-0070-read-one-block-ahead) changed `stream.py` on
2026-12-26. We repeated the commands above in a new directory on macOS arm64
with CPython 3.11.17 and mutmut 3.10.0. The selection now includes the
[final-flag suite](../../tests/adversarial/test_final_flag.py).

| Input | Git blob |
| --- | --- |
| [`stream.py`](../../src/aegis/stream.py) | `7be5907e50d4ea3f31f4a026caeb905d8adeeebd` |
| [Final-flag suite](../../tests/adversarial/test_final_flag.py) | `a46d63c118e57efe671f78062923f2188bf43052` |
| [Stream tests](../../tests/unit/test_stream.py) | `0dec229e5218a1d5a9fba4bb915eb4b1c14947bf` |
| `pyproject.toml` | `a21d035ee5c27201935961e5b3cc2d4043995d4f` |

| Module | Killed | Explained survivors | Total |
| --- | ---: | ---: | ---: |
| `context.py` | 185 | 4 | 189 |
| `format.py` | 261 | 5 | 266 |
| `envelope.py` | 99 | 3 | 102 |
| `stream.py` | 251 | 2 | 253 |
| **All** | **796** | **14** | **810** |

The survivors are the 14 explained above, with the same IDs. In `stream.py`
they are `x_write_all` 28 and `x__nonce` 6. Every mutant of the new
`x__read_ahead` and `x_body_cipher` and of both iterators was killed, so none
that changes the final flag, the look-ahead or the retry survives.

A first run left one timeout, `x_iter_encrypt` 33. It inverts the stop
condition, so the writer never ends on empty input, and the new suite collected
its output without a limit. The suite now stops at five chunks and the mutant
fails an assertion.

## Accounting after the cheaper blocks

[ADR-0072](../decisions.md#adr-0072-make-each-block-cheaper-without-moving-a-check)
changed the helpers of `stream.py` on 2026-12-27. We repeated the commands with
CPython 3.11.17 and mutmut 3.10.0.

| Input | Git blob |
| --- | --- |
| [`stream.py`](../../src/aegis/stream.py) | `c39f024e336721d68b75f230cd7aa05e856b86fa` |
| [Final-flag suite](../../tests/adversarial/test_final_flag.py) | `a46d63c118e57efe671f78062923f2188bf43052` |
| [Stream tests](../../tests/unit/test_stream.py) | `8109e93865836c2ba56985e17c90b862ebd01069` |
| [Shared fixtures](../../tests/conftest.py) | `d3c1e8fa34272ea52f2210de681d5f9aefb070b5` |
| `pyproject.toml` | `a21d035ee5c27201935961e5b3cc2d4043995d4f` |

| Module | Killed | Explained survivors | Total |
| --- | ---: | ---: | ---: |
| `context.py` | 185 | 4 | 189 |
| `format.py` | 261 | 5 | 266 |
| `envelope.py` | 99 | 3 | 102 |
| `stream.py` | 254 | 2 | 256 |
| **All** | **799** | **14** | **813** |

The survivors are the same 14 changes. In `stream.py` they are now
`x_write_all` 27, which was 28, and `x__nonce` 6.

Earlier runs found a gap and three timeouts. The mutant `x_decrypt_chunk` 5 let the
reader accept the chunk at the limit. The test used an invalid tag, which raises
the same `UnsealFailed`, so it could not tell the two apart. The new
`test_authentic_chunk_beyond_the_limit_is_rejected` uses a valid chunk. The
timeout of `x_read_exactly` 12 came from a source that repeated an oversized read
for ever, and that source is now bounded. `x_write_all` 36 wrote for ever to the
shared partial sink, which now fails after 100,000 writes. `x_read_exactly` 26 reads
for ever at the end of the input. It also fails assertions in the stream tests, and
in the final run one of them came first.

## Accounting after format version 2

[ADR-0074](../decisions.md#adr-0074-bind-each-file-to-its-context-in-the-header) added the
context tag to `format.py` and `envelope.py`. We repeated the commands on 2026-12-29 with
CPython 3.11.17 and mutmut 3.10.0. `stream.py` did not change.

| Input | Git blob |
| --- | --- |
| [`format.py`](../../src/aegis/format.py) | `3de2cd0d290a2da433112cfeea2b1cf2871db84b` |
| [`envelope.py`](../../src/aegis/envelope.py) | `32c1e29d1cd8c6bc1344f1eebaab908da52a5708` |
| [`context.py`](../../src/aegis/context.py) | `60661bbd4e4116bbb39971d1b4c7c06182fbdb54` |
| [Header tests](../../tests/unit/test_format.py) | `74daf74410300c012a05b9498151fc0c9142a204` |
| [Envelope tests](../../tests/unit/test_envelope.py) | `d4437aa3fbe599d9cc5ec5508ab40cc7bef86fab` |
| [Vector tests](../../tests/unit/test_frozen_vectors.py) | `36ffdf16208aea4ba93c3fc795db67754ce5481f` |

| Module | Killed | Explained survivors | Total |
| --- | ---: | ---: | ---: |
| `context.py` | 185 | 4 | 189 |
| `format.py` | 274 | 5 | 279 |
| `envelope.py` | 114 | 3 | 117 |
| `stream.py` | 254 | 2 | 256 |
| **All** | **827** | **14** | **841** |

The survivors are the same 14 changes. Two have new numbers in `format.py`:
`xǁCoreǁto_bytes` 10, which was 9, and `xǁCoreǁfrom_bytes` 24, which was 22. Every
mutant of the tag, its comparison and its place in the core was killed.

An earlier run of the same code left `x_read_exactly` 26, described above, as a timeout. It
reads for ever at the end of the input, and in that run no assertion failed before the time
limit.

## Accounting after the redacted keys

[ADR-0075](../decisions.md#adr-0075-redact-keys-in-every-frame) added the key type to
`envelope.py`. We repeated the commands on 2026-12-29 with CPython 3.11.17 and mutmut 3.10.0.
The other three modules did not change.

| Input | Git blob |
| --- | --- |
| [`envelope.py`](../../src/aegis/envelope.py) | `f203e9eb29bad36442b87092fa204ea3c626ba3b` |
| [Envelope tests](../../tests/unit/test_envelope.py) | `81534d031a5a02453f468e18c26bb020b178753e` |

Tests killed 836 of 851 mutants. One new mutant survived that run: it changed the text of a
rendered key. The assertion now pins the exact text. A second run killed 837, and the 14
survivors are the ones explained above.

## Accounting after the opaque keys

[ADR-0080](../decisions.md#adr-0080-keep-keys-in-objects-that-hold-no-readable-bytes) replaced the key
type in `envelope.py` and changed two lines of `stream.py`. We repeated the commands for these two
modules on 2026-12-30 with CPython 3.11.17 and mutmut 3.10.0. The other two did not change.

| Input | Git blob |
| --- | --- |
| [`envelope.py`](../../src/aegis/envelope.py) | `236950c48287f522e78543ba03e8019913e3a557` |
| [`stream.py`](../../src/aegis/stream.py) | `b4a29adf3c5a5d5fbf88670032ba283d21a1a5f2` |
| [Envelope tests](../../tests/unit/test_envelope.py) | `cb41fd5e3bb68487041fa7814a7226b095005e59` |
| [Vector tests](../../tests/unit/test_frozen_vectors.py) | `83e9c34dd5d898da7c780377cf8220aaf4a78d85` |

| Module | Killed | Explained survivors | Total |
| --- | ---: | ---: | ---: |
| `context.py` | 185 | 4 | 189 |
| `format.py` | 274 | 5 | 279 |
| `envelope.py` | 139 | 0 | 139 |
| `stream.py` | 254 | 2 | 256 |
| **All** | **852** | **11** | **863** |

The three former survivors of `envelope.py` changed the text of a `repr()` that no longer exists.
The key type hides itself, so the tuple of derived keys needs no method of its own. The two
survivors of `stream.py` are the ones explained above, now `x_write_all` 27 and `x__nonce` 7.

## Accounting of five more modules

The second review found 23 changes that broke a documented rule and that no test caught. Most were outside
the four modules of the format, so the [selection](../../pyproject.toml) now also has `vault.py`, `keys.py`,
`readers.py`, `rotate.py` and `disk.py`. We ran it on 2026-12-30 with CPython 3.11.17 and mutmut 3.10.0 on
macOS.

| Input | Git blob |
| --- | --- |
| [`vault.py`](../../src/aegis/vault.py) | `588648b45cb8dcb76eb7ef75e06b49b052b25572` |
| [`keys.py`](../../src/aegis/keys.py) | `3813d772b9af0bb0b1a727e8549870918c008cd3` |
| [`readers.py`](../../src/aegis/readers.py) | `4cb5ad08b0f33578c0242a5d15f3335360608bbf` |
| [`rotate.py`](../../src/aegis/rotate.py) | `8b0827575d64b6f8fc92e1e9e5ba0cb40246f070` |
| [`disk.py`](../../src/aegis/disk.py) | `d48118a55af43589b7f1609b2c1d6ca97589d027` |
| [`test_error_reasons.py`](../../tests/unit/test_error_reasons.py) | `8f4cb8e6a113f8565562c61dc8cce7cf2fa839af` |
| [`test_path_output.py`](../../tests/invariants/test_path_output.py) | `79368e0efea376ba868d217a81e2c37de885fe6e` |
| [`test_rotate.py`](../../tests/unit/test_rotate.py) | `a91f0b31b5241024c3ba609589f271e7448f2969` |
| [`test_rotation_recovery.py`](../../tests/unit/test_rotation_recovery.py) | `3562465ff6b7fa9bc51dabff062a21f942b7d6c4` |

| Module | Killed | Timeout | Explained survivors | Total |
| --- | ---: | ---: | ---: | ---: |
| `vault.py` | 625 | 0 | 20 | 645 |
| `keys.py` | 238 | 0 | 11 | 249 |
| `readers.py` | 199 | 9 | 33 | 241 |
| `rotate.py` | 330 | 0 | 26 | 356 |
| `disk.py` | 34 | 0 | 0 | 34 |
| **All** | **1,426** | **9** | **90** | **1,525** |

A timeout is a change that makes a reader return data for ever, so the test does not end. We applied each
change that mutmut could not classify by hand, next to an unchanged copy, and counted it by that result.

The first run left differences that a caller can see. Each one has a test now: the `field` and `reason` of
a refusal, the keys that `UnknownKek` names, the size in a receipt, a provider that lacks an attribute or
returns its own bytes type, a source with only `read()`, a temporary file that is gone when opening fails,
and a destination folder that does not exist.

These are the survivors, by reason:

| Reason | Where |
| --- | --- |
| The text of an error. The class and the reason are the contract, and the text may change ([ADR-0079](../decisions.md#adr-0079-settle-the-public-contract-of-10)). | `readers.py`: `chunks`, `readinto`, `_fill`, `seek`, `tell`. `rotate.py`: `_write_record`, `_commit` |
| A guard that no public call reaches. The caller's own key is refused earlier. | `vault.py`: `_wrap_record`. `rotate.py`: `replacement` |
| `typing.cast` returns its second argument, whatever the first one is. | `vault.py`: `_binary`, `seal`. `keys.py`: `_only_source`. `readers.py`: `_refill`. `rotate.py`: `in_place` |
| A larger limit on a read or on a provider's answer. The next line still refuses every length but the exact one. | `vault.py`: `_provider_bytes`, `_provider_id`, `_recover`, `_wrap_record`. `keys.py`: `_file_key`, `read_key`. `rotate.py`: `_load_journal`. `readers.py`: `_authenticate_end` |
| The same value written another way: `None` for `False`, `ASCII` for `ascii`, the default byte order, or a copy of the same bytes. | all but `disk.py` |
| A value that nothing reads again: the first item of `chunks`, a block after `close`, the name that replaces a key. | `readers.py`, `keys.py` |
| `realpath` without `strict`. Opening the file then fails with the same error. | `vault.py`: `rotate` |
| `O_BINARY` exists only on Windows, and this run was on macOS. | `rotate.py`: `_commit` |

## Accounting after the single extraction

[ADR-0092](../decisions.md#adr-0092-extract-once-per-file) changed the key schedule in `envelope.py` and its callers in
`vault.py` and `rotate.py`. We ran mutmut on these three modules on 2026-12-31 with CPython 3.14.8 and mutmut 3.10.0 on
macOS.

| Input | Git blob |
| --- | --- |
| [`envelope.py`](../../src/aegis/envelope.py) | `a05e122a6994e2a89b4434125712838c175d841d` |
| [`vault.py`](../../src/aegis/vault.py) | `79befa8e18da48240303d4305a2162967cbc0e53` |
| [`rotate.py`](../../src/aegis/rotate.py) | `8e787fa95cbe730d5c64caf563aad15fa5e96e91` |

| Module | Killed | Explained survivors | Total |
| --- | ---: | ---: | ---: |
| `envelope.py` | 167 | 0 | 167 |
| `vault.py` | 615 | 20 | 635 |
| `rotate.py` | 329 | 27 | 356 |

Every mutant of the functions that changed was killed: the whole of `envelope.py`, and `_seal_parts`, `_open_body` and
`verify`. The survivors are in other functions, for the reasons in the table above. Mutmut could not classify eight mutants while the
machine was busy. Run again alone, seven were killed and one was a survivor that the table explains.
