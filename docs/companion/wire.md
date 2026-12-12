<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# A complete file, byte by byte

Use [the valid input](../../vectors/v2/P7/read__minimal.bin) and [its expected output](../../vectors/v2/P7/read__minimal.json)
with [P1](../v2/P1.md), [P2](../v2/P2.md), [P5 §1](../v2/P5.md) and [P7 §7.1](../v2/P7.md).
Offsets below are decimal, ranges include both ends and byte values are hexadecimal.

## Walk the input

| Bytes | Encoding | Meaning |
|---|---|---|
| 0–4 | `87 01 02 01 01` | Seven fields. Header item, generation 2, registry 1, hash algorithm 1. |
| 5–10 | `81 01 81 01 81 01` | Profile, canonical form and lineage are each absent. |
| 11–15 | `8b 02 0e f4 f4` | Eleven fields. Frame item, commit, noncritical, ordinary. |
| 16–19 | `82 00 58 20` | Content pair. Count zero, then a byte string of length 32. |
| 20–51 | `e4 c1 … 07 cb` | Claimed range root. |
| 52 | `00` | Decoded length zero. |
| 53–86 | `58 20 35 09 … 92 51` | Length and digest of the empty payload. |
| 87–89 | `81 01 40` | Plain storage followed by an empty byte string. |
| 90–123 | `58 20 2c c2 … b3 72` | Length and frame identifier. |
| 124 | `80` | Zero signature records. End of input. |

Notice the three distinct empty values. An absent option uses `81 01`, an empty
byte string uses `40` and an empty list uses `80`. Replacing one with another
changes the typed value even though all three can look empty in a debugger.

## Reproduce the hashes

Use BLAKE3 in derive-key mode, 32 bytes of output. For each row take the exact
ASCII context in the table as the context argument. Concatenate the message
pieces as **bytes**. A range refers to the original file. Use binary digests for
`H` and `L`. The `58 20` in these recipes is a CBOR byte-string head.

| Name | Context | Message | Length |
|---|---|---|---|
| H | `gts2 header` | bytes 0–10 | 11 |
| L | `gts2 range leaf` | `81 58 20` then H | 35 |
| R | `gts2 range root` | `82 01 81 58 20` then L | 37 |
| D | `gts2 payload` | zero bytes | 0 |
| I | `gts2 frame` | `87 58 20` then H then bytes 13–86 | 109 |

```text
H  e9dc54662899695160ab279ede7b16ce9807b2d696e097645943288916e3fedc
L  a3ed3c8a263a4f809ad02046c43cc7fdaa83e0affbbc70379b49ad46d496b6d3
R  e4c1415344cb33c63bca4b8ec9ddbec64bea5347a0756daa667e336bf43b07cb
D  3509b2354ccb23077193aa8d11f579a6d31f8490068cb9663d801d4492379251
I  2cc2681cf869201d8812b31323d1f724afbb9f389aa1c5f53c9266e65134b372
```

Compare R, D and I with bytes 20–51, 55–86 and 92–123. H is the predecessor
for this first frame. The count in the root message is **one leaf**. The count
in the commit is **zero prior ordinary frames**. The complete segment has **one
committed frame**. These three counters answer different questions.

## Compare the result

The result starts `87 02 01 80`. Its first fields declare both generations,
registry 1 and no profile checks. Use the recorded eleven capacity fields exactly.
The expected report occupies 256 bytes. Check offset 11, length 114 and position
1 before comparing the final content digest. The empty fold has digest
`bf4b40a613c1cc97ababeccefc1c1c810dde52818d8928603f2180376f06fb5e`.
It differs from D, which describes only the payload.

The [framing exercise](../../vectors/v2/P1/frame-commit-minimal.json) uses the same lengths
and a count of three. It carries a root of consecutive octets from `00` to `1f`.
Its reader declaration also differs. Look for findings 15, 16 and 17 in its own
record. They identify a count mismatch, root mismatch and uncommitted tail.
The [torn case](../../vectors/v2/P7/read__torn-tail.json) instead adds three bytes
after the valid prefix. Its 273-byte result reports the interruption at offset 125.
Keep the expected record paired with the exact input and declaration.
