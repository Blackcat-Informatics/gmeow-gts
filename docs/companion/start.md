<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# GTS in 15 minutes

A museum sends a catalogue entry and its attachment. Two copies arrive, and only one
has a signature. You need to answer three questions. Did the content arrive? Did a
trusted key sign it? Is this the release the museum intended you to use?

Use the linked files from the [corpus](../../vectors/v2/README.md). Each JSON case names its binary
input relative to the case file. Read the input as bytes. The hexadecimal `read_result`
in the JSON is a separate, expected output. A hex viewer is enough for the first exercise.

## Minutes 0–3 · Find the end

Open the [125-byte file](../../vectors/v2/P7/read__minimal.bin) and its
[expected read](../../vectors/v2/P7/read__minimal.json). The first byte is `87`. It introduces a
CBOR array of seven fields. At decimal offset 11, `8b` begins the next array.
The following bytes `02 0e` identify a frame of type 14, a commit.

Look at byte 17. It is zero. The commit claims zero preceding ordinary frames.
The header still contributes a leaf to the range root. The last byte, `80`, encodes
an empty signature list. This file has a valid commit, an empty fold and no authenticated signer.

**Try the same inspection** on the [second file](../../vectors/v2/P1/frame-commit-minimal.bin).
Byte 17 is now `03`. There are no preceding frames to support that count. A decoder can read every field
and still reject the commitment. [Check the root and the reader findings](wire.md).

## Minutes 3–8 · Find the attachment

Open the [catalogue example](../../vectors/v2/P7/canonical__construction.json).
Its [1,725 bytes](../../vectors/v2/P7/canonical__construction.bin) encode the worked dataset
of [P7 §7.5](../v2/P7.md#75-the-canonical-construction-of-a-fold-of-three-lines-one-blob-and-one-binding).
For this exercise read `a`, `b`, `g`, `p` and `q` as names under `http://e/`.

| Where | What the example carries |
|---|---|
| Default graph | `a` has property `p` pointing to a blank node. That node has property `p` with string value `v`. |
| Named graph `g` | `a` has property `q` pointing to `b`. |
| Attachment | A pack contains a three-byte blob, hexadecimal `61 62 63`, media type `text/plain`. |
| Binding | The term `a` refers to the blob by its qualified name. |

Find the pack at offset 12, the dictionary at 152, the quad frame at 333 and the
binding frame at 442. Their order allows the binding to refer to a declared object.
Follow the binding and check the three decoded bytes against the blob name.
A table of the three RDF statements alone would lose this association.

## Minutes 8–12 · Check the signature

Compare the [signed case](../../vectors/v2/P7/read__authenticity__index-excluded.json)
with the catalogue example. Use the supplied test keys and trust settings only for this exercise.
The signed commit authenticates five ordinary frames including the commit. A closing
index follows it. Check the index independently before relying on its claims.

Both whole reads report the same content digest, beginning `0f3a76a6`.
The encoded files have different lengths. An archive can use the digest to group
equivalent content and keep both originals for their distinct evidence.

## Minutes 12–15 · Make a decision

A supplier sends a [third delivery](../../vectors/v2/P7/read__torn-tail.json).
It starts with the first example and ends with three extra bytes, `8b 02 0e`.
The old commit still verifies. The next frame is incomplete. Keep the original and
request the missing suffix against the same object version.

| Question | Decision |
|---|---|
| Can I display the signed example's three rows? | Yes, in the admitted view. Preserve graph names and the blank node relationship. |
| Can I accept an attachment on the strength of its media type? | No. Resolve its binding and check its length and digest. |
| Does the signed example prove it is today's catalogue? | No. Compare an independently admitted release or current head. |
| May I discard a torn suffix because a commit verifies? | No. A later update may have started. Preserve it for recovery. |

Next, choose a [reader milestone](../GTS-THIRD-PARTY-IMPLEMENTER-GUIDE.md),
[verify a historical release](snapshots.md) or [update an encrypted measurement](state.md).
