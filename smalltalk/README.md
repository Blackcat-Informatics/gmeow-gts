<!--
SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# GTS - Smalltalk/Pharo engine

The [GTS v2 specification](https://github.com/Blackcat-Informatics/gmeow-gts/blob/main/docs/GTS-SPEC.md) defines the current format.

## Runtime

The development and CI runtime is pinned to:

- `ghcr.io/ba-st/pharo:v13.1.2`
- Pharo image `13.1`
- Pharo VM `10.3.9`

The Dockerfile provisions `libzstd`, `libsodium`, and OpenSSL 3.5.1 or later.
The Smalltalk package uses Pharo Unified FFI for compression, hashing, and
native cryptography.

Build the local runtime image:

```bash
eval "$(scripts/zstd-reference.sh | sed 's/^/export /')"
docker build --build-context "zstdref=${GTS_ZSTD_PREFIX}" -t gmeow-gts-smalltalk smalltalk
```

`scripts/zstd-reference.sh` builds libzstd 1.5.7 from its release archive, checked against a pinned
digest. The image installs that build, the reference encoder of the storage profile.

Run the SUnit conformance and unit tests:

```bash
docker run --rm -v "$PWD:/workspace" -w /workspace gmeow-gts-smalltalk \
  sh /workspace/smalltalk/scripts/run-tests.sh
```

The `.smalltalk.ston` file is the smalltalkCI entry point for GitHub Actions.

## Format and conformance

`gts info` detects v2 from the first complete item, reports item byte ranges,
validates opener and frame envelope grammar, and checks frame links,
stored and decoded payload integrity, and offsets and locator claims.
When the item walk encounters incomplete or undelimitable bytes, or the first
item fails the framing test, it scans for a resync item and resumes at the
first candidate whose offset and identifier match. The ledger reports the
gap and the recovered opener. A complete item also triggers a scan when it
fails item classification, violates opener, frame-envelope or closing-record
grammar, or has a broken frame link after checking its immediate successor.
The reader checks parity-frame anchors, digest tables, placement, and shard
digests. It distinguishes damaged shards from stale parity over changed
bytes whose items still pass verification. It reports any unprotected
tail of a segment that carries parity. It reconstructs missing shards,
rechecks the affected frames, and reports accepted and failed repairs.
Use `gts repair INPUT -o OUTPUT` to write
a new copy with accepted repairs. The command reports the parity frame offset
and the shard count or failure reason. It creates a copy only when at least
one span passes rechecking. The command returns status 1 when a repair fails
or the item walk stops before the end of the input. If framing is lost,
the reader looks for a usable parity frame or resync item and
continues at the first candidate that passes its checks.

Use `GtsV2Wire>>typedWireFindings` to consume generation, framing, opener,
envelope, link, stored check, payload, capacity, and parity findings in
their P2 record form. The report provides file, segment, and frame
findings at their P7 locations and produces the P7 file record when the
input has no segment.
Use `segmentRangeAt:` for a segment's input offset and length, and
`fileEnd` for the P2 file-end code, including stops and commit status.
Use `wireFoldStateAt:` for fold states determined by the wire checks. It
returns `nil` when the frame needs further content processing.
`wireLeftOut` counts exclusions determined so far, including opaque frames
and items, damaged regions, torn tails, and items under unreadable openers.
Use `openerFieldsAt:` for the opener, header identifier, registry version,
hash algorithm, and profile fields by segment. On resync openers the report
checks the preceding bytes named by `past` using the whole-read access rules
and a separate byte count. It counts inapplicable advisory marks.
Use `frameWireFieldsAt:` for each frame's position, byte range, type, link,
payload, and stored state. Use `anchoredFramesAt:` and `transparentFramesAt:`
for the anchored prefix count and transparent frame positions by segment.
Use `committedFramesAt:` for the committed frame count. With registry 3
declared by both segment and reader, whole reads check the type runs,
graph directory, range root and pack members of a structural index.
The Smalltalk engine has no forward or sparse read interface.
With registry 3 declared by both segment and reader, a whole read judges the envelope,
content record, revision, bank, coordinate and slot length of a `state_page` frame.
It opens no slot. The read judges the content record and the payload grammar of `snapshot`,
`certification`, `summary` and `executable` frames. It gives no verdict on the claims of a
summary, does not verify the evidence of a certification and does not judge a `source_index` payload.
A reader of registry 3 applies the nesting bound of P1 section 1.4 in a segment of every registry
version: a payload with an item at depth 1025 is refused as `exceeds_capacity` with `nesting_depth`,
unless its content record or its typed grammar fails on earlier bytes. The bound does not reach the
payload of a linked `source_index` frame while the fold runs. A reader of registry 1 or 2
applies no bound.
The working-state classes judge the P12 state operations that need no descriptor inspection,
guest runtime, signed observation, forward read or range read.
A reader of registry 3 reads the `string_index` frame of P5 section 4.6 and the
`stored_reference` payload storage of P1 section 3.1a. `GtsV2ContentRead>>stringIndexesAt:`
gives the admitted indexes of a segment with the verdict of the comparison with their
target unit. `selectStringIndexInSegment:target:literal:probeLimit:bytes:capacity:trusted:held:`
runs the substring selection of P7 section 3.9b over the evidence of a whole read.
`GtsV2UnitFilter class>>unitKeys:` generates the keys of P5-23e.

Create a writer with `GtsV2SegmentWriter new`. Every writer opens a registry 3
segment; no message selects another registry version. Append
ordinary content frames with `appendType:content:payload:`, send `commit`,
then `closeWithStructuralIndex`. The writer derives the structural index,
offsets and locator. The `bytes` message requires this closure; `prefixBytes`
returns the bytes written so far.

The reader checks declared canonical order for quads, reifier bindings, and
annotations within a frame and across consecutive frames of its type.
For registry version 1, it reports undefined, unreadable, and out-of-position
term IDs in rows, including the whole-read rules for broken links and
dictionary doubt. Rows that depend on rebuilding values require resolution.
The report checks the content record and payload grammar of each eligible
`terms` frame. It checks the run and block counts before forming texts and
charges copied prefixes to the formed-byte budget. Valid runs reserve
their term IDs even when the frame cannot be folded.
For `terms` frames with valid grammar, the report checks reconstructed text,
datatype positions, and triple components. Individual unreadable terms
leave the frame's fold state as folded.
Pass P6 held-key records and trusted key identifiers to
`typedWireFindingsHeld:trusted:`. The report exposes the ordered sets
through `verificationInputs`, signature records through `signaturesAt:`
by frame byte offset, and the authenticity code and authenticated frame
count through `authenticationAt:` by segment ordinal.
Pass a `GtsV2WorkBudget` to `GtsV2ContentRead>>work:` to meter a whole read.
Tag 9 charges each raw signature-key offer before the reader copies it. The reader
orders and deduplicates the admitted signature keys, then validates the sealing
keys before inspecting the wire.
Recipient unwraps, sealed payload openings and ordinary signature verification
debit the cryptographic credit at tags 1, 2 and 5. Segment, file and canonical
labelling debit the labelling credit at tags 3, 4 and 6. After labelling the
segment folds and the file fold, the reader verifies each segment’s signatures
over its final effective identifiers and completes its canonical check before
moving to the next segment.
An insufficient credit signals `GtsV2BudgetExhausted`. A caller signal
supplied through `cancelledWhen:` signals `GtsV2ReadCancelled`. Each exception's
`encoding` returns its `read_stopped` record.

`gts verify` also checks v2 commit counts and Merkle range roots for registry
version 1. It reports each segment's committed prefix and uncommitted tail.
It checks commit roots against the observed ordinary prefix and starts a new
signature coverage run at a detached frame.
It validates index payloads and compares their frame count, head, type runs,
and range root against the observed prefix. It compares graph and pack-member
directories when their covered frames can be read. Graph directory comparison
also requires written term identities for multi-row annotation frames.
Index fold statistics and content digests require additional support.

Verify ordinary v2 composite ML-DSA-65 and Ed25519 signatures with
`--key KEY_ID:mldsa65_ed25519:PUBLIC_KEY`.
Supply the GTS v2 key identifier and the raw public key in hexadecimal.
Invalid signatures fail verification. Signatures without a held key are
reported as unverified. Use `--trust KEY_ID` to trust a v2 key explicitly.
Use `--key` separately to supply its public bytes.

The verifier emits JSON objects alongside its text diagnostics. Signature
objects give the half-open ordinary-frame interval `coverage_first` to
`coverage_end` and the boolean `authenticated`. Segment objects give
`authenticated_frames` and the P2 `authenticity` code. A valid trusted
commit can authenticate earlier linked frames across a break. Payload integrity
is reported separately.

`gts from-nq` writes a committed v2 segment. It preserves named graphs,
language direction, and nested object triples, and uses value references
for large literals.

`gts fold` projects registry version 1 v2 RDF into N-Quads. It reads inline
and value-referenced text, preserves segment-scoped blank nodes and nested
object triples, and projects reifier bindings and annotations as RDF quads.
It reports unreadable inputs and unsupported content frames as errors.
The fold projects typed-value term blocks, including referenced octets, to their canonical RDF literals.
The v2 command writes visible quads by default. Use `gts fold FILE --whole` to
include hidden quads. Suppression applies to each source line before the fold
deduplicates the projected quads.

Use the [v2 reader requirements](https://github.com/Blackcat-Informatics/gmeow-gts/blob/main/docs/v2/P7.md) and the [v2 conformance corpus](https://github.com/Blackcat-Informatics/gmeow-gts/tree/main/vectors/v2) when implementing the current format.
