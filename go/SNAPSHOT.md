<!--
SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Reading a published snapshot in Go

A [P10](../docs/v2/P10.md) publication ends with a dedicated segment: a
minimal registry 3 header, one native role-1 root, one P5 commit and a
`snapshot_locator`. The Go engine judges that close on its shared read
path, so `v2.ReadWhole` and `v2.ForwardReader` report the same findings
and the same publication for the same bytes. This document states how the
reader recognises the item, the checks it applies in the order of
[P1 §2.6a](../docs/v2/P1.md) and where each outcome is reported.

## The item kind

`v2.SnapshotLocatorItem` is the class of an item whose `item_kind` is 6.
The classifier assigns it when both the segment header and the reader
declare registry version 3 or later. When the reader declares version 3
and the segment header an earlier version, the item is `opaque` with
`malformed_value` and `forbidden_combination` (P1 §2.2, step 4). A reader
that declares an earlier version applies the general rule for an
unregistered kind.

Like `offsets` and `locator`, the item is a closing item. It is outside
every hash: it is not a frame, it adds no leaf to the commit range, the
parity stream and the stream profile skip it, and a malformed one makes
the segment's integrity damaged. The finding reason `snapshot_locator`
(registry 3 reason 99) qualifies `index_claim_failed`.

## The checks, in order

At the boundary after the item, the reader applies three checks.

1. Placement. The item is placed only at position 3 of its segment, as the
   last item, after no earlier `offsets`, `locator` or `snapshot_locator`.
   Otherwise it is `malformed_value` with `unordered_or_repeated` at its
   position, and its claim is not judged. Its presence also misplaces a
   later `offsets` or `locator` item of the same segment (P1-17).
2. Grammar. The record is `[6, distance]` with the distance in the eight
   byte head `1b`. A distance in a shorter head is `malformed_value` with
   `not_deterministic`. The grammar check is the one the index locator uses.
3. The close. The reader compares the distance with the observed opener
   and then checks the dedicated close of P10 QD-3 and QD-5:
   - the distance equals the locator offset minus the opener offset, and
     the close before the locator occupies at most 418 bytes;
   - the opener is a readable header of registry version 3 with no
     profile, canonical claim or lineage;
   - position 1 is a well formed, linked, unsigned, plain, ordinary
     snapshot frame (type 19, not critical, not transparent, empty
     content) whose verified payload is `[1, [1, option(binding),
     located]]` in deterministic encoding, each location satisfying
     `0 < encoded_length ≤ back ≤ origin` from the root's first byte, with
     the directory lengths and the manifest decoded length at most 4096;
   - position 2 equals, byte for byte, the plain unsigned commit with the
     root identifier as predecessor and content `[1, range root]` over the
     header and root identifiers.

   A contradiction in any of these checks gives one `index_claim_failed`
   with reason `snapshot_locator` at the locator's position. The distance
   is compared whatever else fails.

## Capacity

A root payload that the read leaves unchecked, for example because its
decoded length exceeds `DecodedBytesPerFrame`, keeps its own
`exceeds_capacity` finding at the root frame. The shape check of that
payload does not run and supplies no evidence. The remaining checks still
run, so a wrong distance or a wrong commit is still reported at the
locator. With no contradiction and one prevented check, the reader reports
neither a claim failure nor a publication.

## The publication

When every check succeeds, the segment carries the publication pin: the
identifier of its P5 commit. `SegmentResult.Publication` holds it. It is
not a field of the P7 record, and `Encode` does not write it.

A whole read sets it for a correctly placed locator. A forward reader
retains the opener and the complete bytes of positions 1 and 2 while they
fit in the 418 byte close, judges the locator as it arrives and reports
the publication at the boundary after the locator, for that exact prefix.
A further item in the same segment displaces the locator: the reader
replaces its earlier finding with `unordered_or_repeated` and withdraws
the publication. An opener begins a new segment and leaves the earlier
segment's publication at its recorded extent. Discovery from a suffix alone
supplies no top-level boundary evidence, so the read path reports only
what it has walked.

## Where the code lives

- `v2/reader.go` holds the item kind and its classification.
- `v2/closing.go` holds the placement, grammar and close checks shared by
  both reads, and the publication close evidence.
- `v2/forward_metadata.go` holds the forward placement state, the kept
  close items and the displacement of a locator by a later item.
- `v2/forward_session.go` routes the item through the forward judgement
  and reports its findings and publication.
- `v2/parity_check.go`, `v2/profile_stream.go` and
  `v2/result_integrity.go` treat the item as a closing item.
- `v2/finding_codes.go` names the reason `snapshot_locator`.
- `v2/writer.go` shares the plain frame and commit encoding that the
  close check compares against.

## Tests

`v2/snapshot_locator_test.go` reads every case of
`vectors/v2/P10/snapshot-publication/locator.json`, whole and forward, and
compares the publication, the capacity findings of the closing root, the
findings of the closing items and the file framing findings with the
corpus, and the earlier verified extents where the case lists them. It also
judges inputs that the corpus does not hold, whole and forward: a malformed
locator that a later item displaces, a false commit after a root that capacity
withholds, a malformed distance longer than the kept prefix, and item kind 6
under each registry version that changes its class.
`cmd/observeoperations` reports the same observations to the conformance
checker.
