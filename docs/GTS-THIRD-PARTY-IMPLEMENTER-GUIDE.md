<!--
SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Implementing GTS v2

Build against one [specification revision](GTS-SPEC.md) and its [corpus](../vectors/v2/README.md).
Keep the input immutable so that a second reader can reproduce every decision.
Start with the [125-byte walkthrough](companion/wire.md). It needs no engine or external key.

## Plan the first twelve demonstrations

Each row describes a development checkpoint. A public claim requires the full checks in
[P7 §5](v2/P7.md#5-conformance). A partially implemented registry has no conformance tier.

| Step | Demonstrate | First comparison |
|---|---|---|
| 1 | Delimit P1 items and dispatch the generation. Preserve incomplete suffixes. | [One complete header and commit](../vectors/v2/P7/read__minimal.json) |
| 2 | Check P1 envelope, predecessor, decoded bytes and identifiers against P2 assignments. | [Correct shape with a wrong commitment](../vectors/v2/P1/frame-commit-minimal.json) |
| 3 | Build P3 dictionaries and scoped lines, reproduce P4 objects and bindings. | [Three lines and an attachment](../vectors/v2/P7/canonical__construction.json) |
| 4 | Run L1 with explicit limits. Reproduce P3 identity and P7 canonical construction. | [Reordered blank labels](../vectors/v2/P10/snapshot-projection-fidelity/twins.json) |
| 5 | Check P5 commits, indexes, parity and interrupted append. | [Torn final item](../vectors/v2/P7/read__torn-tail.json) and [recovery cases](../vectors/v2/P5/INDEX.md) |
| 6 | Verify P6 signatures with held keys, then evaluate trust and coverage. | [Signed commit followed by an index](../vectors/v2/P7/read__authenticity__index-excluded.json) |
| 7 | Complete the three P7 accesses, stops, canonical checks and compaction. | [Both index forms](../vectors/v2/P7/idx-structural-index.json) |
| 8 | Open P8 envelopes, enforce disclosure boundaries and test missing keys. | [Sealing cases](../vectors/v2/P8/INDEX.md) and [late keys](../vectors/v2/P7/admission.json) |
| 9 | Select and verify P10 snapshots and query evidence. | [Query proofs](../vectors/v2/P10/snapshot-query-evidence/INDEX.md) |
| 10 | Separate P11 structural checks from explicit verification. | [Generic admission](../vectors/v2/P11/admission.json) and [negative cases](../vectors/v2/P11/negative.json) |
| 11 | Separate P12 inspection, update, recovery, execution, freezing and validation. | [Clear and private file pairs](../vectors/v2/P12/INDEX.md) |
| 12 | Exercise each claimed profile and generation 1 support where offered. | [Profiles](companion/reference.md) and [conversion](../vectors/v2/P9/convert__example-9-1.json) |

## Organize the reader around evidence

Keep a byte source with an immutable version, start offset and extent. A frame record
needs both its physical position and its logical position. A parity frame occupies bytes
even though it does not advance the ordinary chain. A range request can fetch an
entire pack to answer a question about a single member.

At ingress capture the declaration, limits, marks, keys, profile inputs and cancellation
source. Keep accounting separate from storage. Use exact unsigned integers for limits,
offsets and counts. The maximal work credit in the first example exceeds the integer
precision of a double-precision floating-point number. Check subtraction and bounds before allocating or seeking.

| Boundary | Retain | Frequent error |
|---|---|---|
| Framing | Byte spans, incomplete item, error position and raw input needed by P1 recovery | Treating the end of a network buffer as end of input |
| Wire checks | Stored and effective identifiers, predecessor, omission reasons and findings | Hashing a normalized value before checking deterministic encoding |
| Content | Dictionary per segment, typed rows, blob declarations, accessible bytes and references | Merging local dictionary IDs across segments |
| Fold | Suppression record, blank scopes and canonical labelling inputs | Treating the projected quad list as the entire fold |
| Closing | Commitment boundaries, signature coverage, profile records and remaining credits | Treating the last observed index as authenticated |
| Delivery | Typed result and its separately required content, in prescribed order | Returning an accumulated prefix as success after a stop |

Follow [P7 §3](v2/P7.md#3-the-reader-procedure) for the actual order. Preserve
independent findings when a later check fails. For example, the dedicated
certification commit can fail placement and independently fail its count check.

## Exercise the three accesses

**Whole.** Begin with a deliberately small stated capacity. Check the segment folds,
file fold, omitted material and ordered findings. A disk-backed dictionary or external
sort is a storage choice. It must preserve P3 ordering and the L1 debit sequence.

**Forward.** Feed the same input at byte boundaries and as one buffer. Compare
observations at identical prefix lengths and end indications. Keep enough input for
the P1 recovery procedure. When later bytes invalidate an earlier unverified claim,
preserve the observation and update the current judgment. Do not retract spent work.

**Sparse.** Start with the specified length, segment end and exact target. Pin each range
to the same object. Check distances before subtraction. Compare the answer and the ordered
items delivered with it. Test a missing deciding range before allowing any negative conclusion.
[P10 queries](companion/snapshots.md) have different evidence requirements.

## Build the writer in reversible steps

1. Choose the source view and optional profile. Use registry 3. Reserve the header before
   computing any frame identity. For a checked append inspect the predecessor first.
2. Resolve dependencies in order. Emit the required declarations and dictionary entries
   before their users. Keep a separate record of byte offsets and ordinary frame count.
3. Compute the range over the opener and preceding ordinary identifiers. Emit a commit
   and generate signatures for the actual subject. A changed opener changes downstream identities.
4. Choose an allowed close. A full index needs fold claims. A structural close avoids those
   claims. A segment containing keys or sealed frames permits neither. Apply P5 parity
   and locator placement independently of the content checks.
5. Reopen the saved bytes with a second reader. Compare content, omitted material, checks
   and release policy. Preserve the source through conversion or compaction.

For ordinary checked appends preserve lineage. For P10 QD-3, an independent complete
QSA-1 segment, a P11 carrier or a P12 working segment follow [P1 §2.1a](v2/P1.md)
for a fresh run. An embedded authority frame alone does not create that exception.

## When memory is tight

Budget input spans, decoded output, rebuilt units and spill space independently. Keep
the labelling and signature meters deterministic across caching and parallel work.
For a bundle finish the parent's per-segment closing work before breadth-first descent.
Carry all seven remaining allowances and record each child's capacity before its key scan.
A cache hit cannot replenish credits. Compare [the exact boundary cases](../vectors/v2/PF-bundle/work.json).

Continue with [RDF interchange](companion/rdf.md), [key handling](GTS-SECURITY-POLICY.md)
and the [conformance handbook](GTS-CONFORMANCE.md).
