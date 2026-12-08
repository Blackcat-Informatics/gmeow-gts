<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# GIP — Closing an orphaned segment after a verifying whole read

**Decision status** — `accepted` in the narrow form. The wide form, which would let a writer continue frames of a segment that it did not write, is declined. Change class: core (writer requirement of `P1`, "Growing a file", and of `P1-86`). Reader requirements, the registry and the byte format are not changed.

## Summary

A writer that stops without closing its segment leaves an orphan: a segment with no closing items after its last frame. `P1-86` forbids any writer that did not write the segment in one continuous use from appending a frame to it, and `P1` states that a restarted writer appends a new segment instead. Neither rule stops a writer from reading the orphan, so a writer that has read it completely and verified it can close it. This GIP permits that writer to append the closing items of the segment, and nothing else.

## Motivation

The segment's closing items are the closing index, the parity frame of the final span, the `offsets` item and the locator (`P1`, "Growing a file", CLOSING A SEGMENT). Only the closing index and the locator give `sparse` access. An orphan has none of them, so any index over it lives outside the file or in a rewritten copy. A writer that restarts cannot add them under the present rule, although its restart already pays for the read that verifies the segment.

A torn tail is not the case this GIP answers. The restart rules of `P1` (the resync item and the filler of `P1-108`) already let a later writer append a new segment after a torn orphan, and a reader opens the file and reports `torn_tail` or `uncommitted_tail` for the orphan. A reader that fails to open such a file does so for a reason outside this GIP's scope.

## Normative change

1. `P1-86` gains a second permitted case. A writer MAY append the closing items of a segment that it did not write in one continuous use of the file, when all of the following hold:
   - the writer has read the segment with access `whole` to its end, and the read verifies every claim the writer states;
   - the segment has no closing item after its last frame;
   - when the read ends in an incomplete item, that item is completed first by the filler of `P1-108`, under the rules stated there, and the closing items follow the filler;
   - the writer appends the closing items in the order of CLOSING A SEGMENT, each computed from the state of its read, with no frame, no `commit` and no parity frame of a span the read did not complete;
   - the writer appends them in one append call at the offset where its read ended, and does not append when the file is longer than its read.
2. The closing items of such a segment are claims exactly as the closing items of any segment are. A reader judges them by the rules that already govern them. No reader outcome changes, and no reader learns who wrote a closing item.
3. A writer MUST NOT append a frame to such a segment after its closing items. A segment that a non-writer has closed is closed for every later writer, which then appends a new segment (`P1`, APPENDING A SEGMENT).
4. A co-signer's commit remains governed by `P6`, "Co-signing and pinning", APPENDING A COMMIT, and is not admitted by this GIP.

## Declined: continuing the frames of a segment from a walk

The wide form would let a writer that walked a segment continue it with further frames. It is declined. The reasons are stated in the rule itself:

- `P1-86` is the rule that keeps one segment's chain from having two writers. A walk reconstructs the chain state exactly from the bytes, but a reader cannot tell frames written in one continuous use from frames written after a walk. Admitting the wide form would make `P1-86`'s protection depend on a claim no reader can check.
- The narrow form adds no frame. After the closing items, the segment has no ordinary frame and nothing a later writer can chain to, so no two writers' frames can interleave in it.

A later proposal may reopen the wide form with the reader evidence that the declination lacks.

## Compatibility and conformance

- Wire format and registry: unchanged. The change is a writer permission, so existing readers read the result without change.
- Corpus: the new vectors are added under the P1 vectors. Existing expected results are unchanged, and unaffected bytes reproduce exactly.
- Vectors to add:
  - an orphan closed by a later writer, read with access `whole` and `forward`;
  - an orphan whose last item is torn, completed by the filler and then closed;
  - an orphan whose file grows between the read and the append, for which the writer appends nothing;
  - an attempted frame after a non-writer's closing items, which a conforming writer does not produce and a reader reads as the ordinary frame order.
- Engines: every v2 engine reads the new vectors. A purrdf writer that restarts and walks an orphan implements the closing rule above; it is the only engine that must write it.

## Security and privacy

The threat model is a hostile or stale writer that closes a segment with claims that differ from its fold. Readers verify every closing claim against the segment's own fold, so a false closing claim gives the findings it gives for any segment and nothing more. The rule adds no frame and no signature, so it changes no trust decision. The resource cost is one whole read, which a restarted writer already pays. There is no disclosure or release coordination.

## Alternatives considered

- **Wide form (continue frames after a walk).** Declined, as stated above.
- **A lighter index frame written outside the file.** Rejected: it leaves the orphan without a locator, and it moves the index out of the file it describes.
- **Rewritten copy of the orphan.** Rejected: it duplicates the bytes and loses the identity of the original file.
