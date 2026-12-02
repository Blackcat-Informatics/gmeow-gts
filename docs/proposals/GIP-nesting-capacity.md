<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# GIP — Bounded nesting capacity for generation 2 reads

**Decision status** — `proposed`. Change class: core (grammar admission, reader requirements and conformance corpus of P1, P2, P3 and P7).

## Summary

A generation 2 reader refuses an item whose nesting depth exceeds a fixed normative bound. The refusal is one typed capacity
result, and the read stops at the first byte of that item. Items at or below the bound keep their current results. The bound
is a property of the format, not of a caller, so that every conforming reader accepts and refuses the same inputs.

## Motivation

P1 states that nesting has no limit (P1-84 forbids a decoder from rejecting an item on the ground of its depth). The corpus
makes this concrete: `ser-deep-list` requires the same result for an item enclosed by one million array heads, an input of
about one megabyte. Knowing the depth of each item requires one entry for each open enclosure, since the reader must know
when each enclosure closes. The one-megabyte input therefore drives about one million entries of state, a recursive decoder
can exhaust its stack, and an iterative decoder must still accept attacker-selected linear depth. Delimiting items is a
separate cost: a walk over definite-length items needs one pending count for the whole walk (`P7`, "The memory of a forward
reader"), and that count does not give the depth of an item. A defensive refusal is currently non-conforming, so no reader
can express one.

The change is distinct from the budgets of nested GTS documents discovered through blobs. Those budgets govern
documents; this GIP governs CBOR item nesting inside one read.

## Non-goals

- Changing the closed grammar of P1. The grammar keeps arrays, tags, maps and their admitted items. Maps and tags remain
  non-values; this GIP changes only how deep they may nest as enclosures.
- Changing the capacity record of P7 or the minimum capacity of an implementation. The bound is fixed, so no field is added.
- Bounding the total work of a read. That is the subject of a separate GIP.
- Resuming a read after a depth refusal. The refusal stops the read (see the stop rule below).

## Normative change

**P1-84 (revised).** A decoder MUST give an item the result that its bytes have under the grammar at every depth at or
below `NESTING_LIMIT`, where `NESTING_LIMIT` is 1024. A decoder MUST NOT decode, judge or delimit an item that stands at
depth `d` greater than `NESTING_LIMIT`. It MUST report the first such item with the capacity finding `exceeds_capacity` and
the reason `nesting_depth`, and MUST stop the read at that item as the stop rule below states. The refusal never raises an
exception or aborts the reader.

**Depth.** The depth is the one defined in `P1`, section 1.1: a top-level item stands at depth `1`, and `d - 1` items
enclose an item at depth `d`. Arrays, tags and maps all count as enclosing items. The heads of the enclosing items fix the
depth of an item, so a reader knows the depth of an item when it reaches the item's first byte. A head that declares a length
and is cut short is counted at its own depth.

**Stop rule.** When a reader reaches the first byte of an item at depth `NESTING_LIMIT + 1` (1025), it MUST end the read of
the input at that byte. It MUST NOT read, delimit, decode, count, hold or report any later byte, and MUST NOT resume framing
at a later offset. A later top-level item, a resync item (`P1`, 6.7), a parity frame (`P5`) and the rest of the enclosing
frame are not reached. The rule is the same whether the refused item stands in a frame, in the header, or in a top-level
item that is not a frame. The reason for the stop is that delimiting the refused item and the bytes after it requires a
marker for each indefinite-length enclosure within it, and the bound does not cap those markers. A walk that does not keep
them has no trustworthy boundary to resume at.

**Fate of the read.** A depth refusal is treated as a read that stops for `item_count` (`P7`, "Capacity"):

- the items before the top-level item that holds the refused item are read and judged in full; within that top-level item,
  only the findings decided by the rule of "Shallow findings" below are made;
- the link state of the read ends at the last frame decided before the top-level item that holds the refused item. The frame
  that holds the refused item and every later frame receive no link judgement and are not decided;
- the fold of the file is not formed, the content digests are `absent`, and nothing is folded, digested, proven or repaired
  from the input after the refusal point (the outcome `not_read` of `P7`, "The result of a read");
- a frame that is PENDING (`P7`, "Reading as a stream") because its judgement waits for the item after it is not decided when
  that item is the refused item or is not reached. Its items are not delivered;
- in a stream read, items delivered before the refusal point are not taken back (`P7`, "Reading as a stream"), and the
  refusal is the last item of the stream.

**Shallow findings.** Decisions are made in byte order. A finding about an item is made only when every byte that decides it
lies before the refusal point, which is the first byte of the refused item. Consequently:

- an item at depth at most `NESTING_LIMIT` that is malformed by a decision made before the refusal point keeps its finding:
  for example an empty map (`wrong_type`), or an array of length `10` whose first element is `2` (`wrong_length`), when the
  bytes before the refusal point decide the finding;
- an item whose finding depends on a byte at or after the refusal point gets no finding. For example, an array whose first
  element is the refused item gets no "first element is not a `uint`" finding, since that decision reads the refused item's
  first byte;
- the refused item is refused for depth whatever bytes it holds, and no grammar finding is made for it. The depth check runs
  before any grammar of the item is examined;
- bytes that cannot be delimited (`P1`, 6.3) before the refusal point stop the read as `undelimitable_input`. The depth
  refusal does not occur in that read.

**Depth tracking allowance.** Exact depth tracking requires one entry for each open enclosure. A reader MUST hold, for depth
tracking, at most `NESTING_LIMIT` entries. Each entry holds the count of elements that its enclosure still has to walk,
which fits in 65 bits because a map counts its keys and values, and a marker of definite or indefinite length. An indefinite
enclosure holds no count. The allowance is at most 9216 octets and does not depend on the bytes of the input. The depth check
of an item at depth `NESTING_LIMIT + 1` needs no entry of its own, because it is refused at its first byte. The allowance
applies to all items: the framing of items at or below the bound holds nothing beyond it.

**Uniform application.** The bound applies to every item, including opaque values, malformed values and values inside a frame
whose type a reader does not know. A refusal of depth is never reported as a malformed item, and a malformed item is never
reported as a depth refusal when it is shallower than the bound. Maps and tags are enclosures for depth and framing. The
closed grammar of `P1` judges them as values, with `malformed_value`, and that judgement applies only to items at depth at
most the bound.

**The finding.** The `exceeds_capacity` finding of the refusal has these fields:

- `reason`: `nesting_depth`, a new reason of the reason enumeration of `P2` (section 6.1), qualifying code `20`
  (`exceeds_capacity`) only;
- `subject`: absent;
- `position`: the position (`P7`, "Where each finding stands, and in what order") of the top-level item that holds the refused
  item, which is the item itself when it is a top-level item that is not a frame. It stands in the segment that holds that
  item, or in the findings of the file with `position` `0` when the file has no segment, as `P2-82` places an
  `exceeds_capacity` that carries a position;
- `offset`: the offset of the first byte of the refused item;
- `length`: the number of bytes from that offset to the end of the input, as the `item_count` finding gives its length;
- `count`: `NESTING_LIMIT + 1`, which is `1025`, the depth of the refused item.

**Writer obligation.** A writer MUST NOT write an item at depth greater than `NESTING_LIMIT` in any position of any file. It
applies the same inclusive bound and the same depth count: an item at depth 1024 is written, and a writer whose next item
would stand at depth 1025 MUST refuse with an error before it writes that item. A writer's bytes below the bound do not
change.

**Amendment scope.** The following passages change at adoption. This proposal states them; it does not write them into the
specification files.

- `P1`, section 1.1 (the paragraph NESTING HAS NO LIMIT) and `P1-84`: the bound, the depth count, and the stop rule replace the
  statement that no depth is refused.
- `P1`, section 6.3 and the outcomes table of 6.6: a row for an item at depth above `NESTING_LIMIT` that gives the depth
  refusal and the stop.
- `P1`, section 6.3: the rule "Shallow findings" above, for the framing of enclosures.
- `P2`, section 5.1 (row `20`) and section 6.1: the reason `nesting_depth`, qualifying code `20`; `P2-82`: the position rule
  for the reason.
- `P3`, section 6.3 (the leaf of tag `3`) and `P3-36` and `P3-112`: a leaf stands at its depth in the item and is judged only at
  a depth at most the bound. A leaf at a greater depth is never reached, since `P1` refuses the item that holds it. The
  statement that a `triple` leaf holds leaves to any depth and that no depth is refused is removed. The rule applies to the
  recursive binding of triple terms and to the suppression entries that hold leaves.
- `P7`, section 3 (where findings stand): the depth refusal finding stands as `P2-82` places it. `P7`, the `end` list, item 1:
  a depth refusal gives `not_read`. `P7`, "The memory of a forward reader": the allowance of "Depth tracking allowance" above.

## Compatibility

- Writer bytes below the bound do not change.
- Inputs with a nesting depth above 1024 change from a normal read result to the capacity refusal. Writers of this
  generation are expected to stay below the bound; any writer that emits deeper items must be checked against this
  rule before adoption.
- The `exceeds_capacity` finding gains the reason `nesting_depth`. The reason joins the reason enumeration of `P2`
  (section 6.1) and qualifies only code `20`. It takes the next integer above the highest reason code of the registry version
  that adopts it (`P2-7`).
- A depth refusal ends the read of the input, with the same consequences as an `item_count` stop. Readers that do not implement
  the stop rule give a different result for the same input, so the stop rule is part of conformance.
- `ser-deep-list` changes from an acceptance vector to a refusal vector. The specification and corpus change together.

## Conformance vectors

These vectors land with adoption. Each states its expected result.

- Greatest accepted depth: an item at depth 1024 decodes to its ordinary result, and the read continues after it.
- First refused depth: an item at depth 1025 yields `exceeds_capacity` with `nesting_depth`, `count` `1025`, its own offset and
  the length to the end of the input, for each of arrays, tags and maps.
- Mixed enclosure: depth counted across arrays, tags and maps together.
- Malformed item at depth 1025: refused for depth, with no grammar finding.
- Shallow enclosure before the refusal: a depth-3 array whose defect is decided by its head keeps its finding; the same array
  with its defect after the refused child has no finding.
- Valid top-level item after the refused item: not read; the fold is not formed; `end` is `not_read`.
- Cut inputs: an input that ends after the enclosing heads but before the first byte of the depth-1025 item is `torn_tail`, with
  no refusal; the same input with that byte present is the refusal.
- Fragmentation: the whole input and the same input delivered in single-byte chunks to a forward reader give the same findings
  and the same delivered items.
- Stream with a pending frame: a frame pending on the refused item delivers none of its items.
- Refusal outside a frame: in the header, and in a top-level item that is not a frame, `position` names that item.
- The one-million-depth vector: refused for depth, and its result is the same in every engine.
- Shallow malformed item: reports its ordinary malformed result, unchanged.
- Writer: a writer refuses an item at depth 1025 and writes one at depth 1024.
- Triple leaves (`P3`, 6.3): a binding whose triple leaf is at depth 1024 resolves by the rules of 6.3; the same leaf at depth
  1025 is refused by framing and is not resolved.

## Affected engines and implementation plan

All six reference engines implement the bound and exercise the boundary vectors without an uncaught exception or a
process failure. The implementation lands as a normal pull request after acceptance of this GIP, and that pull request
links this document.

## Security and privacy considerations

The bound limits parser state and stack growth for unauthenticated input. The depth tracking allowance is fixed at the bound,
so an input cannot make the state grow beyond it. The refusal reports only the depth class and the finding, with no byte
content, so it does not widen what a rejected input discloses.

## Migration and milestone

No file conversion is needed. A reader that implements the previous revision accepts deep inputs that the revised
reader refuses. Readers pinned to the previous revision keep their behaviour until they adopt the revision.

## Alternatives considered

- **A `nesting_depth` field in the capacity record.** Rejected for this revision. It changes the encoding of every capacity
  claim, while a fixed bound changes only the inputs above it.
- **A recursion limit left to each engine.** Rejected. Different engines would accept and refuse different inputs, which
  breaks conformance.
- **A framing walk that resumes after the refused item.** Rejected. Delimiting the refused item needs a marker for each
  indefinite-length enclosure within it, and the bound does not cap those markers, so the walk would hold unbounded state to
  find its boundary. The stop rule keeps the state bounded and gives every reader the same result.
