<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# GIP — Bounded nesting capacity for generation 2 reads

**Decision status** — `proposed`. Change class: core (grammar admission, reader requirements and conformance corpus of P1, P2, P3,
P7 and, for the decoded domain, P4 and P8). Adoption is in registry version `3` (P2, section 9a).

## Summary

A generation 2 reader refuses a CBOR item whose nesting depth exceeds a fixed normative bound. The refusal is one typed result,
and it stops the read at the first byte of that item when the item is in the wire framing of the file. Items at or below the
bound keep their current results. The bound is a property of the format, not of a caller, so that every conforming reader that
declares the capability accepts and refuses the same inputs.

## Motivation

P1 states that nesting has no limit (P1-84 forbids a decoder from rejecting an item on the ground of its depth). The corpus
makes this concrete: `ser-deep-list` requires the same result for an item enclosed by one million array heads, an input of
about one megabyte. Knowing the depth of an item requires state for each enclosure that is open at its first byte, since the reader must know
when each enclosure closes. Without a bound, the one-megabyte input drives state that grows with its depth: a recursive decoder
can exhaust its stack, and an iterative decoder must still accept attacker-selected linear depth. A bound on depth bounds that
state, whatever representation a reader chooses (see Depth tracking).

Delimiting an item is a separate cost. A walk over definite-length items needs one pending count for the whole walk (`P7`,
"The memory of a forward reader"), and that count does not give the depth of an item. A defensive refusal is currently
non-conforming, so no reader can express one.

The change is distinct from the budgets of nested GTS documents discovered through blobs. Those budgets govern documents; this
GIP governs CBOR item nesting inside one read.

## Non-goals

- Changing the closed grammar of P1. The grammar keeps arrays, tags, maps and their admitted items. Maps and tags remain
  non-values; this GIP changes only how deep they may nest as enclosures.
- Changing the capacity record of P7 or the minimum capacity of an implementation. The bound is fixed, so no field is added.
- Bounding the total work of a read. That is the subject of a separate GIP.
- Resuming a read after a depth refusal of wire framing. The refusal stops the read (see "Stop rule").
- Changing the results of readers that declare registry version `1` or `2`. Those versions are closed (P2, section 9a).

## Normative change

**Registry and applicability.** This change is adopted into registry version `3`, the open version of P2, section 9a. The reason
`nesting_depth` is a reason of the enumeration of P2 (section 6.1) for the code `exceeds_capacity` (`20`) only. Its numeric code
is assigned at adoption as the next unused reason code of registry version `3`, after the codes section 9a has already assigned.
This text uses the label only.

The bound applies to a read exactly when the reader declares registry version `3` or later. Under that declaration it applies to
every item that the read decodes, including the items of segments written under an older registry version. A reader that declares
a closed version (`1` or `2`) applies the rules of that version: it does not apply the bound, it has no `nesting_depth` reason, and
its result for an item deeper than `NESTING_LIMIT` is the result that its version gives. Such a reader does not claim this capability.

**Depth and roots.** A CBOR root is one sequence of items that the grammar interprets as CBOR: the wire items of the file, and
the items of a payload that the grammar delimits on a byte boundary, namely the complete decoded payload of a frame, a complete
binding payload, or an authenticated inner record. A new root begins only across such a boundary. Nested `P3` leaves inside a
payload remain children of that root and never reset depth; a production call does not begin a root. Each root starts at depth
`1` for its top-level items. Bytes that the grammar does not interpret as CBOR, such as an opaque binary blob, belong to no root:
they incur no CBOR walk and no depth. An item at depth `d` is enclosed by `d - 1` items of its root. Arrays, tags and maps all
count as enclosing items. A CBOR break that closes an indefinite-length enclosure is not an item and is not a deeper child. The
depth of an item is fixed by the heads of its enclosing items, so a reader knows the depth of an item when it reaches the item's
first byte.

**The bound.** `NESTING_LIMIT` is `1024`. A decoder MUST give an item at depth `d` at most `NESTING_LIMIT` the result that its bytes
have under the grammar. A decoder MUST NOT decode, judge or delimit an item at depth `NESTING_LIMIT + 1` (`1025`) or deeper. It
MUST report the first such item by the refusal of "Refusals" below. The refusal never raises an exception or aborts the reader.

**Refusals.** A depth refusal takes one of two forms, decided by where the refused item stands.

1. Wire framing. The refused item is in a root of the wire framing: the header, a top-level item that is not a frame, the envelope
   of a frame, or any item whose extent the reader cannot yet bound. The refusal is one file-level terminal finding of registry
   version `3`: `exceeds_capacity` with reason `nesting_depth`, with `position` and `subject` absent, `offset` the offset of the first
   byte of the refused item, `length` `1`, and `count` `1025`. Its length is the one byte at the refusal point, not the distance to
   the end of the input. The reader does not need the length of the remaining input to produce it.
2. Decoded payload. The refused item is in a root of a decoded payload: the CBOR of a plain or compressed frame, the decrypted
   inner payload of a sealed frame, or a CBOR item embedded in such a payload. The wire extent of the frame is known, because the
   frame is complete. The result is a frame-level capacity refusal: the frame is opaque with reason `exceeds_capacity`, its
   payload state is `unchecked`, and the finding `exceeds_capacity` with reason `nesting_depth` stands at the frame's position with
   the offset and the length of the frame's actual wire extent and `count` `1025`. For a sealed frame the extent is that of the
   sealed frame on the wire, never a wire offset invented for an inner byte. The outer read then continues normally after the frame.
   The depth is measured on the decoded bytes of the root, so a compressed frame is measured after decompression. A frame whose
   deepest item actually present in its decoded bytes is at depth `1024` is accepted; a frame that holds an item at depth `1025` is
   refused, and a frame whose declared heads would be deeper but whose bytes stop earlier is not refused for depth.

A frame refused for depth as a decoded payload delivers none of its items. Any typed finding that the bytes before the refusal
point decide keeps its finding (see Shallow findings); the refused item itself gets no grammar finding. The wire framing rule of
form 1 applies to every item that is not inside such a payload.

**Stop rule.** When a reader reaches the first byte of an item at depth `1025` in a root of wire framing, it MUST end the logical
consumption of the input at that byte. It MUST NOT read, delimit, decode, count, hold or report any later byte, and it MUST NOT
resume framing at a later offset. A later top-level item, a resync item (`P1`, 6.7), a parity frame (`P5`) and the rest of the
enclosing frame are not reached. The stop does not depend on bytes that the reader has not consumed, and it does not depend on
the total length of the input. An offered buffer may hold bytes after the refusal point; the reader does not interpret them.
The reason for the stop is that delimiting the refused item needs a marker for each indefinite-length enclosure within it, and the
bound does not cap those markers. A walk that does not keep them has no trustworthy boundary to resume at.

**Fate of the read at a wire refusal.** The read ends as a read that stops for `item_count` (`P7`, "Capacity") does:

- the items before the top-level item that holds the refused item are read and judged in full, and they are delivered as P7
  states for decided frames; within that top-level item, only the findings that "Shallow findings" decides are made;
- the link state of the read ends at the last frame decided before the top-level item that holds the refused item; a frame
  holding the refused item and every later frame receive no link judgement and are not decided;
- the fold of the file is not formed, the content digests are `absent`, and nothing is folded, digested, proven or repaired from
  the input after the refusal point (the outcome `not_read` of `P7`, "The result of a read");
- a frame that is PENDING (`P7`, "Reading as a stream") when the read stops is decided as `P7`, "Reading as a stream", section 3.8,
  gives for a failed read: a pending ordinary frame whose only witness is the refused item has no witness and is `broken` in the
  result; a pending `keys` frame takes the outcome that `P8-61` gives a `keys` frame with no qualifying successor. Neither enters
  the arrival listing;
- the refusal is the terminal finding of the read. It is not an arrival item. A stream read ends with the result, and the items it
  delivered before the refusal point are not taken back.

**Shallow findings.** Decisions are made in byte order. A typed finding about an item is made only when every byte that decides
it lies before the refusal point.

- An item at depth at most `NESTING_LIMIT` that is malformed by a decision made before the refusal point keeps its finding: for
  example an empty map (`wrong_type`), or an array of length `10` whose first element is `2` (`wrong_length`).
- An item whose finding depends on a byte at or after the refusal point gets no finding. For example, an array whose first element
  is the refused item gets no "first element is not a `uint`" finding, since that decision reads the refused item's first byte.
- The refused item is refused for depth whatever bytes it holds, and no grammar finding is made for it. The depth check runs
  before any grammar of the item is examined.
- In a known-extent decoded payload, a shallower typed-grammar failure decided before the refusal point keeps its first typed
  finding under the check order of the part that owns the type. The frame then has that failure's opaque reason, and no depth
  refusal is made for it.
- Raw framing that stops before the extent of the containing top-level item is known cannot report a P2 finding that needs that
  item's complete length. The file-level finding of form 1 is then its only finding.
- Bytes that cannot be delimited (`P1`, 6.3) before the refusal point stop the read as `undelimitable_input`. The depth refusal does
  not occur in that read.

**Depth tracking.** Exact depth tracking holds, for each open enclosure of the current root, the number of elements that the
enclosure still has to be walked, and whether its length is definite or indefinite. A map counts its keys and values as elements.
The requirement is that the state is bounded independently of the input. A packed representation of at most `9216` octets is
sufficient for `NESTING_LIMIT` `1024`, at nine octets for each open enclosure. A conforming reader MAY compress the counts, for
example by run-length encoding a chain of unary arrays, and is not required to hold one entry for each head. The depth check of an
item at depth `1025` needs no state of its own, because it is refused at its first byte.

**Uniform application.** The bound applies to every item of every root that the reader decodes, including opaque values, malformed
values, and values inside a frame whose type the reader does not know. A depth refusal is never reported as a malformed item, and a
malformed item is never reported as a depth refusal when it is shallower than the bound. Maps and tags are enclosures for depth and
framing. The closed grammar of `P1` judges them as values, with `malformed_value`, and that judgement applies only to items at depth
at most the bound.

**Writer obligation.** A writer MUST NOT write an item at depth greater than `NESTING_LIMIT` in any root of any file. It applies the
same inclusive bound and the same depth count: an item at depth `1024` is written, and a writer whose next item would stand at depth
`1025` MUST refuse with an error before it writes that item. A writer's bytes below the bound do not change.

**Amendment scope.** The following passages change at adoption. This proposal states them; it does not write them into the
specification files.

- `P1`, section 1.1 (the paragraph NESTING HAS NO LIMIT) and `P1-84`: the bound, the depth count per root, and the wire stop rule
  replace the statement that no depth is refused.
- `P1`, section 6.3 and the outcomes table of 6.6: a row for a wire item at depth above `NESTING_LIMIT`, giving the file-level
  refusal and the stop.
- `P1`, section 6.3: the rule "Shallow findings" above, for the framing of enclosures.
- `P2`, section 5.1 (row `20`) and section 6.1: the reason `nesting_depth` under `exceeds_capacity`, with its code assigned at
  adoption (section 9a), and its applicability to registry version `3` and later.
- `P3`, section 6.3 (the leaf of tag `3`) and `P3-36` and `P3-112`: a leaf is an item of its root and is judged only at a depth at
  most the bound. The statement that a `triple` leaf holds leaves to any depth and that no depth is refused is removed.
- `P4` and `P8`: the decoded payload of a frame and the inner payload of a sealed frame form roots of their own, with depth counted
  from `1` at their first item, and the frame-level refusal of "Refusals", form 2.
- `P7`, section 3 (where findings stand): the file-level refusal of form 1 is the terminal finding of the read, and the frame-level
  refusal of form 2 stands at its frame. `P7`, the `end` list: a wire depth refusal gives `not_read` as above.

## Compatibility

- Writer bytes below the bound do not change.
- Inputs with a nesting depth above `1024` in a root of a registry version `3` reader change from a normal read result to a
  refusal. Writers of this generation are expected to stay below the bound; any writer that emits deeper items must be checked
  against this rule before adoption.
- Readers that declare registry version `1` or `2` keep their results (see "Registry and applicability").
- Readers that declare registry version `3` and do not implement the stop rule give a different result for the same input, so the
  stop rule is part of conformance.
- `ser-deep-list` changes from an acceptance vector to a refusal vector under registry version `3`. The specification and corpus
  change together.

## Conformance vectors

These vectors land with adoption. Each states its expected result.

- Greatest accepted depth: an item at depth `1024` decodes to its ordinary result, and the read continues after it.
- First refused depth, wire: an item at depth `1025` in a wire root yields the file-level finding with reason `nesting_depth`,
  `offset` the offset of its first byte, `length` `1`, `count` `1025`, and no `position` and no `subject`, for each of arrays,
  tags and maps.
- Mixed enclosure: depth counted across arrays, tags and maps together.
- Malformed item at depth `1025`: refused for depth, with no grammar finding.
- Shallow enclosure before the refusal: a depth-3 array whose defect is decided by its head keeps its finding; the same array with
  its defect after the refused child has no finding.
- Valid top-level item after the refused item: not read; the fold is not formed; the result is `not_read`.
- Unsized forward inputs: two inputs with an identical prefix through the refused item's first byte and different unseen tails
  produce identical immediate findings.
- Cut inputs: an input that ends after the enclosing heads but before the first byte of the depth-1025 item is `torn_tail`, with no
  refusal; the same input with that byte present is the refusal.
- Fragmentation: the whole input and the same input delivered in single-byte chunks to a forward reader give the same findings and
  the same delivered items.
- Stream with a pending frame: a frame pending when the refusal stops the read delivers none of its items and is listed nowhere.
- Decoded payload, plain: a plain frame whose decoded CBOR holds an item at depth `1025` is opaque with reason `exceeds_capacity`,
  its finding carries the frame's wire offset and length, and the wire read continues after the frame. An item at depth `1024` in the
  same payload is accepted.
- Decoded payload, compressed: the same case with `stored_compressed` gives the same result, with the depth measured after
  decompression.
- Sealed wrapper: a sealed frame whose decrypted inner payload holds an item at depth `1025` is refused at the sealed frame's wire
  extent; the outer read continues.
- Embedded root: a complete binding payload starts its root at depth `1`; a nested leaf at depth `1024` of that payload is accepted
  even when the wire item around the payload is deep; a leaf at depth `1025` within the payload is refused, with no reset at any
  nested production.
- Binary bytes: an uninterpreted binary blob at any nesting incurs no CBOR walk and produces no depth finding.
- Break: a CBOR break closing an indefinite enclosure does not count as a deeper child.
- Registry: a reader declaring registry version `2` reads the deep input without the refusal; a reader declaring `3` refuses it.
- The one-million-depth vector: refused for depth, and its result is the same in every engine.
- Shallow malformed item: reports its ordinary malformed result, unchanged.
- Writer: a writer refuses an item at depth `1025` and writes one at depth `1024`.

## Affected engines and implementation plan

All six reference engines implement the bound and exercise the boundary vectors without an uncaught exception or a process failure.
The implementation lands as a normal pull request after acceptance of this GIP, and that pull request links this document.

## Security and privacy considerations

The bound limits parser state and stack growth for unauthenticated input. The depth state is bounded independently of the input, so
an input cannot make it grow beyond the bound. The refusal reports only the depth class, the finding and the extent of the refused
bytes, with no byte content, so it does not widen what a rejected input discloses. A sealed frame's refusal is reported only after
the cipher and the commitment accept it (P8, 7.3), so it is no decryption oracle.

## Migration and milestone

No file conversion is needed. A reader that implements the previous revision accepts deep inputs that the revised reader refuses.
Readers pinned to the previous revision keep their behaviour until they adopt the revision.

## Alternatives considered

- **A `nesting_depth` field in the capacity record.** Rejected for this revision. It changes the encoding of every capacity claim,
  while a fixed bound changes only the inputs above it.
- **A recursion limit left to each engine.** Rejected. Different engines would accept and refuse different inputs, which breaks
  conformance.
- **A framing walk that resumes after the refused item.** Rejected. Delimiting the refused item needs a marker for each
  indefinite-length enclosure within it, and the bound does not cap those markers, so the walk would hold unbounded state to find
  its boundary. The stop rule keeps the state bounded and gives every reader the same result.
- **A refusal as an arrival item.** Rejected. A refusal of wire framing has no item of its own: the bytes at the refusal point are not
  delimited. The refusal is the terminal finding of the read, which the stream result already carries.
- **A length to the end of the input.** Rejected. A forward reader of an unsized input cannot produce it without draining the source,
  so two inputs with an identical prefix would give different immediate findings.
