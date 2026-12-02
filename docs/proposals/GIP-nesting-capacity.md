<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# GIP — Bounded nesting capacity for generation 2 reads

**Decision status** — `proposed`. Change class: core (grammar admission, reader requirements and conformance corpus of P1 and P7).

## Summary

A generation 2 reader refuses an item whose nesting depth exceeds a fixed normative bound, with one typed capacity
result. Items at or below the bound keep their current results. The bound is a property of the format, not of a caller,
so that every conforming reader accepts and refuses the same inputs.

## Motivation

P1 states that nesting has no limit (P1-84 forbids a decoder from rejecting an item on the ground of its depth). The
corpus makes this concrete: `ser-deep-list` requires the same result for an item enclosed by one million array heads.
An unauthenticated input of about one megabyte then drives about one million levels of parser state. A recursive
decoder can exhaust its stack, and an iterative decoder must still accept attacker-selected linear depth. A defensive
refusal is currently non-conforming, so no reader can express one.

The change is distinct from the budgets of nested GTS documents discovered through blobs. Those budgets govern
documents; this GIP governs CBOR item nesting inside one read.

## Non-goals

- Changing the closed grammar of P1. The grammar keeps arrays, tags, maps and their admitted items.
- Changing the capacity record of P7 or the minimum capacity of an implementation. The bound is fixed, so no field is added.
- Bounding the total work of a read. That is the subject of a separate GIP.

## Normative change

**P1-84 (revised).** A decoder MUST give an item the result that its bytes have under the grammar at every depth at or
below `NESTING_LIMIT`, where `NESTING_LIMIT` is 1024. An item that stands at depth `d` greater than `NESTING_LIMIT`
MUST NOT be decoded further. The reader MUST report it with the capacity finding `exceeds_capacity` and the reason
`nesting_depth`. The refusal ends the read of that item and its enclosing frame, and it never raises an exception or
aborts the reader.

**Depth.** The depth of an item is the depth defined in P1: `d - 1` items enclose it. Arrays, tags and maps all count
as enclosing items. A head that declares a length and is cut short is counted at its own depth.

**Uniform application.** The bound applies to every item, including opaque values, malformed values and values inside
a frame whose type a reader does not know. A refusal of depth is never reported as a malformed item, and a malformed
item is never reported as a depth refusal when it is shallower than the bound.

**Order of checks.** The depth check runs before the grammar of the item is examined. An item that is both too deep and
malformed is refused for depth.

## Compatibility

- Writer bytes below the bound do not change.
- Inputs with a nesting depth above 1024 change from a normal read result to the capacity refusal. Writers of this
  generation are expected to stay below the bound; any writer that emits deeper items must be checked against this
  rule before adoption.
- The `exceeds_capacity` finding gains the reason `nesting_depth`. This adds one code to the existing reason table of P7.
- `ser-deep-list` changes from an acceptance vector to a refusal vector. The specification and corpus change together.

## Conformance vectors

- Greatest accepted depth: an item at depth 1024 decodes to its ordinary result.
- First refused depth: an item at depth 1025 yields `exceeds_capacity` with `nesting_depth`, for each of arrays,
  tags and maps.
- Mixed enclosure: depth counted across arrays, tags and maps together.
- Malformed item at depth 1025: refused for depth.
- The one-million-depth vector: refused for depth, and its result is the same in every engine.
- Shallow malformed item: reports its ordinary malformed result, unchanged.

## Affected engines and implementation plan

All six reference engines implement the bound and exercise the boundary vectors without an uncaught exception or a
process failure. The implementation lands as a normal pull request after acceptance of this GIP, and that pull request
links this document.

## Security and privacy considerations

The bound limits parser state and stack growth for unauthenticated input. The refusal reports only the depth class and
the finding, with no byte content, so it does not widen what a rejected input discloses.

## Migration and milestone

No file conversion is needed. A reader that implements the previous revision accepts deep inputs that the revised
reader refuses. Readers pinned to the previous revision keep their behaviour until they adopt the revision.

## Alternatives considered

- **A `nesting_depth` field in the capacity record.** Rejected for this revision. It changes the encoding of every capacity
  claim, while a fixed bound changes only the inputs above it.
- **A recursion limit left to each engine.** Rejected. Different engines would accept and refuse different inputs, which
  breaks conformance.
