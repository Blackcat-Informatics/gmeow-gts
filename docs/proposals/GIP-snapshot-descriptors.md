<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Scoped snapshot descriptors and optional index descriptors

**Decision status** — `accepted` for the descriptor carriage, catalog, acceptance rules, scoped planner statistics and progressive graph summaries. A descriptor is an optional metadata body that can speed a query, bound a count or describe a snapshot. It never changes a core scan. [P10 §4.7](../v2/P10.md#47-snapshot-descriptors) and [P10 §8.6](../v2/P10.md#86-descriptor-catalog)

The inverse blank map below remains `proposed`.

## Worked exchange

The [descriptor corpus](../../vectors/v2/P10/snapshot-descriptors/INDEX.md) holds logical cases for acceptance and byte vectors for the catalog. The two packings hold the same entries in one leaf and in several leaves, so a lookup reads a different number of pages and returns the same descriptor. Withholding the catalog leaves a descriptor lookup incomplete while the core scan reads only the manifest and returns its rows. An assertion for another manifest, another source state or another payload does not match the selected binding, and the core result stands. A catalog whose secondary entry disagrees with its primary entry on the payload digest or on the decoded length is rejected before any payload is read.

## Inverse blank map (optional)

**QM-12.** A revision-2 shard set (P10, "Blank nodes, joins and certification") may declare, beside each member's forward blank map,
an inverse map from a global blank position to the member's local blank position. The inverse map is an optional acceleration under
the same certification as the forward map. It belongs to that subsection's scope and is not a descriptor: it is not carried in the
descriptor catalog.

The inverse tree has the same shape as the forward tree: native directory and page bodies with family code 0, with records
`[global_blank_position, local_blank_position]` sorted by global position and distinct within the member. The certifier checks that the
inverse tree is exactly the transpose of the forward tree: each forward record `(l, g)` has the inverse record `(g, l)`, and the counts
are equal. A member's inverse map is accepted only when that check holds, so a lookup through it never returns a row that the forward
map lacks.

A lookup of global position `g` in member `m` walks the inverse tree from its root, one page per level, to the leaf whose fences cover `g`.
It is bounded by the tree height. A found record gives the local position; a verified leaf without `g` is negative evidence that no local
blank of `m` maps to `g`. A reader without the inverse map translates candidate records under the operation limits, as P10 already
permits. The two give the same result for every query: the inverse map changes cost and never the answer. A member's inverse tree covers only
its own records. Another member may use the same global position for a different local blank, and the inverse of each member keeps
its own mapping. An absent global position in a member is an exact absence in that member, not evidence about another member.

## P10 amendment for the inverse map

The amendment applies after governance acceptance (governance section 2.2). P10's member `blank_map` becomes one of `[1]` (no blank), `[2, count, located]` (forward tree only, as now) or `[3, count, forward: located, inverse: located]` (forward and inverse trees). A reader of revision 2 that does not implement the inverse form reports the member's blank map as unsupported and does not guess.
