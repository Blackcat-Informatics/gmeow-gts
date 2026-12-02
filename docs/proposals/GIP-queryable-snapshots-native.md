<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Native indexes for queryable snapshots

**Decision status:** `proposed`. This extension of the [queryable-snapshots GIP](GIP-queryable-snapshots.md)
adds snapshot object version 2. It uses P1's deterministic encoding, unit digest and unsigned integers.
The snapshot version and codes below are local to the object. A snapshot version 1 reader applies its existing
`unsupported/version` procedure. This native layout has its own adoption decision and conformance claim.

## 1. Manifest

All offsets are relative to the object. Each located range must have positive length and end at or before the
first byte of its parent block. Check the extent as `offset <= parent_start` and `length <= parent_start - offset`.
A file ends with the parent GIP's 33-byte trailer, and its manifest ends at the trailer. The caller pins the
unit digest of the manifest and supplies trust in the derivation of the named source, projection and audience.

```text
manifest = [1, 2, source, projection, audience, dataset, layout,
            dictionary: root, graphs: root, orders: list([order, root]),
            required: list(uint), advisory: list(uint)]
source     = [1, state: digest]
projection = [1, variant: uint]                 ; 1 visible, 2 whole
audience   = [1]                                ; public
dataset    = [quad_count: uint, dataset_digest: digest]
layout     = [page_rows: uint, fanout: uint]    ; at least 1 and 2 respectively
root       = [count: uint, height: uint, located]
located    = [identity: digest, offset: uint, length: uint]
digest     = bytes                              ; exactly 32 octets
```

`source`, `projection`, `audience` and `dataset` carry the values of §§4.1 and 4.6 of the parent GIP.
Orders are nonempty and strictly increasing by code. Each advertised order contains exactly `quad_count` rows.
A native-layout implementation supports every base order below. A query for an omitted order is `unsupported/order`.
A law, variant or audience outside the reader's declared claim gives the corresponding parent outcome.
Required and advisory extension codes are strictly increasing positive unsigned integers, and their sets are disjoint.
This revision assigns no extension codes. An unknown required code gives `unsupported/capability` before any
index read. A reader ignores an unknown advisory code. Neither list adds fields to this manifest.

## 2. Dictionary and identifiers

The dictionary contains every distinct term of the projected quads and empty named graphs, including recursively
all components of triple terms. Assign ranks starting at 1 in the semantic term order of parent §4.2.
Zero denotes the default graph only. Every term ID, count, ordinal, offset and length uses the complete P1
`uint` domain below 2^64. An ID is local to its manifest.

A scalar dictionary record is the corresponding snapshot term of parent §4.2. A triple record is
`[4, depth, subject_id, predicate_id, object_id]`. Each component ID is positive and precedes the triple.
The depth is one plus the maximum component depth, with scalar depth zero. Compare tags and scalar fields
as in §4.2. Compare triples by depth and then the three IDs in order. These compact keys order the terms
identically to §4.2 because component ranks already follow semantic order.

A dictionary leaf stores consecutive records. For ID-to-term lookup, descend by the zero-based ordinal
`id - 1`, then expand component references under the same pin. For term-to-ID lookup, resolve the components
of a triple first and search by its compact key. A known absent component proves absence of the outer triple.
The first leaf ordinal plus the matching entry's zero-based position plus one gives its ID.
Use the authenticated directory's first keys to prove absence before, between or after entries.
An unavailable necessary dictionary block yields an incomplete lookup. Readers can retain a DAG of
terms with shared components and charge explicit materialization to their output budget.

## 3. Graphs and quad orders

The graph inventory holds one pair `[graph_id, quad_count]` for every named graph, in increasing dictionary
ID order. Store zero for an explicitly empty graph. The inventory excludes ID zero. The default graph exists
even if it holds no quad. An absent named graph has no inventory entry. A graph variable ranges over named
graphs only. An unconstrained dataset pattern can include the default graph.

| Order code | Key components | Family |
| --- | --- | --- |
| 1 | subject, predicate, object, graph | 2 |
| 2 | predicate, object, subject, graph | 3 |
| 3 | object, subject, predicate, graph | 4 |
| 4 | graph, subject, predicate, object | 5 |

Compare quad keys as tuples of unsigned integers. In every order, the graph component ranges from zero to
the dictionary count, and the other three components from one to that count. A quad appears once in every
advertised order. An ordered iterator emits matches in the requested order and preserves the same
`(subject, predicate, object, graph)` tuple on output regardless of the physical permutation.

## 4. Page and directory construction

Construct one tree for the dictionary (family 0), one for named graphs (family 1), then one for each
advertised order in manifest order. Write each tree whole before the next. A `key` is a compact dictionary
record for family 0, a named graph ID for family 1, or a full permutation key for a quad family.

```text
page      = [3, family: uint, records: list(record)]
directory = [2, family: uint, height: uint, children: list(child)]
child     = [first_ordinal: uint, first_key: key, located]
```

Sort the entries by their family key. Split them into consecutive groups of `page_rows` with just the last
group possibly shorter. An empty family has one empty page. Write the pages from left to right, then write
directories of successively increasing height. Each directory contains the next consecutive group of
`fanout` children, with just the last group of that level possibly shorter. Stop as soon as one block
remains. A page has height zero. A directory's children all have height one below its own.
Write each block as one deterministic CBOR record and name its exact bytes by the P1 unit digest.

`first_ordinal` is the zero-based position of the first entry of the child in the entire family.
`first_key` is that entry's key. Both child ordinals and child keys strictly increase. The next sibling
supplies the exclusive upper ordinal and key. The last child inherits its parent's upper bounds. The
first child starts at its parent's first ordinal and first key. At the root the first ordinal is zero,
the upper ordinal is the root count, and there is no upper key. Parent counts and layout determine
the number of rows in each leaf and the number of children at each level. A one-page tree uses the
page itself as its root. Only an empty root page has no first key.

A dictionary or graph page stores its unmodified records. A quad page starts with one full key
`[a,b,c,d]` if nonempty. For each successor store `[k, suffix...]`, where `k` is the length of
the longest common prefix with the preceding decoded key, from zero through three. Append the
remaining `4 - k` components. Prefix state resets at every page. Reject a nonmaximal prefix, a repeated
or descending key, a wrong width or an ID outside its domain. A page of `n` rows expands to exactly
`4n` integers, independent of the dictionary and of adjacent pages. The manifest follows the trees.

The writer certifies by rebuilding the projection from the named state under parent §4.7 and comparing
the manifest identity after reconstructing this entire layout, with the same orders, layout and features.
This verifies the dictionary and the count of every named graph, including those with no quad, and
checks the completeness, order, uniqueness and scope of every permutation. Unknown required extensions
preclude this certification. An endorsement of physical bytes alone cannot certify derivation.

## 5. Range reads and outcomes

Admit the fixed trailer, manifest and necessary blocks under parent §4.9, including both manifest limits.
Each use of a block requires its authenticated extent, exact requested length, digest, deterministic
record, expected family and level. Check the visited node's ordinal coverage, count, increasing keys,
inherited bounds, and first-key claim. Report verification failure on malformed structure, size,
identity, count, order, extent or fence. A reader may cache verified bytes for reuse within the pinned
representation. The caller can separately bound physical requests, returned rows and expanded term data.

For a prefix of a quad key form the inclusive low and high keys by completing it with zero and 2^64 − 1
respectively. For a named-only graph lookup in graph-leading order, intersect this interval with graph
IDs at least one. Descend into every child whose half-open key interval intersects the resulting interval.
Apply all remaining bound slots and the named-only restriction to rows. An unimplemented operation is
`unsupported`. A successful dictionary lookup returns the ID, a reverse lookup returns its snapshot term,
and graph enumeration returns `(graph_id, count)` pairs in rank order. A permutation scan returns its
matching ID quads in the order selected. A verified lookup or scan with no match returns `absent`.
Only a verified deciding path may prove that a bound term or key is absent. All fetched
pages must agree with their certified fences for exact results. A missing necessary block yields
`incomplete` with its expected identity, with evidence for verified blocks and any rows already established.
Withholding a continuation prevents a complete aggregate or proof of absence.

The threat, trust and disclosure assumptions of the parent GIP apply. Fence keys, dictionary terms and
graph counts disclose public source information. The number of range reads for a high-degree reverse
lookup includes all matching pages and their ancestors. A cold lookup follows bounded directory blocks.
The whole inventory can grow beyond `bytes_per_block` without increasing the manifest in proportion.

The [worked fixture](../../vectors/v2/proposals/snapshot-native-layout/cases.json) records the input
state and projection, term-ID bijection, counts, rows, range refusals and extension outcomes. Its
[generator](../../python/scripts/gen_native_snapshot_vectors.py) reconstructs it from the projected source.
An alternate fixture replaces a row in the object-leading order and rebuilds every affected digest.
Its authenticated pages pass local checks, but that order disagrees with the named source and fails certification.
The full-width integer cases exercise decoding and checked extent arithmetic independently of allocating an object
of that length. Resolving a term ID still requires a corresponding entry in a certified dictionary.
