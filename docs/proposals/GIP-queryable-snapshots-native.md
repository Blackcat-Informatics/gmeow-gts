<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Native indexes for queryable snapshots

**Decision status** — proposed. This layout extends the [queryable-snapshots GIP](GIP-queryable-snapshots.md).
A publication locates a native layout manifest that binds its projection to a dictionary, named graph
inventory and ordered quad indexes. All are native GTS frames. The layout has its own adoption decision.

## 1. Manifest and frame references

Every manifest, directory and page in this layout is a registry version 3 snapshot frame (type 19) with
role 2. Write the decoded deterministic P1 payload as `E([2, body])`. The public publication binding
identifies the source state and projection variant and authenticates the layout manifest by a child
reference. The manifest identifies the layout revision, its complete set of families and the projected
dataset digest. A dataset selector MUST agree with that digest.

```text
manifest = [0, 1, projection_root: digest, term_count: uint, quad_count: uint,
            named_graph_count: uint, families: list([family: uint, storage])]
storage  = located / [3, records: list(record)]
located  = [payload_digest: digest, backward_distance: uint, encoded_length: uint, decoded_length: uint]
digest   = bytes                                  ; exactly 32 octets
```

Compute `projection_root` as the P3 §8 content digest of the P3 §10a.5 import of the selected
pair `(Q, G0)`. Compute `payload_digest` over the decoded payload using the P1 payload hash context.
For a parent frame beginning at `p`, require `0 < encoded_length <= backward_distance <= p`.
The child begins at `p - backward_distance`. It occupies exactly `encoded_length` bytes and declares
exactly `decoded_length` decoded payload bytes. These checks also apply to the publication's reference
to the manifest. Verify the decoded role and body tag expected at each child.

Families appear once each, strictly increasing by code. Every manifest carries families 0 through 5.
A publisher may additionally supply families 6 through 10. Readers implementing this revision understand
all eleven codes. An explicit request for an omitted order yields `unsupported/order`; an ordinary pattern
can use another certified order. Other codes need a separate layout revision or extension with its own
coverage rules. Each family has its own pageable root. A manifest contains at most eleven family entries.
A family with one page may embed its records as `[3, records]`. These records follow exactly the leaf
rules of that family. The verified manifest supplies all their evidence. A reader performs no additional
read or block charge for them. A located root uses the four-field reference above. The decoded payload
`E([2, manifest])` MUST fit in 4,096 bytes, including every inline entry. Readers check the declared
decoded and encoded lengths against the format and caller limits before fetching or allocating for the
manifest. A declared decoded length above the format maximum fails structure, even with a larger
caller budget. A smaller caller budget yields incomplete for capacity.

## 2. Dictionary and identifiers

The dictionary contains every distinct term of the projected quads and empty named graphs, including recursively
all components of triple terms. Encode each blank from the P3 §8 canonical position in the labelled
import as `[3, E(position)]`, with the second field a byte string. Use one labelling for the dataset. Assign ranks starting at 1 in the semantic term order of parent §4.2.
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
| 5 | subject, object, predicate, graph | 6 |
| 6 | predicate, subject, object, graph | 7 |
| 7 | object, predicate, subject, graph | 8 |
| 8 | graph, predicate, object, subject | 9 |
| 9 | graph, object, subject, predicate | 10 |

Compare quad keys as tuples of unsigned integers. In every order, the graph component ranges from zero to
the dictionary count, and the other three components from one to that count. A quad appears once in every
advertised order. An ordered iterator emits matches in the requested order and preserves the same
`(subject, predicate, object, graph)` tuple on output regardless of the physical permutation.

For a point pattern with a set of bound slots, an order supplies a complete bound prefix if those
slots occupy its first positions in any sequence. A writer offering the four required orders plus
GPOS and GOSP supplies such a prefix for every subset of the four slots. Exactly six permutations
are necessary for this property because the six distinct pairs each need their own two-slot
prefix. The four three-slot sets occur as SPO, GSP, GPO and GOS. A reader can choose an advertised
order with the longest bound prefix, taking recorded costs, requested output order or cached paths
into account. Without GPOS or GOSP a fixed graph and predicate or a fixed graph and object can
require scanning a larger one-slot interval and testing the other slot in each candidate row.

## 4. Page and directory construction

Construct one tree for each advertised family. A `key` is a compact dictionary record for family 0,
a named graph ID for family 1, or a full permutation key for a quad family.

```text
page      = [3, family: uint, records: list(record)]
directory = [2, family: uint, height: uint, children: list(child)]
child     = [first_ordinal: uint, first_key: key, located]
```

Sort the entries by their family key. Partition them into consecutive nonempty pages. An empty family
uses one empty page. Build directories over consecutive child intervals. A directory has height 1
through 64 and at least one child. Its children have height one below its own. A page has height zero.
A directory at the root has at least two children. Writers choose page divisions and fanout under their
encoded and decoded block limits. Write every child before the parent that locates it. A writer can emit
complete frames to a forward-only output and retain the child summaries needed for the next level.

`first_ordinal` is the zero-based position of the first entry of the child in the entire family.
`first_key` is that entry's key. Both child ordinals and child keys strictly increase. The next sibling
supplies the exclusive upper ordinal and key. The last child inherits its parent's upper bounds. The
first child starts at its parent's first ordinal and first key. At the root the first ordinal is zero,
the upper ordinal is the root count, and there is no upper key. Use `term_count`, `named_graph_count` or
`quad_count` as the root count for dictionary, inventory or quad orders respectively. The inherited ordinal
bounds determine how many records a subtree covers. A one-page tree uses the
page itself as its root. Only an empty root page has no first key.

A dictionary or graph page stores its unmodified records. A quad page starts with one full key
`[a,b,c,d]` if nonempty. For each successor store `[k, suffix...]`, where `k` is the length of
the longest common prefix with the preceding decoded key, from zero through three. Append the
remaining `4 - k` components. Prefix state resets at every page. Reject a nonmaximal prefix, a repeated
or descending key, a wrong width or an ID outside its domain. A page of `n` rows expands to exactly
`4n` integers, independent of the dictionary and of adjacent pages. The manifest follows the trees.

An independent certifier rebuilds the selected projection and dictionary order, expands every
advertised family and compares it with the independently sorted source entries. Check the digest of
the projected dataset, dictionary rank bijection, explicit empty graph inventory, counts and every
permutation for order, completeness and uniqueness. Writers can choose different page divisions for
the same projection. Certification applies to the verified publication and its particular layout.

## 5. Range reads and outcomes

Before reading the manifest or any descendant, validate the native reference against its parent
and available resource budgets. Charge both encoded frame extent and decoded payload length before I/O.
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
Three deciding paths can avoid reading unrelated leaves. A verified dictionary miss excludes
every quad containing the term. A certified inventory count of zero excludes all quads in that graph.
A verified directory excludes child intervals disjoint from the bound key interval. If the key falls
inside an interval and its leaf is withheld, a missing row cannot be inferred from the preceding page. All fetched
pages must agree with their certified fences for exact results. A missing necessary block yields
`incomplete` with its expected identity, with evidence for verified blocks and any rows already established.
Withholding a continuation prevents a complete aggregate or proof of absence.

The threat, trust and disclosure assumptions of the parent GIP apply. Fence keys, dictionary terms and
graph counts disclose public source information. The number of range reads for a high-degree reverse
lookup includes all matching pages and their ancestors. A cold lookup follows bounded directory blocks.
The whole inventory can grow beyond `bytes_per_block` without increasing the manifest in proportion.

The `tiny-inline` and `tiny-located` fixtures represent the same selected source and include the same
explicitly empty graph. Its verified inventory entry proves the named graph exists. Its zero quad
count decides a quad scan bound to that graph without accessing
a quad family. Withholding the inline manifest or the separate inventory leaf respectively prevents
that conclusion. The corpus uses deliberately small pages and fanout to exercise cross-page boundaries.
Writers may use larger pages, coalesced reads or P1 compressed storage according to resource limits.

The [worked fixture](../../vectors/v2/proposals/snapshot-native-layout/cases.json) records the input
state and projection, term-ID bijection, counts, rows and withheld continuation. Its
[generator](../../python/scripts/gen_native_snapshot_vectors.py) reconstructs it from the projected source.
Each artifact starts with its registry version 3 header and ends with the role 2 manifest. This layout
fixture supplies the native prefix to the publication and discovery fixtures. An alternate fixture
replaces a row in the object-leading order and rebuilds every affected digest.
Its authenticated pages pass local checks, but that order disagrees with the named source and fails certification.
The full-width integer cases exercise decoding and checked extent arithmetic independently of allocating an object
of that length. Resolving a term ID still requires a corresponding entry in a certified dictionary.

## 6. Fixed-graph access costs

The [six-order fixture](../../vectors/v2/proposals/snapshot-native-layout/graph-scoped.bin) uses the four required orders plus GPOS and GOSP on the same projected dataset as the seven-order fixture. Both the graph-predicate and graph-object equality intervals cross leaf boundaries. The [worked cases](../../vectors/v2/proposals/snapshot-native-layout/cases.json) record their exact rows and the retained rows when a deciding leaf is withheld.

Run `python python/scripts/measure_snapshot_graph_orders.py` in the repository's Python environment to reproduce the larger comparison. It constructs a P3 source of 32,768 distinct quads, equally divided between two named graphs. Each graph has a frequent predicate and object. The selected two-slot intersections have zero or one row. The uncompressed native layouts use 256 rows per leaf and at most 16 children per directory. Each lookup starts with a trusted manifest location and bound ranks, reads the manifest and every deciding frame once per visit, and compares its result with a direct scan of that source. Discovery, initial certification, term lookup and network latency are outside these measurements. The reported path uses the fewest transferred bytes among the measured orders starting in a bound slot. [Measurement program](../../python/scripts/measure_snapshot_graph_orders.py)

| Available orders | Layout bytes | GP, zero rows | GP, one row | GO, zero rows | GO, one row |
| --- | ---: | ---: | ---: | ---: | ---: |
| Four required | 2,004,266 | 70 / 109,067 | 72 / 111,502 | 70 / 125,190 | 70 / 125,189 |
| Four plus GPOS and GOSP | 2,404,876 | 4 / 3,409 | 6 / 5,786 | 4 / 3,664 | 4 / 3,664 |
| Four plus SOPG, PSOG and OPSG | 2,752,112 | 70 / 109,211 | 72 / 111,646 | 70 / 109,015 | 72 / 111,840 |
| All nine | 3,152,722 | 4 / 3,553 | 6 / 5,930 | 4 / 3,808 | 4 / 3,808 |

Each query cell gives physical requests and requested bytes. The four-order and seven-order layouts examine 16,384 to 16,640 leaf rows per query. With GPOS and GOSP the queries examine 256 to 512 rows. All four layouts produce the same answers.
