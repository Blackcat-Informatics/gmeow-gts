<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Scoped snapshot descriptors and optional index descriptors

Decision status is `proposed`. A descriptor is an optional metadata body that may accelerate a query, bound a count, or
describe a snapshot for discovery. A descriptor never changes a core scan. It supplies an exact answer only through the
verification rules below. Its tokenizers and key orders follow the [Rete specification](https://github.com/caviri/rete/blob/46ab34edb346e7cf3f120d4a72cc2278b0557e6e/docs/SPEC.md)
where a kind names one, and they are restated here so that no reader needs that document.

The requirements take the label `QM-n`. On adoption they move into the part that holds snapshot metadata, with its own labels.

## 1. Terms

- A **core scan** is a pattern scan over families 0 to 5 of the native layout (`GIP-queryable-snapshots-native.md`, section 1).
- A **binding** is the tuple of the existing grammar: source state, variant (`1` visible, `2` whole, per P3 section 10a),
  audience, projected dataset digest and layout manifest pin. Two states that share a manifest pin are distinct bindings.
- A **descriptor** is a role-2 located body with a kind, a revision, a requirement, a coverage law and a served query class set.
- A **verified** descriptor is one whose payload the reader has checked against the descriptor's payload pin and whose
  coverage law the reader has checked against the source projection, or one that a scoped attestation covers (QM-4).

## 2. Carriage and grammar

**QM-8.** The P10 layout manifest of a publication carries the optional catalog reference as its eighth field: the single-layout manifest
`[0, 1, projection_root, term_count, quad_count, named_graph_count, families, descriptors]` and the set manifest
`[0, 2, projection_digest, term_count, quad_count, named_graph_count, [order, dictionary, graphs, inventory], descriptors]`.
A manifest without a catalog has seven fields, and presence is carried by arity alone. The eighth field is the two-element list
`[required_class_mask, catalog_located]`, and no tag is added. The seven-field forms are P10's manifests unchanged. The catalog never
contains the hash of the manifest that holds it, so the manifest hash is computed over a body whose descendants are already fixed. The manifest is already read for every core scan, and its pin is checked by the binding of the
root, so the catalog pointer costs no read on the base path. A reader consults the catalog only for a query that a descriptor can
serve. A core-only query, which requests no metadata, performs zero catalog reads; a metadata-aware pattern query whose required class is 1
reads the mask and, when bit 1 is set, the class-1 secondary family, so it is not core-only. The bounded default close of the publication is unchanged. A manifest
without the field is unchanged, so a publication without descriptors keeps its manifest bytes and its layout pin.

**QM-8a (paged lookup).** The catalog is a tree of role-2 pages, built as P10 builds its selector tree: at most 16 children per
page, keys in unsigned byte order, fences inherited from the parent, and a maximum height of 64. The root page's level is below 64, each child's level is exactly its parent's level minus one, and a level 0
page holds the primary keys. A reader rejects a page whose level breaks this rule before it reads the child. A page is at most 4096 bytes encoded
and decoded. For a query that a descriptor can serve, the reader reads the root and then, at each level, one page: the child whose
minimum is the greatest at or below the target key `[kind, revision]`. A missing key in a verified leaf, or below a verified
first minimum, is a verified absence: no descriptor of that kind and revision is catalogued for the binding. A leaf holds at most
16 entries and may hold fewer: a writer chooses the packing within the 16-child and byte caps, and no packing is required to place
every entry in one leaf, so a catalog of at most 16 entries may be one leaf or several. A prefix scan of the secondary family proves the required list for a class: the mask bit for the class
is checked first, so a class whose bit is clear reads only the manifest. A set bit with no secondary entry is a structure failure, not
an absence. A page whose fence range overlaps the scanned prefix is read even when it holds no matching entry. The exact cost of a prefix scan is
the number of intersecting pages visited, each read once, the manifest and root included. A catalog page holds no binding. Source state, variant and audience come from the authenticated enclosing publication selection, not
from the standalone layout bytes. A leaf descriptor
inherits the binding of the manifest that the traversal authenticated: its source state, variant, audience and dataset are those of
that manifest, and its manifest pin is that manifest's digest. A descriptor is accepted only when its binding and manifest pin match the
manifest that the traversal authenticated; a mismatch fails under QM-2. A shareable catalog may reopen under another binding. The located descriptor is then read and checked under
QM-6. A descriptor lookup reads one page for each of the `h` levels, the leaf included, and then the payload. The height `h` depends on
the packing: a single-leaf catalog has `h` equal to `1`, and a catalog of the same entries packed into several leaves has a greater `h`.

**QM-9.** A descriptor's fields are drawn from closed, versioned P10 code tables. The tables are: kind (`1` label and prefix,
`2` full-text, `3` planner statistics, `4` graph summary, `5` registered additional family), requirement (`1` required,
`2` advisory), coverage (`1` certified exclusion, `2` candidate only, `3` estimate only, `4` certified count bound), and served
query class (`1` pattern scan, `2` label lookup, `3` text search, `4` count, `5` graph summary, `6` existence). A table value that
a reader does not implement is unsupported under QM-3, and it is never malformed. A value that is not a non-negative integer, or
an array of the wrong length or shape, is malformed. P2 assigns no value of these tables, because none of them is consumed by the
frame, item or finding boundary.

**QM-9a (grammar).** The catalog entry and the descriptor payloads have the following grammar. Every array is definite-length.

Certification of a catalog checks two properties. The mask is the exact union of the classes served by its required descriptors, and the
secondary entries are exactly the projection of the primary requirements. A secondary target is compared with the primary target it projects: its coverage equals the
primary coverage, and its located payload resolves to the same identity (digest and decoded length), because relative distances
can differ between packings. A secondary target is `[coverage, located]`: its key already gives the required class, kind and revision, so the requirement is
implicit, and the complete `serves` list is read from the primary entry, the discovery point of a descriptor's capabilities. This
saves k + 2 bytes per secondary entry in the CBOR encoding for k served classes, that is k(k + 2) per descriptor, with identical
lookups and authenticated payload access. The short form is the contract. A shareable catalog can legitimately
reopen under another binding. Stale detached authority, presented under a binding it does not describe, fails the full binding check.

```text
descriptors   = [required_class_mask: uint, catalog: located]  ; the eighth field of the P10 layout manifest; absent with seven fields
catalog page  = [4, level: uint, children]                  ; role-2 body tag 4, registered by the P10 amendment of section 8
children      = list([minimum: key, target])                ; 1 to 16 entries, keys strictly ascending, unsigned byte order
key           = primary / secondary                          ; byte strings; prefix byte 1 or 2 selects the family
primary       = [1, kind, revision]                         ; the bytes 0x01, kind and revision, one byte each
secondary     = [2, served_class, kind, revision]           ; required descriptors only, one entry per served class
target        = [requirement: uint, coverage: uint, serves: list(uint), located]   ; primary keys at level 0 only
target        = [coverage: uint, located]                  ; secondary keys only: requirement and serves are the key and the primary entry
target        = located                                     ; level above 0: a page one level lower
label payload = [1, 1, entries]                             ; kind 1, revision 1
  entries     = list([key: text, subject: uint, label: text]) ; sorted by (key, subject), one entry per (subject, key)
postings      = [2, 1, scope, postings]                     ; kind 2, revision 1
  scope       = []                                          ; only the default scope is defined in revision 1
  postings    = list([token: text, subjects: list(uint)])   ; tokens ascending; subjects ascending and distinct
```

A located reference addresses its payload by backward distance from the start of the frame that holds the reference. The reader checks that the
distance is positive, that the encoded length fits before the catalog, and that the decoded length and payload digest match the
frame that the distance addresses. The catalog frame is a role-2 frame whose predecessor chain is the publication's own.

**QM-10.** Payload refinement depth, the nesting of located references inside a descriptor body, is distinct from catalog depth, the
levels of a descriptor catalog, which is at most 64 (QM-8a). A descriptor body is bounded: each nested located reference names a payload pin and the reference depth is at most
two. A reader admits the encoded and decoded length of every body before it fetches or allocates for it.

**QM-11.** An in-source card cannot contain the state that commits it or a later manifest pin, because the card is inside the
content hash. A release publication, a detached card or a scoped attestation binds to the full binding already built: source state,
variant, audience, dataset, manifest digest, and, for a delegated pruning, the descriptor payload pin.

## 3. Acceptance

**QM-2.** A binding is checked field by field against the snapshot. A difference in any field is a true mismatch: the descriptor
is rejected with the finding `binding` and is never used. A descriptor whose kind, revision or code the reader does not know is
not a mismatch. It is an unsupported requirement, and it has the finding `unsupported`.

**QM-3.** An unsupported advisory descriptor is ignored with its finding. An unsupported required descriptor makes the result
`unsupported` only for the query classes it serves. The core scans of other classes remain available.

**QM-6.** A descriptor whose payload pin fails, or whose payload does not parse, is not used. It has the finding `payload`. The
result is the core result, and a required descriptor that serves the class makes the result `unsupported`.

**QM-7.** A descriptor that a release card or discovery supplies is advisory input. It is accepted only after QM-2 and QM-6. A
card for another binding contributes nothing, with the finding `binding`.

## 4. Coverage and exclusion

**QM-4.** A delegated certification of a descriptor, where one is used, names the descriptor's payload digest and its binding;
it covers only that payload and that binding. Certified exclusion removes a row, or proves an absence, only when the reader has verified the coverage and refinement
law of the descriptor independently, or holds an expressly granted scoped attestation that covers the law, the source, the
variant, the audience, the manifest and the kind and revision. An authentic signature on the descriptor is not sufficient. A
descriptor whose exclusion is not verified or attested is treated as a candidate-only descriptor, with the finding `unverified`.

**QM-4a.** Candidate-only candidates, and estimates of a coverage-3 descriptor, are verified against the core scan before they
contribute a row. They never remove a row that the core scan returns. A planner estimate never excludes.

**QM-5.** A certified count bound is reported as a lower bound and an upper bound beside the verified lower bound. A count
from a descriptor alone is never `exact`.

**QM-C2.** When the core scan is incomplete, a verified exclusion that covers the whole of the queried extent still decides, and
yields `exact` absence. No descriptor decides a positive existence answer on an incomplete scan: a witness is a candidate, and the
kind 2 grammar has no authenticated deciding-witness form. Any other incomplete query remains `incomplete`.

**QM-C1.** For every query and every set of verified descriptors, the result with those descriptors and the result with all
disabled are equal whenever both are `exact`.

## 5. Kinds: normalization, revision and refinement

Each kind's normalization is part of its payload revision. A reader implements a revision exactly or treats it as unsupported.

- **Kind 1, label and prefix (revision 1).** Unicode behaviour uses the Unicode 17.0.0 character database,
  whose White_Space, Alphabetic, General_Category N, Cased, Case_Ignorable, full lowercase, canonical combining class, canonical decomposition and Full_Composition_Exclusion data are extracted in the
  [UCD table](../../vectors/v2/proposals/snapshot-descriptors/ucd-17.0.0.json) (SHA-256 `28b84e27f408ea9335f9f61b16c73ca7231e619d5380cae2151c8d76260da7da`). The label is the
  lexical value of a labelling literal with escapes resolved. Each run of White_Space is replaced by one U+0020 and the
  value is trimmed. The collapsed value is normalized to Unicode Normalization Form C of UCD 17.0.0 once, and then cut to at most 512
  UTF-8 bytes at a scalar-value boundary. The cut is not normalized again, so the stored label is a prefix of its NFC
  form. The key is the Unicode NFC of the full lowercase mapping of the label, which applies Final_Sigma by its
  context and is locale independent; it is not a case fold. The payload holds one entry per (subject, key), keeping the
  smallest label, sorted by (key, subject). Refinement is the prefix range of the key order. The exclusion law is that
  every labelled subject of the scope has an entry.
- **Kind 2, full-text postings (revision 1).** The lexical value of a literal is split on the scalar values that are
  not Alphabetic or General_Category N in Unicode 17.0.0. Each run is lowercased by the full mapping of kind 1, and runs
  of fewer than two scalar values are dropped. A posting is the sorted distinct subject set of a token. The payload
  carries a scope block. A reader that does not know the scope block's version treats the index as covering nothing,
  and it never prunes a query with it.
- **Kind 3, planner statistics (revision 1).** Estimate only. It orders plans and never excludes a row or answers a query.
- **Kind 4, progressive graph summary (revision 1).** Count bounds per named graph and per predicate, with the bound's coverage
  law. A bound is reported under QM-5.
- **Kind 5, registered additional family.** A family is defined by its own revision of this part. No family is defined here.

## 6. Vectors

`vectors/v2/proposals/snapshot-descriptors/cases.json` holds logical cases. Each case gives a binding, descriptors with their
verification and attestation inputs, a card if any, the core scan result, the query, and the expected outcome, value, rows, used
descriptors, findings and bounds. `python/tests/test_snapshot_descriptors.py` evaluates each case against these requirements.
Physical vectors are in `vectors/v2/proposals/snapshot-descriptors/physical/`: three segments, each a paged catalog of role-2 pages (body tag 4) of height 2 or 1, and an eight-field manifest whose families are the six core families of the native tiny dataset. The generator is `python/scripts/gen_snapshot_descriptor_vectors.py`, and `python/tests/test_snapshot_descriptor_vectors.py` reads the segments along the paged path. The Rete pin is `docs/SPEC.md` at commit
`46ab34edb346e7cf3f120d4a72cc2278b0557e6e` of the Rete repository, which is reachable and is the reference for the kind 1 and kind 2
tokenizers where a kind names it; the requirements of section 5 restate what is used. The Rete source is not vendored in this
repository. Cost qualification against the Rete features is not part of this revision.

## 7. Inverse blank map (optional)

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

## 8. P10 amendment (applied at adoption)

This part states the amendment that the adopting change to P10 applies after governance acceptance (governance section 2.2). It is
not applied to P10 by this proposal.

- **Role 2 body tag 4.** A role-2 body whose decoded payload is `E([2, body])` with `body[0] = 4` is a descriptor catalog page. The
  tag is registered in the P10 role-2 body table at adoption.
- **Manifest field.** The single-layout manifest and the set manifest of P10 section 6 and section 9 gain an eighth field, the two-element list
  `[required_class_mask, catalog_located]`, appended after the seven existing fields. A manifest with seven fields is unchanged.
- **Member blank map.** P10's member `blank_map` becomes one of `[1]` (no blank), `[2, count, located]` (forward tree only, as now) or
  `[3, count, forward: located, inverse: located]` (forward and inverse trees, QM-12). A reader of revision 2 that does not implement
  the inverse form reports the member's blank map as unsupported and does not guess.

The P10 text changes only at adoption. The physical vectors evidence the paged path of this proposal, not P10 conformance.
