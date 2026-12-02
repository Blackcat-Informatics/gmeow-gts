<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# GIP — Certified, range-queryable snapshots of a graph state

**Decision status** — `accepted`. The change class is core. A native publication uses the same GTS v2 items in a standalone artifact and in a publication appended to a source file. The conformance claim covers a selected projection, its derivation and the evidence for a particular query.

## 1. Purpose

A static byte-range host can serve a statement, an empty named graph, or evidence that a pattern has no match. A publisher can append a publication to a forward-only output. A receiving host can inspect the RDF description of an operation, acquire its selected assets and verify a historical receipt under its original state and audience. [Application guide](../v2/GUIDE-applications.md#53-a-tool-capsule)

## 2. Format and trust boundaries

Registry version 3 adds frame type 19 (`snapshot`) and item kind 6 (`snapshot_locator`). P1 supplies deterministic encoding, storage, links and payload integrity. P2 allocates the registry codes. P3 defines the selected state, P5 commits its contributing frames and P6 supplies signatures. P7 distinguishes a whole-file read, a forward read, and a range read. A snapshot query has its own result. Recipient-specific publication additionally requires the P8 disclosure and key rules for that audience.

The [recipient amendment](GIP-snapshot-recipient.md) specifies per-audience source visibility, private discovery, sealed query evidence and cache isolation under P8.

## 3. Binding a publication

A complete read identifies the effective P3 naming commit, projection law, variant, audience, projected dataset digest, and native layout manifest pin. A committed source state belongs to the reader able to establish its run under P3 §7.2. It has no content digest. A separately reported file-fold digest applies to its observed extent. Equal projected datasets have equal dataset digests under the P3 hash and labelling assumptions. A manifest pin also commits to the selected layout. A party who knows a pin still needs a basis to trust derivation for the requested source and audience.

## 4. Native snapshot requirements

### 4.1 Publication and frame identity

A snapshot frame is ordinary, noncritical and nontransparent. Its P1 content is the empty list. Its deterministic decoded payload is `E([role, body])`. Role 1 identifies a publication root, role 2 a layout or directory block, and role 3 an authority record. It advances the ordinary chain and participates in P5 coverage. It adds no graph line, VALUES pair, binding, suppression or blob declaration to the P3 fold. A frame identifier binds its predecessor. Its P1 decoded payload pin `H_ctx(payload, E([role, body]))` can be checked independently of its chain position.

The publication grammar defines the role-1 root, selector keys, closing segment, bounded discovery and physical range access to separately declared P4 objects. P2 governs assignment of the frame and locator codes. [Native publication grammar](GIP-snapshot-publication.md) · [Registry assignments and reader behavior](GIP-snapshot-registry.md)

Children precede parents. A child reference supplies its payload pin, backward distance from the start of the parent frame, encoded frame length and decoded payload length. Check the subtraction and extent bounds before issuing the read. Copying all referenced frames with their relative spacing intact preserves the pins. Repacking may change the layout while preserving the dataset digest.

### 4.2 Snapshot terms and the key order

```text
snapshot_term = [1, iri: text]
              / [2, lexical: text, form: enum(literal_form), datatype_or_language: text]
              / [3, label: bytes]
              / [4, subject: snapshot_term, predicate: snapshot_term, object: snapshot_term]
graph         = option(snapshot_term)          ; [1] the default graph, [2, t] a named graph
quad          = [subject: snapshot_term, predicate: snapshot_term, object: snapshot_term, graph: graph]
```

A term of the projected dataset is written as follows. An `iri` is tag `1` with its text. A typed literal is tag `2` with
the form `typed` (`1` of `literal_form`) and the text of its datatype IRI. A language literal is tag `2` with the form
`language`, `language_ltr` or `language_rtl` by its direction and its language text. A triple is tag `4` with its three
components. Every text is carried byte for byte ([P3-94](../v2/P3.md#10a5-import-and-the-round-trip)). A blank node is
tag `3` with the label `E(position)`, where `position` is the final position of the node in the labelling of
`IMPORT(rdf(S, v))` ([P3 11.1](../v2/P3.md#111-the-canonical-dictionary), the label of a blank node). Section 4.3 specifies the source mapping.

THE ORDER OF TERMS. Terms are ordered by tag first, `1` before `2` before `3` before `4`, and within a tag by its key,
component by component, each text and each label compared bytewise as [P1](../v2/P1.md) defines it:

- tag `1`: the text;
- tag `2`: `(lexical, form, datatype_or_language)`, the form by its code;
- tag `3`: the label;
- tag `4`: the depth, then the subject, the predicate and the object under this order. The depth of a triple whose
  components hold no triple is `1`, and otherwise one more than the deepest component.

This is the order of P3 11.1 with every literal taken as the kind `literal`, so the storage form of a literal never moves a
term. A graph orders the default graph before every named graph and named graphs by their terms.

THE KEY of a quad in the order `spog` is `(subject, predicate, object, graph)`, compared component by component. Keys are
compared as values and never as encodings. A PREFIX of length `k` of a key is its first `k` components.

**QS-1.** A writer and a reader MUST order terms, graphs and keys as 4.2 states and MUST NOT compare their encodings.

### 4.3 Source projection and admission

**QS-2.** A source producer MUST resolve the selected commit with the requested audience and construct the two sets `(Q, G0) = rdf(S, v)` under P3 §10a. The public baseline requires both `visible` and `whole` and uses empty sealing input. A reader MUST identify an unsupported law, audience or layout. P3 §4.3 excludes permanently held rows and entries from the fold. A capacity refusal that prevents the commit naming a state makes the source unavailable. Apply labelling capacity to the projected import itself. A saturated annotation count is delivered as P3-31 specifies and its selected annotation gives one candidate quad. [Projection fidelity and strict RDF admission](GIP-snapshot-projection-fidelity.md)

**QS-3.** A writer MUST label the reachable terms and lines of `IMPORT(Q, G0)` for the dataset digest and blank positions. For a blank carried from the selected run, use its P3 source identifier `E([ordinal,label])` when L1 needs a source identifier. Derive nested-term node sources using P3 §6.2a. Every occurrence of a blank in the projection uses the same position, including occurrences in nested triple terms and in graph names. The canonical sequence is invariant under blank renaming. Within an automorphism orbit a particular source node's position can change under renaming. A client resolving source blank labels therefore needs the selected run and its projection mapping. [L1, property I5 and canonical map](../v2/L1.md) · [Twin cases](../../vectors/v2/proposals/snapshot-projection-fidelity/twins.json)

### 4.4 Publication and discovery

**QS-4.** Emit each complete payload before a parent that locates it. Put the selected publication root in its dedicated closing segment, followed by the P5 commit and snapshot locator. A forward reader MUST require the complete close at observed item boundaries before reporting the publication. A truncated append can leave an earlier observed publication usable for its own extent. It supplies no evidence of a later close. A cold EOF reader verifies the bounded suffix, exact closing grammar and commit against an immutable extent. A suffix by itself cannot prove placement at a top-level item boundary in arbitrary bytes.

**QS-5.** The publication MUST bind its source, projection, variant and audience to the manifest it offers. For public hosting, select the publication for the requested state, digest or manifest under the catalog selection rules. Historical selection requires no clock. A caller requesting freshness supplies an independently authorized checkpoint for the applicable history and audience. Withholding a later suffix can leave a historical query intact while preventing a freshness claim.

The revision-1 native layout is a role-2 manifest with pageable dictionary and graph inventory families and four required quad permutations, SPOG, POSG, OSPG and GSPO. Readers implement every defined permutation. A publisher may also include SOPG, PSOG, OPSG, GPOS or GOSP. Adding GPOS and GOSP to the four required orders gives every subset of bound quad slots a contiguous prefix range. A projected blank, its rank in this manifest and its source handle have distinct scopes. An explicitly empty named graph has an inventory entry with a count of zero. [Native index layout](GIP-queryable-snapshots-native.md)

### 4.5 Certification

**QS-6.** A certifier MUST independently rebuild the selected projection and verify the complete native layout against it. Check the dataset digest, dictionary rank bijection, graph inventory including empty names, every advertised order, all fences and counts, and full coverage without omitted or repeated entries. Physical page cuts may vary. Certification checks the rows, partitions and extents of the offered layout. A reader can use a local certification or an authorized certification for this binding and manifest pin. A signature's mathematical validity alone supplies no authority for that scope. A Merkle path to authentic bytes alone supplies no derivation evidence.

The [authority addendum](GIP-snapshot-authority.md) specifies a P6 attestation for the offered public layout and a separately authorized checkpoint for a release selected by the caller.

The [immutable shard set extension](GIP-snapshot-shards.md) defines independently pinned members, a global graph inventory and blank mapping, partition coverage and certification of the complete set.

### 4.6 Query evidence

**QS-7.** The deciding extents for a scan are those whose certified half-open key intervals intersect the requested key range. For an inclusive range `[a,b]` with `a ≤ b`, visit `[lo,hi)` exactly when `lo ≤ b` and `a < hi`, treating missing ends as unbounded. An exact fence excludes the child ending there for a point query. An independently verified dictionary miss or certified zero graph count can decide a query earlier. Preserve graph scope and apply all residual slot constraints to returned rows.

**QS-8.** Before fetching a referenced frame the reader MUST admit both its encoded extent and decoded length, including the manifest. Bound the number of requests, total transferred and decoded bytes, retained data and materialized output under caller limits. Admit additional decode units before decoding a nested transport. A range response MUST cover the requested interval of the selected representation. If its validator changes, reestablish representation and extent before following further physical offsets. A verified immutable payload may be reused for the same role and pin after rechecking applicable lengths. Scope, freshness and derivation require their own evidence.

**QS-9.** A query MUST distinguish a verified match set (`exact`), verified nonmembership (`absent`), missing deciding evidence (`incomplete`), an unimplemented capability (`unsupported`) and contradictory evidence (`failed`). A missing or over-budget manifest or deciding child prevents an exact result unless other verified evidence independently decides the query. Verified partial rows can accompany an incomplete result. Record the expected pin when known and the cause of each unresolved dependency.

**QS-10.** A transcript MUST record the requested physical interval, whether it was served, and the selected representation. For a suffix requested before length is known, record its suffix length and leave the absolute offset absent until established. A withheld close records the attempted request and supplies no verified root. Keep failed responses in the physical transcript. Only completed verification contributes evidence for the assertion it established.

A compound witness identifies the verified rows and absence proofs that establish its solution. An existential query may stop at the first such witness. A count over incomplete coverage carries a lower bound. [Compound query evidence](https://github.com/Blackcat-Informatics/gmeow-gts/blob/e202101d44bfc809a132d41984b7ac6b53b95609/docs/proposals/GIP-snapshot-query-evidence.md)

## 5. Qualification

The public native claim covers bounded discovery, dictionary lookup, graph inventory, ordered scans and the result rules above. Record the implemented revision, claim, capacity, audience, source selector and trust input. Qualify independently produced files in both directions for a match, a verified absence, and the same query with its deciding extent withheld. Cover a non-seekable output, fragmented input and an incomplete close. For release-scoped discovery, resolve an operation from its RDF card to the module asset bound in the selected P3 state. The physical transcript must show that this lookup completes before the host fetches any executable bytes. Recipient views additionally qualify the P8 disclosure boundary for authorized readers and outsiders.

The [source fidelity cases](../../vectors/v2/proposals/snapshot-projection-fidelity/INDEX.md) exercise projection and RDF conversion. The [external-layout experiments](../../vectors/v2/proposals/queryable-snapshots/INDEX.md) retain semantic inputs for comparison. Native wire qualification uses registry frames and their payload pins. Implementation claims identify the normative revision and its adopted corpus under [P7](../v2/P7.md#5-conformance).

## 6. Cost model

For a cold point lookup in a certified search tree of height `h`, with the root already located and one independently retrieved block per level, an uncached descent takes at most `h + 1` block reads. Inline entries are covered by the manifest read. Term resolution, publication discovery, certification and checkpoint acquisition have separate costs. A range scan visits the union of the deciding paths, sharing common ancestors. Its output costs at least the bytes of the rows the caller actually materializes. Smaller blocks reduce overfetch. Larger blocks or coalesced ranges can reduce round trips at the cost of more transferred or decoded bytes. Record both on the same query and evidence outcome.

A forward-only output needs no seek or backpatch. Sorting arbitrary input and canonical labelling still require workspace or external storage. A streaming reader that promises later random access must retain or reacquire the required blocks. Any memory bound must identify the retained state, requested operation, block and output budgets, and external storage assumptions.
