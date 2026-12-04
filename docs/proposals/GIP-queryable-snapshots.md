<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# GIP — Certified, range-queryable snapshots of a graph state

**Decision status** — `accepted`. This core GIP adopts a native publication for certified, range-queryable projections of a selected GTS state. The same items carry a standalone publication and one appended to a source file. [P10 §§1–4](../v2/P10.md#1-purpose)

P10 §9 defines shard membership and set-wide reconstruction. P10 §10 defines a P6 derivation assertion for the offered layout and a separate checkpoint for the caller-selected release. [Shard sets](../v2/P10.md#9-immutable-shard-sets) · [Authority](../v2/P10.md#10-derivation-and-release-checkpoints)

The [recipient amendment](GIP-snapshot-recipient.md) specifies per-audience source visibility, private discovery, sealed query evidence and cache isolation under P8.

## Qualification

The public native claim covers bounded discovery, dictionary lookup, graph inventory, ordered scans and the result rules above. Record the implemented revision, claim, capacity, audience, source selector and trust input. Qualify independently produced files in both directions for a match, a verified absence, and the same query with its deciding extent withheld. Cover a non-seekable output, fragmented input and an incomplete close. For release-scoped discovery, resolve an operation from its RDF card to the module asset bound in the selected P3 state. The physical transcript must show that this lookup completes before the host fetches any executable bytes. Recipient views additionally qualify the P8 disclosure boundary for authorized readers and outsiders.

The [source fidelity cases](../../vectors/v2/P10/snapshot-projection-fidelity/INDEX.md) exercise projection and RDF conversion. The [external-layout experiments](../../vectors/v2/proposals/queryable-snapshots/INDEX.md) retain semantic inputs for comparison. Native wire qualification uses registry frames and their payload pins. Implementation claims identify the normative revision and its adopted corpus under [P7](../v2/P7.md#5-conformance).

## Cost model

### Coverage against Rete

The comparison uses the [Rete file specification at revision 46ab34e](https://github.com/caviri/rete/blob/46ab34edb346e7cf3f120d4a72cc2278b0557e6e/docs/SPEC.md). The two formats serve RDF datasets over byte ranges. Their selection, integrity and completeness rules determine what an application can conclude from the bytes it reads.

| Operation | Rete at the pinned revision | GTS public snapshot |
| --- | --- | --- |
| Cold open | The first request for generation 2 covers up to 128 KiB from the front, including the header and root. Small remote files can then be fetched whole (§4.6). | The terminal 11-byte locator identifies a close of at most 418 bytes. A reader can fetch both in one bounded suffix. It verifies the publication before following a selected manifest. [P10 §5](../v2/P10.md#5-publication-and-transport) |
| Term and quad lookup | Directory separators route a term to its dictionary chunk. Format `0x07` uses GSPO, SPOG, POSG and OSPG for the quad index (§§5–6). | Dictionary ranks belong to one layout. The same four orders are required. GPOS and GOSP add prefix access for graph–predicate and graph–object patterns. [Native layout measurements](GIP-queryable-snapshots-native.md#6-fixed-graph-access-costs) |
| Graph inventory | Generation 1 supports per-graph sections or a quad index. Generation 2 stores named graphs in the quad index (§§4.8, 6.5). | The graph inventory separately identifies explicitly empty named graphs. A missing deciding block leaves the query incomplete. [Projection cases](../../vectors/v2/P10/snapshot-projection-fidelity/INDEX.md) |
| Metadata and discovery | A front-region dataset card and build record describe the file. Optional label and text indexes support lookup (§§4.4, 6.3–6.4). | Select a committed state, resolve an RDF card in that state, and verify its bound asset separately. Optional descriptor catalogs identify label and text indexes and their coverage. [Release-card case](../../vectors/v2/P10/snapshot-release-card/INDEX.md) · [Descriptor cases](../../vectors/v2/P10/snapshot-descriptors/INDEX.md) |
| Summaries | Community and schema pyramids support progressive browsing and aggregate information (§7). | Planner samples supply estimates. Independently located graph levels can certify count bounds for stated features. Exact core scans and bag results retain their own evidence requirements. [P10 §8.6](../v2/P10.md#86-descriptor-catalog) |
| Partitioned lookup | Rete describes directories and independently addressable regions inside a file. Its access protocol routes requests through that file's roots (§§4.2–4.6, 9). | A shard set commits to multiple publications, a global partition and blank-node translation. An unavailable intersecting member can prevent verified absence. [Shard-set cases](GIP-snapshot-shards.md#worked-exchange) |

The Rete column describes its published format. The request and build measurements below exercise GTS.

### Requests and workspace

For a cold point lookup in a certified search tree of height `h`, with the root already located and one independently retrieved block per level, an uncached descent takes at most `h + 1` block reads. Inline entries are covered by the manifest read. Term resolution, publication discovery, certification and checkpoint acquisition have separate costs. A range scan visits the union of the deciding paths, sharing common ancestors. Its output costs at least the bytes of the rows the caller actually materializes. Smaller blocks reduce overfetch. Larger blocks or coalesced ranges can reduce round trips at the cost of more transferred or decoded bytes. Record both on the same query and evidence outcome.

A forward-only output needs no seek or backpatch. Sorting arbitrary input and canonical labelling still require workspace or external storage. A streaming reader that promises later random access must retain or reacquire the required blocks. Any memory bound must identify the retained state, requested operation, block and output budgets, and external storage assumptions.
