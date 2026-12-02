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

For a cold point lookup in a certified search tree of height `h`, with the root already located and one independently retrieved block per level, an uncached descent takes at most `h + 1` block reads. Inline entries are covered by the manifest read. Term resolution, publication discovery, certification and checkpoint acquisition have separate costs. A range scan visits the union of the deciding paths, sharing common ancestors. Its output costs at least the bytes of the rows the caller actually materializes. Smaller blocks reduce overfetch. Larger blocks or coalesced ranges can reduce round trips at the cost of more transferred or decoded bytes. Record both on the same query and evidence outcome.

A forward-only output needs no seek or backpatch. Sorting arbitrary input and canonical labelling still require workspace or external storage. A streaming reader that promises later random access must retain or reacquire the required blocks. Any memory bound must identify the retained state, requested operation, block and output budgets, and external storage assumptions.
