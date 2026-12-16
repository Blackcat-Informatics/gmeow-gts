<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Queryable snapshots

The public suites exercise the registry version 3 assignments of [P10](../../../docs/v2/P10.md).
Resolve an input filename relative to its suite unless its case specifies another base.
For a range operation, compare the selected identity, physical reads, verified blocks, rows and outcome under the recorded limits.

| Suite | Inputs and expected results |
|---|---|
| [Publication](snapshot-publication/discovery.json) | Standalone and appended releases, selectors, compaction, cold and observed closes, and physical reads through four P4 transports. |
| [Publication locator](snapshot-publication/locator.json) | Whole and fragmented reads of a complete close, a torn marker, misplaced markers, wrong distance, and a root at and above the decode limit. |
| [Release-scoped RDF cards](snapshot-release-card/INDEX.md) | Inspect two historical operation descriptions, resolve their distinct P3 module bindings, and verify both P4 assets after discovery. |
| [Projection fidelity](snapshot-projection-fidelity/INDEX.md) | Named state, public variants, canonical blank positions, source-loss counts and strict RDF conversion outcomes. |
| [Native layout](snapshot-native-layout/cases.json) | Dictionary lookups, ordered scans, named graph counts, inline and pageable roots, false orders and missing deciding leaves. |
| [Budget boundaries](snapshot-budget/INDEX.md) | Admitted and refused reads under cold, observed and cached starting conditions. |
| [Immutable shard sets](snapshot-shards/cases.json) | Global and member bindings, translated blank positions, gaps, overlaps, joins, partial rows and verified absence. |
| [Derivation and release checkpoints](snapshot-authority/INDEX.md) | Local reconstruction, grants scoped to the offered layout, signed statements, historical and conflicting releases. |
| [Compound query evidence](snapshot-query-evidence/INDEX.md) | Multiplicity, correlated scans, count bounds, witnesses and deciding absence proofs. |
| [Paged query descriptors](paged-descriptors.json) sha256:de413508bfb4b113704f20c268292c2060946460a648802ace91400add7fe2d6 | Role 2 trees, source controls, graph queries, inverse maps and withheld continuations under P10 §§7–9. |
| [Snapshot descriptors](snapshot-descriptors/INDEX.md) | Paged catalog discovery, stale bindings, core scans, scoped planner estimates and progressive count bounds checked against the selected dataset. |

The publication, native layout, shard and descriptor generators in `python/scripts/` record their inputs and derived identities.

For the forward publication check, append the one-offer catalog to the 998-byte layout in
[`standalone.bin`](snapshot-publication/standalone.bin). Repeat with the 346-byte source before the layout in
[`published.bin`](snapshot-publication/published.bin). A write-only destination that accepts seven bytes per call
produces the same bytes and the same `first_publication` pin in both cases. The three output units are the 11-byte
opener, the 453-byte catalog page and the 349-byte close with locator. The publisher keeps up to three selector entries
per admitted offer and emits one encoded catalog page at a time. The encoded page ceiling is 4,096 bytes and the
closing suffix ceiling is 429 bytes.

Split each file at every byte boundary and feed the two fragments to the same forward reader. The first publication
event occurs at the exclusive end of the complete locator, byte 1,811 standalone and byte 2,157 appended. An interruption
inside the commit or locator leaves the event pending until the remaining bytes arrive. The event identifies the
publication. Source certification and proofs for individual queries have their own checks. [Publication expectations](snapshot-publication/discovery.json)
The projection, locator and compound-query expectations follow from the rules of P1, P2, P3, P7 and P10.
