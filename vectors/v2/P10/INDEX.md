<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Queryable snapshots

The public suites exercise the open registry 3 revision of [P10](../../../docs/v2/P10.md).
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
| [Snapshot descriptors](snapshot-descriptors/INDEX.md) | Descriptor acceptance and byte vectors for the paged catalog: two packings, a withheld catalog, stale bindings, the core-scan fallback and secondary entries that disagree with their primary entries. |

The publication, native layout, shard and descriptor generators in `python/scripts/` record their inputs and derived identities.
The projection, locator and compound-query expectations follow from the rules of P1, P2, P3, P7 and P10.
