<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Scoped snapshot descriptors and optional index descriptors

**Decision status** — `accepted` for the descriptor carriage, catalog, acceptance rules, scoped planner statistics and progressive graph summaries. A descriptor is an optional metadata body that can speed a query, bound a count or describe a snapshot. It never changes a core scan. [P10 §4.7](../v2/P10.md#47-snapshot-descriptors) and [P10 §8.6](../v2/P10.md#86-descriptor-catalog)

**Decision status for paged queries and inverse maps** — `accepted`
for document 2.0. [P10 §8.7](../v2/P10.md#87-paged-query-descriptors)
defines paged label and token postings, planner statistics, term
domains, value ranges and directed reachability. [P10 §9](../v2/P10.md#9-immutable-shard-sets)
defines the optional inverse blank map. The query interface retains
its existing binding and distinguishes candidates, estimates and
verified exclusions. The codes belong to P10. No P2 value changes.

## Worked exchange

The [descriptor corpus](../../vectors/v2/P10/snapshot-descriptors/INDEX.md) holds logical cases for acceptance and byte vectors for the catalog. The two packings hold the same entries in one leaf and in several leaves, so a lookup reads a different number of pages and returns the same descriptor. Withholding the catalog leaves a descriptor lookup incomplete while the core scan reads only the manifest and returns its rows. An assertion for another manifest, another source state or another payload does not match the selected binding, and the core result stands. A catalog whose secondary entry disagrees with its primary entry on the payload digest or on the decoded length is rejected before any payload is read.

## Admission and compatibility

Single-block postings cannot carry a frequent key across several
pages. A bounded tree keeps the original normalization and lets
a reader fetch only overlapping leaves. Missing fences, omitted
continuations and inaccurate estimates can otherwise produce false
negatives. Check complete derivation, grant scope and limits under
QS-8 and QS-11 through QS-17. Graph edges, counts and term domains
disclose information about their source. Keep them within the source
audience under P8.

An inverse map avoids a full forward traversal for a global blank
absent from a member. Certify both directions together. Older readers
may use the original map form when published. A reader without the
new form reports unsupported. QS-14 governs unsupported descriptors.
Files without either addition keep their bytes. Existing profiles
and packages need no conversion.

Compare the [paged cases](../../vectors/v2/P10/INDEX.md) in Rust,
Python, Go, TypeScript, Kotlin and Smalltalk. Check fence and payload
pins, missing pages, normalization, translated joins, cycle semantics
and exact bags with and without accelerators. Keep the snapshot
capability claim separate from generic registry conformance.
