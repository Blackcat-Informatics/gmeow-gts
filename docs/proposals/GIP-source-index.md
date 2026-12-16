<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Source postings for repeated queries over the fold

**Decision status** — `proposed` for generation 2 and registry 3.
This core change adds an ordinary frame, reader checks and selection.

A graph directory locates graph runs. It cannot find the annotations
of a triple target or declarations for a typed binding. A projected
snapshot loses those distinctions. A private index is an alternative
when a file cannot carry additional metadata or needs no interchange.

## Contract

[P1 §3.2](../v2/P1.md) and [P2 §9b](../v2/P2.md#9b-registry-version-3)
define the optional `source_index` frame, family and revision tables,
and finding 18 reason `source_index`. Require all six families in a
registry 3 reader. [P5 §4.7](../v2/P5.md#47-source-indexes) defines
their posting lists, dense bitmaps, omission checks and work bounds.
[P7 §3.9c](../v2/P7.md#39c-source-occurrence-selection) specifies the
additive selection interface. P3 governs every fold decision.

An untrusted writer can omit a key, fabricate an ordinal, encode a huge
gap or sign a false list. Bound size before expansion. Verification and
prefix authentication are independent. Preserve P8 access boundaries
even for hashed keys. Repacking requires new occurrence evidence.

## Compatibility and qualification

Existing files and profiles need no migration. Emission changes the chain,
range and signatures. Omit the frame in canonical form. A P2-58 reader
continues past an opaque ordinary frame. Such a frame before a commit
can make the named state unavailable. Placing it after a commit preserves
that earlier state and creates an ordinary tail until another commit.
Test both positions and the [shared cases](../../vectors/v2/P5/INDEX.md)
in Rust, Python, Go, TypeScript, Kotlin and Smalltalk before publication.
Compare whole and fragmented reads, admission, findings, authorization,
plans and results with exhaustive scans. Use the
[qualification protocol](GIP-query-acceleration.md#qualification-and-adoption)
for costs. Report package and corpus revisions with each claim.
