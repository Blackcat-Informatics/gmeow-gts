<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Publish registry version 3 with generation 2

**Decision status** — `proposed`. This proposal fixes the registry boundary for
conformance claims in document version 2.0 under [governance](../GTS-GOVERNANCE.md).

## Decision for publication

Publish exactly the [P2 §9b assignments](../v2/P2.md#9b-registry-version-3) and
their §9a log with generation 2, including the [unit substring index](GIP-string-index.md)
and the six [source index families](GIP-source-index.md).
Complete the substring review and [filter comparison](GIP-query-acceleration.md#filter-comparison-before-publication)
before publication. Review all source postings, covered intervals and
reader plans. P10-local descriptors have a separate capability claim. Preserve all earlier codes, labels and meanings.
Defer any further core allocation, withdrawal or retirement to the next
registry version. Apply [P7 §5](../v2/P7.md#5-conformance) in full to version 3.
Snapshot evidence and working state operations remain separate claims. Continuing
to collect additions in the same version would leave no stable target for these
readers. A partial registry claim would prevent comparison across implementations.

## Compatibility and review

Closure itself changes no encoded value. The two query index proposals add optional
frames, mandatory reader support and shared corpus cases. Existing files require no conversion. Retain the archived
reader contract for draft files with standalone Ed25519. Recheck the X-Wing publication
record at release under P2 §9. Closure grants no trust in a signer, a snapshot, a
runtime or an external standard.

For each of Rust, Python, Go, TypeScript, Kotlin and Smalltalk, compare the declared
reader version and capacities against the [corpus](../../vectors/v2/README.md).
Exercise version boundaries for P1 references, nesting, P5 indexes, substring probes, source selection and summaries,
P8 sealed snapshots and the P10 through P12 carriers. Compare all three accesses
where applicable. Keep older-reader outcomes and check unsupported values under
P2 §7. Only an implementation meeting all P7 prerequisites can claim
version 3.
