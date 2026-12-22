---
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: CC-BY-4.0
type: Capability
id: cap:v2-source-index
title: "Version 2 source index"
description: "Admits the source index of a segment and compares each of its claims with the records that it covers, and reports each claim as verified, unverified or contradicted."
state: delivered
bindings:
  code:
    - gmeow_gts::v2::source_index
    - gmeow_gts::v2::source_index::SourceIndexClaim
  tests:
    - gmeow_gts::test_crate::v2_work_budget::a_source_index_reads_as_the_source_index_vector_states
  examples:
    - gmeow_gts::v2::source_index::SourceIndexClaim
depends:
  - cap:v2-wire-reader
---

# Version 2 source index

## Purpose

A source index lets a reader find the content that a segment holds for a source without reading the rest of the segment. A reader that trusts the index without checking it can be misled, so each claim of the index is compared with the records that it covers before it is reported.

## Contract

**Admission.** A `source_index` content record and its payload are admitted only when every range is in bounds, the entries are in order without repetition, and the encoding is the deterministic one. Otherwise the reader reports the malformation with its reason: out of range, unordered or repeated, or not deterministic.
<!-- raf:tested-by gmeow_gts::test_crate::v2_work_budget::a_source_index_reads_as_the_source_index_vector_states -->

**Comparison.** The reader derives each of the six key families from the records that the index covers and compares the derived keys with the posted keys. A claim whose posted keys differ from the derived keys is contradicted.
<!-- raf:tested-by gmeow_gts::test_crate::v2_work_budget::a_source_index_reads_as_the_source_index_vector_states -->

**Verdicts.** Each claim is reported as verified, unverified or contradicted. A claim that passes the comparison is verified. A claim whose covered records lie behind a sealed or unknown frame is unverified, because the reader cannot read those records. A contradicted claim is reported with the finding `index_claim_failed`.
<!-- raf:tested-by gmeow_gts::test_crate::v2_work_budget::a_source_index_reads_as_the_source_index_vector_states -->

## Usage

A reader reaches a source index as a frame of the segment, after the frames before it. The read reports each claim as a `gmeow_gts::v2::source_index::SourceIndexClaim`, with its segment, its position, its family and its verdict, beside the fold state of the segment. The reader does not change the content that the index covers.

## Examples

The shared source-index cases cover four outcomes. A segment whose index matches its records in all six key families reports each claim verified. An index that reaches a frame of an unknown type reports its claims unverified. An index whose claim is contradicted by the records it covers reports `index_claim_failed`. An index that breaks the admission rules reports the malformation with its reason and offset.

## Constraints

- The index never makes a claim verified that the covered records do not support. A claim behind a sealed or unknown frame is unverified, not verified.
<!-- raf:tested-by gmeow_gts::test_crate::v2_work_budget::a_source_index_reads_as_the_source_index_vector_states -->
- A contradicted claim does not remove the records it covers from the read, and it does not change the verdict of any other claim.
<!-- raf:tested-by gmeow_gts::test_crate::v2_work_budget::a_source_index_reads_as_the_source_index_vector_states -->

## Explanation

The comparison checks the index against the records, not against the index alone, so a damaged or forged index is reported rather than trusted. The keys are derived in the order the specification fixes, so two readers of one file compare the same keys and report the same verdicts. [P5](../v2/P5.md)

## Verification

One test reads each case of the shared source-index vector and compares the fold states, the findings, the verified items and the unverified claims with the recording. The test fails on any difference.

<!-- raf:generated:verification-matrix -->
| Item | Kind | Section |
| --- | --- | --- |
| `gmeow_gts::test_crate::v2_work_budget::a_source_index_reads_as_the_source_index_vector_states` | test | [Contract](#contract), [Constraints](#constraints) |
| `gmeow_gts::v2::source_index::SourceIndexClaim` | doctest | [Usage](#usage) |
<!-- raf:generated:end -->
