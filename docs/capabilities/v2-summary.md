---
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: CC-BY-4.0
type: Capability
id: cap:v2-summary
title: "Version 2 segment summary"
description: "Admits the segment summary of a segment and compares its value-range and membership claims with the frames that it covers, and reports each claim as verified, unverified or contradicted."
state: delivered
bindings:
  code:
    - gmeow_gts::v2::summary
    - gmeow_gts::v2::summary::ClaimVerdict
    - gmeow_gts::v2::summary::SummaryClaims
  tests:
    - gmeow_gts::test_crate::v2_work_budget::a_summary_reads_as_the_segment_summary_vector_states
  examples:
    - gmeow_gts::v2::summary::SummaryClaims
depends:
  - cap:v2-wire-reader
---

# Version 2 segment summary

## Purpose

A segment summary lets a reader decide, for a segment, whether a value or a term can occur in its covered frames without reading them. A summary is only useful when a reader can tell a true claim from a false one, so each claim is compared with the frames it covers before it is used.

## Contract

**Admission.** A `summary` payload is admitted only when its grammar holds. A payload that breaks the grammar is malformed, and no claim of it is reported.
<!-- raf:tested-by gmeow_gts::test_crate::v2_work_budget::a_summary_reads_as_the_segment_summary_vector_states -->

**Claims.** A summary states up to two claims: a `value_range` claim, which bounds the values of one predicate, and a `membership` claim, which is a filter over the digests of the term occurrences of the covered frames. Each claim that is stated receives one verdict.
<!-- raf:tested-by gmeow_gts::test_crate::v2_work_budget::a_summary_reads_as_the_segment_summary_vector_states -->

**Verdicts.** A claim is verified when the comparison holds. It is unverified when the comparison cannot be made, and an unverified claim gives no finding. It is contradicted when the comparison fails: the claim is used for nothing, and the reader reports the finding `index_claim_failed`.
<!-- raf:tested-by gmeow_gts::test_crate::v2_work_budget::a_summary_reads_as_the_segment_summary_vector_states -->

## Usage

A reader reaches a summary as a frame of the segment. The read reports the claims of each summary as a `gmeow_gts::v2::summary::SummaryClaims`, with its segment, its position and the verdict of its `range` and `membership` claims, beside the fold state of the segment. A verified claim speaks for the covered frames of its summary; an unverified claim answers nothing; a contradicted claim is used for nothing.

## Examples

The shared segment-summary cases give each claim its verdict. A summary whose value range and membership filter match the covered frames reports both claims verified. A summary that states a claim the reader cannot compare reports that claim unverified and gives no finding. A summary whose claim fails the comparison reports `index_claim_failed` for it and uses that claim for nothing.

## Constraints

- A claim speaks only for the frames that it covers. A contradicted claim is used for nothing, and it does not change the verdict of the other claim.
<!-- raf:tested-by gmeow_gts::test_crate::v2_work_budget::a_summary_reads_as_the_segment_summary_vector_states -->
- A membership filter reports a digest as present only when every bit that it selects for the digest is set. A digest with any unset selected bit is reported absent by the filter, and a set bit alone never proves that a term occurs.
<!-- raf:tested-by gmeow_gts::test_crate::v2_work_budget::a_summary_reads_as_the_segment_summary_vector_states -->

## Explanation

The verdicts are computed from the frames, so a damaged or forged summary cannot make a reader skip a frame it should read. The membership test uses the positions that the specification fixes, so two readers of one file reach the same verdict. [P5](../v2/P5.md)

## Verification

One test reads each case of the shared segment-summary vector and compares the fold states, the findings and the verdicts of each claim with the recording. The test fails on any difference.

<!-- raf:generated:verification-matrix -->
| Item | Kind | Section |
| --- | --- | --- |
| `gmeow_gts::test_crate::v2_work_budget::a_summary_reads_as_the_segment_summary_vector_states` | test | [Contract](#contract), [Constraints](#constraints) |
| `gmeow_gts::v2::summary::SummaryClaims` | doctest | [Usage](#usage) |
<!-- raf:generated:end -->
