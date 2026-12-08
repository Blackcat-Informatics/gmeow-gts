---
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: CC-BY-4.0
type: Capability
id: cap:v2-wire-reader
title: "Version 2 wire reader"
description: "Reads the wire observations of a version 2 file: generation dispatch and the framing of its tails."
state: delivered
bindings:
  code:
    - gmeow_gts::v2::reader::read_wire
    - gmeow_gts::v2::reader::Dispatch
    - gmeow_gts::v2::writer::SegmentWriter::append_structural_index
  tests:
    - gmeow_gts::test_crate::v2_wire_reader::dispatches_by_the_typed_generation_field
    - gmeow_gts::test_crate::v2_wire_reader::framing_distinguishes_torn_and_undelimitable_tails
    - gmeow_gts::test_crate::v2_wire_reader::the_nesting_bound_applies_from_registry_version_3_in_the_wire_and_in_payloads
    - gmeow_gts::test_crate::v2_frame::the_segment_writer_refuses_an_item_deeper_than_the_nesting_bound
    - gmeow_gts::test_crate::v2_index_writer::closing_indexes_of_a_version_3_segment_match_the_published_frames
    - gmeow_gts::test_crate::v2_index_writer::a_finished_structural_segment_reads_without_a_finding
    - gmeow_gts::test_crate::v2_index_writer::a_structural_index_that_covers_an_earlier_closing_index_verifies
    - gmeow_gts::test_crate::v2_index_writer::a_version_1_writer_refuses_a_structural_index
    - gmeow_gts::test_crate::v2_wire_reader::a_structural_index_is_checked_by_the_claims_of_an_index
    - gmeow_gts::test_crate::v2_wire_reader::a_structural_index_is_unknown_below_registry_version_3
    - gmeow_gts::test_crate::v2_wire_reader::a_structural_index_with_statistics_is_malformed
    - gmeow_gts::test_crate::v2_work_budget::every_structural_index_vector_reads_at_its_recorded_version_or_is_a_named_gap
    - gmeow_gts::test_crate::v2_wire_reader::index_wire_claims_are_checked_independently_at_each_index
    - gmeow_gts::test_crate::v2_wire_reader::an_index_after_an_unknown_critical_frame_checks_the_wire_prefix_and_leaves_the_directory_unverified
    - gmeow_gts::test_crate::v2_wire_reader::covering_a_frame_without_a_type_rejects_the_type_runs
    - gmeow_gts::test_crate::v2_wire_reader::a_directory_claim_over_a_damaged_covered_frame_is_unverified
    - gmeow_gts::v2::index::tests::a_frame_type_of_a_later_version_is_forbidden_by_both_checkers
    - gmeow_gts::v2::index::tests::the_frame_type_bound_follows_the_registry_version_in_runs_and_ranges
    - gmeow_gts::v2::index::tests::the_typed_judge_accepts_the_structural_index_type_in_a_version_3_type_run
  examples:
    - gmeow_gts::v2::reader::read_wire
depends: []
---

# Version 2 wire reader

## Purpose

A caller that holds the bytes of a file needs to know which format generation wrote them and where the items of the file end, without trusting the file. The wire reader returns those observations and refuses to guess at a generation it does not implement.

## Contract

**Dispatch by generation.** The reader decides the generation from the typed generation field of the opening item. A first-generation file and a header of an unsupported generation each give a dispatch result and no segments, with no read stop, so the caller can refuse the file by name instead of misreading it.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::dispatches_by_the_typed_generation_field -->

## Usage

Pass the whole input and a read capacity to `gmeow_gts::v2::reader::read_wire`. Read the dispatch result first, then the segments and the stop it reports; a result with a stop describes how far the read got and why it ended.

## Examples

A first-generation header gives the first-generation dispatch and an empty segment list. A tail of one torn byte after a complete segment gives a framing stop at the end of the last complete item, while a tail the framing cannot delimit gives the undelimitable reason at the same offset.

## Constraints

- A torn tail and an undelimitable tail are different framing reasons. The reader reports the offset and length of the tail in both cases and keeps every complete item before it, so a caller can repair or discard the tail knowingly.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::framing_distinguishes_torn_and_undelimitable_tails -->
- A reader that declares registry version 3 or later refuses the first item deeper than 1024 levels, wherever the depth lies. In the wire framing the refusal ends the read at the first byte of that item. In a frame whose decoded payload is CBOR it leaves the payload unchecked with the reason `nesting_depth`, except that a typed failure decided by bytes before the refused item stands in its place. A reader of an earlier version applies no bound.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::the_nesting_bound_applies_from_registry_version_3_in_the_wire_and_in_payloads -->
- The segment writer refuses to write an item deeper than the bound, so that it never writes what a reader of registry version 3 refuses, and a refusal writes nothing.
<!-- raf:tested-by gmeow_gts::test_crate::v2_frame::the_segment_writer_refuses_an_item_deeper_than_the_nesting_bound -->
- From registry version 3 a closing index frame is an `index` or a `structural_index` (P5 4.1a). A reader that holds version 3 for the segment reads the payload of a structural index as four fields and checks its type runs, its graph directory, its range root, its pack members and its head against the frames it covers by the claims of an index.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::a_structural_index_is_checked_by_the_claims_of_an_index -->
- A claim of an index is compared on its own. A `graph_directory` that differs from the directory that the covered `quads`, `reifier_bindings`, `annotations` and `empty_graphs` frames give, and a `pack_members` that differs from the members of the covered `pack` frames, are each reported by their own field of the claims, and a true claim is not reported as false.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::index_wire_claims_are_checked_independently_at_each_index -->
- A claim that reads the payloads of covered frames is unverified, and so reported with no value, when a covered frame of a kind that it reads has not the fold state `folded`: its payload is not verified or does not decode, or a fold stop stands at or before it. It answers nothing, and the claims that read no payload stay compared.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::a_directory_claim_over_a_damaged_covered_frame_is_unverified -->
- A frame type code of an index payload that a later registry version registers, which the reader implements, is `forbidden_combination` in a segment of an earlier version, and a code that no version registers is `unregistered_value`. The index checker and the typed payload judge give the same reason for the same bytes.
<!-- raf:tested-by gmeow_gts::v2::index::tests::a_frame_type_of_a_later_version_is_forbidden_by_both_checkers -->
- An index that stands after a frame of an unknown critical type is still checked against the wire prefix, so its head, root and type runs are compared with the covered frames as they stand. Its `graph_directory` and `pack_members` are unverified where a covered frame of a kind they read stands after the stop, because that frame has not the fold state `folded`.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::an_index_after_an_unknown_critical_frame_checks_the_wire_prefix_and_leaves_the_directory_unverified -->
- An index that covers a frame of no frame type states no type runs that agree with the covered frames.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::covering_a_frame_without_a_type_rejects_the_type_runs -->
- A structural index states no statistics and no content digest, so a payload that carries either is malformed.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::a_structural_index_with_statistics_is_malformed -->
- A reader that holds a registry version below 3 for the segment meets the structural index frame type as an unknown code.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::a_structural_index_is_unknown_below_registry_version_3 -->
- A reader judges every frame type code of a segment, in a type run and in a directory range alike, against the last frame type of the registry version it holds for the segment: 16, 18 or 21.
<!-- raf:tested-by gmeow_gts::v2::index::tests::the_frame_type_bound_follows_the_registry_version_in_runs_and_ranges -->
- The index checker and the typed payload judge share that bound, so a payload that the typed judge finds malformed at a field is malformed at the same field in the index checker.
<!-- raf:tested-by gmeow_gts::v2::index::tests::the_typed_judge_accepts_the_structural_index_type_in_a_version_3_type_run -->
- A segment writer of registry version 3 derives the claims of a structural index from the encoded segment alone, so that the index it writes equals the published frame.
<!-- raf:tested-by gmeow_gts::test_crate::v2_index_writer::closing_indexes_of_a_version_3_segment_match_the_published_frames -->
- A finished structural segment reads without a finding.
<!-- raf:tested-by gmeow_gts::test_crate::v2_index_writer::a_finished_structural_segment_reads_without_a_finding -->
- A structural index that covers an earlier closing index verifies.
<!-- raf:tested-by gmeow_gts::test_crate::v2_index_writer::a_structural_index_that_covers_an_earlier_closing_index_verifies -->
- A segment writer below registry version 3 refuses to write the structural index frame type.
<!-- raf:tested-by gmeow_gts::test_crate::v2_index_writer::a_version_1_writer_refuses_a_structural_index -->
- The engine decides the wire-level claims of the four structural index vectors of P5 at the registry version that each recording claims. It does not decide their recorded `read_result` yet, because the encoder of the read result gives no result for a segment that has a closing index; the cases `structural-index-claims-hold#holds`, `structural-index-claims-false#head`, `#type-runs` and `#range-root`, `structural-index-statistics-malformed#malformed` and `structural-index-unread-by-version-2#version-2` are named as undecided, and a case that becomes decided leaves the list. The read by range does not judge a structural closing index yet: the cases `structural-default`, `structural-named`, `structural-absent`, `structural-unit`, `structural-unit-absent` and `structural-v1-header` of `idx-structural-index` are named as differing from their recordings.
<!-- raf:tested-by gmeow_gts::test_crate::v2_work_budget::every_structural_index_vector_reads_at_its_recorded_version_or_is_a_named_gap -->

## Explanation

Dispatching on the typed generation field, and not on the shape of the bytes, keeps an old or newer file from being read as the current generation. Reporting the tail as data, and not as a failure of the whole read, preserves every item that was fully written.

## Verification

Four tests cover the contract. One reads published vectors of the first generation and of an unsupported generation and a hand-built second-generation opener, and checks the dispatch result. The other appends each kind of bad tail to a valid file and checks the stop and the last complete item. A third reads the nesting corpus at registry versions 2 and 3 and checks the refusal offsets and the payload states. A fourth drives the segment writer past the bound and checks that it refuses and writes nothing.

<!-- raf:generated:verification-matrix -->
| Item | Kind | Section |
| --- | --- | --- |
| `gmeow_gts::test_crate::v2_frame::the_segment_writer_refuses_an_item_deeper_than_the_nesting_bound` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_index_writer::a_finished_structural_segment_reads_without_a_finding` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_index_writer::a_structural_index_that_covers_an_earlier_closing_index_verifies` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_index_writer::a_version_1_writer_refuses_a_structural_index` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_index_writer::closing_indexes_of_a_version_3_segment_match_the_published_frames` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_wire_reader::a_directory_claim_over_a_damaged_covered_frame_is_unverified` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_wire_reader::a_structural_index_is_checked_by_the_claims_of_an_index` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_wire_reader::a_structural_index_is_unknown_below_registry_version_3` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_wire_reader::a_structural_index_with_statistics_is_malformed` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_wire_reader::an_index_after_an_unknown_critical_frame_checks_the_wire_prefix_and_leaves_the_directory_unverified` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_wire_reader::covering_a_frame_without_a_type_rejects_the_type_runs` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_wire_reader::dispatches_by_the_typed_generation_field` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_wire_reader::framing_distinguishes_torn_and_undelimitable_tails` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_wire_reader::index_wire_claims_are_checked_independently_at_each_index` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_wire_reader::the_nesting_bound_applies_from_registry_version_3_in_the_wire_and_in_payloads` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_work_budget::every_structural_index_vector_reads_at_its_recorded_version_or_is_a_named_gap` | test | [Constraints](#constraints) |
| `gmeow_gts::v2::index::tests::a_frame_type_of_a_later_version_is_forbidden_by_both_checkers` | test | [Constraints](#constraints) |
| `gmeow_gts::v2::index::tests::the_frame_type_bound_follows_the_registry_version_in_runs_and_ranges` | test | [Constraints](#constraints) |
| `gmeow_gts::v2::index::tests::the_typed_judge_accepts_the_structural_index_type_in_a_version_3_type_run` | test | [Constraints](#constraints) |
| `gmeow_gts::v2::reader::read_wire` | doctest | [Usage](#usage) |
<!-- raf:generated:end -->
