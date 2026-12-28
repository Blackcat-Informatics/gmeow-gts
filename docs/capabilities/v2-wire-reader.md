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
    - gmeow_gts::v2::reader::FlagFields
    - gmeow_gts::v2::writer::SegmentWriter::append_structural_index
  tests:
    - gmeow_gts::test_crate::v2_attachments::blob_unit_digest_mismatch_is_payload_digest_damage
    - gmeow_gts::test_crate::v2_wire_reader::dispatches_by_the_typed_generation_field
    - gmeow_gts::test_crate::v2_wire_reader::framing_distinguishes_torn_and_undelimitable_tails
    - gmeow_gts::test_crate::v2_wire_reader::the_nesting_bound_applies_in_every_segment_in_the_wire_and_in_payloads
    - gmeow_gts::test_crate::v2_wire_reader::the_nesting_bound_applies_whatever_registry_version_the_reader_names
    - gmeow_gts::test_crate::v2_wire_reader::the_depth_refusal_yields_to_the_content_record_only_where_content_is_judged
    - gmeow_gts::test_crate::v2_wire_reader::a_depth_refusal_keeps_its_place_beside_the_other_rules_of_a_frame
    - gmeow_gts::test_crate::v2_wire_reader::a_forward_read_judges_a_frame_as_the_whole_read_does
    - gmeow_gts::v2::typed_judge::tests::a_shallow_string_index_failure_is_decided_before_the_cutoff
    - gmeow_gts::test_crate::v2_wire_reader::a_rule_decided_before_the_too_deep_item_stands_before_the_refusal
    - gmeow_gts::test_crate::v2_frame::the_segment_writer_refuses_an_item_deeper_than_the_nesting_bound
    - gmeow_gts::test_crate::v2_index_writer::a_broken_row_or_pack_leaves_only_its_own_index_claim_unverified
    - gmeow_gts::test_crate::v2_index_writer::closing_indexes_of_a_version_3_segment_match_the_published_frames
    - gmeow_gts::test_crate::v2_work_budget::every_snapshot_publication_fixture_reads_whole
    - gmeow_gts::test_crate::v2_work_budget::every_working_state_fixture_reads_whole
    - gmeow_gts::test_crate::v2_work_budget::a_certification_carrier_passes_the_generic_checks_only_after_a_segment
    - gmeow_gts::v2::certification::tests::each_edit_of_the_carrier_gives_its_named_reason
    - gmeow_gts::v2::operations::tests::a_state_page_is_judged_in_field_order_against_its_decoded_length
    - gmeow_gts::v2::typed_judge::tests::a_snapshot_payload_is_one_role_tagged_pair
    - gmeow_gts::test_crate::v2_index_writer::a_finished_structural_segment_reads_without_a_finding
    - gmeow_gts::test_crate::v2_index_writer::a_structural_index_that_covers_an_earlier_closing_index_verifies
    - gmeow_gts::test_crate::v2_index_writer::a_writer_declares_registry_3_and_refuses_another_version
    - gmeow_gts::test_crate::v2_index_writer::writes_the_canonical_empty_blob_segment_as_registry_3
    - gmeow_gts::test_crate::v2_close_segment::closing_a_buffered_indexed_segment_lays_out_the_corpus
    - gmeow_gts::test_crate::v2_frame::the_corpus_commit_prefixes_verify_as_published_and_the_writer_declares_registry_3
    - gmeow_gts::test_crate::v2_index_writer::indexes_match_published_rows_and_pack_directories
    - gmeow_gts::test_crate::v2_index_writer::transparent_frames_are_absent_from_index_claims
    - gmeow_gts::test_crate::v2_index_writer::counts_written_predicates_when_the_fold_has_no_digest
    - gmeow_gts::test_crate::v2_close_segment::reached_full_spans_follow_the_frame_that_crosses_them
    - gmeow_gts::test_crate::v2_header::header_outcomes_and_identifiers_match_p1
    - gmeow_gts::test_crate::v2_attachments::blob_members_promote_shared_units_and_preserve_empty_blobs
    - gmeow_gts::test_crate::v2_attachments::value_and_blob_regions_store_shared_units_separately
    - gmeow_gts::test_crate::v2_attachments::packs_cut_on_body_length_at_the_published_boundary
    - gmeow_gts::test_crate::v2_wire_reader::a_structural_index_is_checked_by_the_claims_of_an_index
    - gmeow_gts::test_crate::v2_wire_reader::a_structural_index_is_unknown_below_registry_version_3
    - gmeow_gts::test_crate::v2_wire_reader::a_structural_index_with_statistics_is_malformed
    - gmeow_gts::test_crate::v2_work_budget::every_structural_index_vector_reads_at_its_recorded_version
    - gmeow_gts::test_crate::v2_wire_reader::index_wire_claims_are_checked_independently_at_each_index
    - gmeow_gts::test_crate::v2_wire_reader::an_index_after_an_unknown_critical_frame_checks_the_wire_prefix_and_leaves_the_directory_unverified
    - gmeow_gts::test_crate::v2_wire_reader::covering_a_frame_without_a_type_rejects_the_type_runs
    - gmeow_gts::test_crate::v2_wire_reader::a_directory_claim_over_a_damaged_covered_frame_is_unverified
    - gmeow_gts::test_crate::v2_string_index::a_stored_reference_takes_the_payload_of_an_earlier_frame_of_its_segment
    - gmeow_gts::v2::index::tests::a_frame_type_of_a_later_version_is_forbidden_by_both_checkers
    - gmeow_gts::v2::index::tests::the_frame_type_bound_follows_the_registry_version_in_runs_and_ranges
    - gmeow_gts::v2::index::tests::the_typed_judge_accepts_the_structural_index_type_in_a_version_3_type_run
    - gmeow_gts::test_crate::v2_registry_versions::a_frame_value_is_unknown_only_above_the_version_of_the_reader
    - gmeow_gts::test_crate::v2_registry_versions::a_header_value_is_unknown_only_above_the_version_of_the_reader
    - gmeow_gts::test_crate::v2_registry_versions::an_opener_that_only_a_later_reader_refuses_keeps_the_framing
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

**Registry version of a value.** The reader compares the registry version of the segment with its own. In a segment above its version, a value that it does not hold is unknown: a storage tag, a codec, a frame type, the row order of a terms frame, an item kind, a parity geometry and a header field each take the result of an unknown value. In every other segment such a value is malformed, with `forbidden_combination` when a later version that the reader holds registers it and `unregistered_value` when none does. A parity geometry is parity damage there.
<!-- raf:tested-by gmeow_gts::test_crate::v2_registry_versions::a_frame_value_is_unknown_only_above_the_version_of_the_reader,gmeow_gts::test_crate::v2_registry_versions::a_header_value_is_unknown_only_above_the_version_of_the_reader -->

**Framing test.** The framing test judges every item as a reader of registry version 1 does. The content of a frame type that version 1 does not hold is not judged. An opener that only a later reader finds unreadable begins its segment and starts no scan. The items of that segment are delimited and counted. When its hash algorithm is one of version 1, the links, the field rules and the grammar of the closing items still decide where framing is lost in it. The segment reports none of these judgements.
<!-- raf:tested-by gmeow_gts::test_crate::v2_registry_versions::an_opener_that_only_a_later_reader_refuses_keeps_the_framing -->

**Stored reference.** A frame stored as a reference takes the payload of an earlier ordinary frame of its segment: the target has the same frame type, carries its own payload and is linked or healed. A target that is missing, of another type, itself a reference or unlinked leaves the payload of the referring frame damaged, and a target payload that is unchecked leaves it unchecked for the same reason.
<!-- raf:tested-by gmeow_gts::test_crate::v2_string_index::a_stored_reference_takes_the_payload_of_an_earlier_frame_of_its_segment -->

**Blob unit digest.** A plain `blob` frame whose stored bytes disagree with its declared unit digest reads as a damaged frame with the payload digest reason at that frame. Only a failed rebuild is a blob digest failure.
<!-- raf:tested-by gmeow_gts::test_crate::v2_attachments::blob_unit_digest_mismatch_is_payload_digest_damage -->

## Usage

Pass the whole input and a read capacity to `gmeow_gts::v2::reader::read_wire`. Read the dispatch result first, then the segments and the stop it reports; a result with a stop describes how far the read got and why it ended.

## Examples

A first-generation header gives the first-generation dispatch and an empty segment list. A tail of one torn byte after a complete segment gives a framing stop at the end of the last complete item, while a tail the framing cannot delimit gives the undelimitable reason at the same offset.

## Constraints

- A torn tail and an undelimitable tail are different framing reasons. The reader reports the offset and length of the tail in both cases and keeps every complete item before it, so a caller can repair or discard the tail knowingly.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::framing_distinguishes_torn_and_undelimitable_tails -->
- A reader refuses the first item deeper than 1024 levels in a segment of any declared registry version. In the wire framing the refusal ends the read at the first byte of that item. A frame's decoded payload is judged for depth where its type is one whose payload is CBOR and the registry version of the reader holds it; the refusal leaves the payload unchecked with the reason `nesting_depth`, except that a typed failure decided by bytes before the refused item stands in its place. Bytes that remain after the one item of a payload have no depth, and a payload that the payload check leaves damaged or unchecked is not measured. A judged `keys`, `certification` or `source_index` frame is not refused for depth, because its grammar names no item that deep. After a value of a newer registry version in a payload, a later truncation, head that is not the shortest or trailing byte can still be reported as malformed.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::the_nesting_bound_applies_in_every_segment_in_the_wire_and_in_payloads -->
- The registry version that the reader input names does not switch the bound off: a reader input of version 1 or 2 refuses the same items as one of version 3.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::the_nesting_bound_applies_whatever_registry_version_the_reader_names -->
- A rule on the values of a content record, and a value of a newer registry version there, stand before a depth refusal of the payload of a clear or sealed frame. The refusal stands where no rule of a part is judged: a frame whose link is broken, a frame that a field rule has made malformed, which keeps that finding beside the refusal, and a frame after the fold of its segment stopped, except an index. A segment that holds a `keys` or `sealed` frame has no index frame (P8-28): a read result judges each index or structural index frame of one `malformed_value` with `forbidden_combination`, with its payload verified and none of its claims checked, unless a typed failure of its payload is decided, which it reports instead, or its link is broken. A whole read gives no result for another index whose payload holds a value of a newer registry version.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::the_depth_refusal_yields_to_the_content_record_only_where_content_is_judged,gmeow_gts::test_crate::v2_wire_reader::a_depth_refusal_keeps_its_place_beside_the_other_rules_of_a_frame,gmeow_gts::v2::typed_judge::tests::a_shallow_string_index_failure_is_decided_before_the_cutoff,gmeow_gts::test_crate::v2_wire_reader::a_rule_decided_before_the_too_deep_item_stands_before_the_refusal -->
- A forward read judges each frame by the judgement of the whole read: the checks of its envelope, link and payload and then those of its content run in one order and with one dictionary, and differ only by the steps that forward access does not run.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::a_forward_read_judges_a_frame_as_the_whole_read_does -->
- The segment writer refuses to write an item deeper than the bound, so that it never writes what a reader refuses, and a refusal writes nothing.
<!-- raf:tested-by gmeow_gts::test_crate::v2_frame::the_segment_writer_refuses_an_item_deeper_than_the_nesting_bound -->
- From registry version 3 a closing index frame is an `index` or a `structural_index` (P5 4.1a). A reader that holds version 3 for the segment reads the payload of a structural index as four fields and checks its type runs, its graph directory, its range root, its pack members and its head against the frames it covers by the claims of an index.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::a_structural_index_is_checked_by_the_claims_of_an_index -->
- A claim of an index is compared on its own. A `graph_directory` that differs from the directory that the covered `quads`, `reifier_bindings`, `annotations` and `empty_graphs` frames give, and a `pack_members` that differs from the members of the covered `pack` frames, are each reported by their own field of the claims, and a true claim is not reported as false.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::index_wire_claims_are_checked_independently_at_each_index -->
- A claim that depends on a covered row or pack stays unverified when its link is broken, its payload fails verification or decoding, or an earlier frame stops the fold. A broken row leaves the directory unverified and a broken pack leaves the member list unverified. Each independent claim keeps its own result.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::a_directory_claim_over_a_damaged_covered_frame_is_unverified,gmeow_gts::test_crate::v2_index_writer::a_broken_row_or_pack_leaves_only_its_own_index_claim_unverified -->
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
- A reader judges every frame type code of a segment, in a type run and in a directory range alike, against the last frame type of the registry version it holds for the segment: 16, 18 or 26.
<!-- raf:tested-by gmeow_gts::v2::index::tests::the_frame_type_bound_follows_the_registry_version_in_runs_and_ranges -->
- The index checker and the typed payload judge share that bound, so a payload that the typed judge finds malformed at a field is malformed at the same field in the index checker.
<!-- raf:tested-by gmeow_gts::v2::index::tests::the_typed_judge_accepts_the_structural_index_type_in_a_version_3_type_run -->
- A segment writer of registry version 3 derives the claims of a structural index from the encoded segment alone, so that the index it writes equals the published frame.
<!-- raf:tested-by gmeow_gts::test_crate::v2_index_writer::closing_indexes_of_a_version_3_segment_match_the_published_frames -->
- A finished structural segment reads without a finding.
<!-- raf:tested-by gmeow_gts::test_crate::v2_index_writer::a_finished_structural_segment_reads_without_a_finding -->
- A structural index that covers an earlier closing index verifies.
<!-- raf:tested-by gmeow_gts::test_crate::v2_index_writer::a_structural_index_that_covers_an_earlier_closing_index_verifies -->
- A segment writer declares registry version 3 in its opener and offers no option to choose another version: a header that declares any other version is refused, so the writer never writes a segment below the version that holds the structural index frame type.
<!-- raf:tested-by gmeow_gts::test_crate::v2_index_writer::a_writer_declares_registry_3_and_refuses_another_version -->
- A segment writer that replays the frames of a published first-registry segment writes them under a registry 3 opener with a chain of its own that verifies, and the published chains verify as published when read. The canonical empty blob segment replayed this way reads with every index claim checked.
<!-- raf:tested-by gmeow_gts::test_crate::v2_frame::the_corpus_commit_prefixes_verify_as_published_and_the_writer_declares_registry_3,gmeow_gts::test_crate::v2_index_writer::writes_the_canonical_empty_blob_segment_as_registry_3 -->
- Closing a buffered indexed segment lays out the same items as the published corpus segment, under a registry 3 opener, and the written segment reads to its end.
<!-- raf:tested-by gmeow_gts::test_crate::v2_close_segment::closing_a_buffered_indexed_segment_lays_out_the_corpus -->
- A segment writer of registry version 3 that replays the frames of a published segment derives an index whose claims the reader checks as true: head, range root, type runs, graph directory and pack members. A transparent frame is absent from the claims, so a segment with parity and the same segment without it give the same index, and a fold without a content digest still counts the written predicates.
<!-- raf:tested-by gmeow_gts::test_crate::v2_index_writer::indexes_match_published_rows_and_pack_directories,gmeow_gts::test_crate::v2_index_writer::transparent_frames_are_absent_from_index_claims,gmeow_gts::test_crate::v2_index_writer::counts_written_predicates_when_the_fold_has_no_digest -->
- A segment closed with an index, parity and a locator follows the full spans of the published layout: the span that a frame crosses is reached by that frame, and the closing items read to the end of the segment.
<!-- raf:tested-by gmeow_gts::test_crate::v2_close_segment::reached_full_spans_follow_the_frame_that_crosses_them -->
- A header reads with the outcome, the registry version and the identifier that the published header cases record, and a header that the reader refuses names the malformed reason that the case records.
<!-- raf:tested-by gmeow_gts::test_crate::v2_header::header_outcomes_and_identifiers_match_p1 -->
- A segment writer writes the attachment regions of values and blobs as frames whose content and verified payload equal those of the published region frames, linked in the chain of the written segment. A blob unit that is shared is promoted to a value region and stored once, an empty blob is kept, and a pack is cut on its body length at the published boundary.
<!-- raf:tested-by gmeow_gts::test_crate::v2_attachments::blob_members_promote_shared_units_and_preserve_empty_blobs,gmeow_gts::test_crate::v2_attachments::value_and_blob_regions_store_shared_units_separately,gmeow_gts::test_crate::v2_attachments::packs_cut_on_body_length_at_the_published_boundary -->
- For each P5 structural index case the engine reports the complete result at the recorded registry version. A valid closing index has the fold state `not_content`. A malformed payload or an unknown frame type makes the index opaque. The whole read reports each reason for a failed claim once, including `index_directory` and `index_members`.
<!-- raf:tested-by gmeow_gts::test_crate::v2_work_budget::every_structural_index_vector_reads_at_its_recorded_version -->

## Explanation

Dispatching on the typed generation field, and not on the shape of the bytes, keeps an old or newer file from being read as the current generation. Reporting the tail as data, and not as a failure of the whole read, preserves every item that was fully written.

## Verification

The tests check dispatch, framing stops, nesting refusals and registry boundaries. Replaying the published inputs checks both closing index encodings. The P5 and P7 cases compare the complete result bytes for index claims and the P7 cases also check both access modes.

<!-- raf:generated:verification-matrix -->
| Item | Kind | Section |
| --- | --- | --- |
| `gmeow_gts::test_crate::v2_attachments::blob_members_promote_shared_units_and_preserve_empty_blobs` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_attachments::blob_unit_digest_mismatch_is_payload_digest_damage` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_attachments::packs_cut_on_body_length_at_the_published_boundary` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_attachments::value_and_blob_regions_store_shared_units_separately` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_close_segment::closing_a_buffered_indexed_segment_lays_out_the_corpus` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_close_segment::reached_full_spans_follow_the_frame_that_crosses_them` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_frame::the_corpus_commit_prefixes_verify_as_published_and_the_writer_declares_registry_3` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_frame::the_segment_writer_refuses_an_item_deeper_than_the_nesting_bound` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_header::header_outcomes_and_identifiers_match_p1` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_index_writer::a_broken_row_or_pack_leaves_only_its_own_index_claim_unverified` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_index_writer::a_finished_structural_segment_reads_without_a_finding` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_index_writer::a_structural_index_that_covers_an_earlier_closing_index_verifies` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_index_writer::a_writer_declares_registry_3_and_refuses_another_version` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_index_writer::closing_indexes_of_a_version_3_segment_match_the_published_frames` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_index_writer::counts_written_predicates_when_the_fold_has_no_digest` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_index_writer::indexes_match_published_rows_and_pack_directories` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_index_writer::transparent_frames_are_absent_from_index_claims` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_index_writer::writes_the_canonical_empty_blob_segment_as_registry_3` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_registry_versions::a_frame_value_is_unknown_only_above_the_version_of_the_reader` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_registry_versions::a_header_value_is_unknown_only_above_the_version_of_the_reader` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_registry_versions::an_opener_that_only_a_later_reader_refuses_keeps_the_framing` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_string_index::a_stored_reference_takes_the_payload_of_an_earlier_frame_of_its_segment` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_wire_reader::a_depth_refusal_keeps_its_place_beside_the_other_rules_of_a_frame` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_wire_reader::a_directory_claim_over_a_damaged_covered_frame_is_unverified` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_wire_reader::a_forward_read_judges_a_frame_as_the_whole_read_does` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_wire_reader::a_rule_decided_before_the_too_deep_item_stands_before_the_refusal` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_wire_reader::a_structural_index_is_checked_by_the_claims_of_an_index` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_wire_reader::a_structural_index_is_unknown_below_registry_version_3` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_wire_reader::a_structural_index_with_statistics_is_malformed` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_wire_reader::an_index_after_an_unknown_critical_frame_checks_the_wire_prefix_and_leaves_the_directory_unverified` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_wire_reader::covering_a_frame_without_a_type_rejects_the_type_runs` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_wire_reader::dispatches_by_the_typed_generation_field` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_wire_reader::framing_distinguishes_torn_and_undelimitable_tails` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_wire_reader::index_wire_claims_are_checked_independently_at_each_index` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_wire_reader::the_depth_refusal_yields_to_the_content_record_only_where_content_is_judged` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_wire_reader::the_nesting_bound_applies_in_every_segment_in_the_wire_and_in_payloads` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_wire_reader::the_nesting_bound_applies_whatever_registry_version_the_reader_names` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_work_budget::a_certification_carrier_passes_the_generic_checks_only_after_a_segment` | test | [Verification](#verification) |
| `gmeow_gts::test_crate::v2_work_budget::every_snapshot_publication_fixture_reads_whole` | test | [Verification](#verification) |
| `gmeow_gts::test_crate::v2_work_budget::every_structural_index_vector_reads_at_its_recorded_version` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_work_budget::every_working_state_fixture_reads_whole` | test | [Verification](#verification) |
| `gmeow_gts::v2::certification::tests::each_edit_of_the_carrier_gives_its_named_reason` | test | [Verification](#verification) |
| `gmeow_gts::v2::index::tests::a_frame_type_of_a_later_version_is_forbidden_by_both_checkers` | test | [Constraints](#constraints) |
| `gmeow_gts::v2::index::tests::the_frame_type_bound_follows_the_registry_version_in_runs_and_ranges` | test | [Constraints](#constraints) |
| `gmeow_gts::v2::index::tests::the_typed_judge_accepts_the_structural_index_type_in_a_version_3_type_run` | test | [Constraints](#constraints) |
| `gmeow_gts::v2::operations::tests::a_state_page_is_judged_in_field_order_against_its_decoded_length` | test | [Verification](#verification) |
| `gmeow_gts::v2::reader::read_wire` | doctest | [Usage](#usage) |
| `gmeow_gts::v2::typed_judge::tests::a_shallow_string_index_failure_is_decided_before_the_cutoff` | test | [Constraints](#constraints) |
| `gmeow_gts::v2::typed_judge::tests::a_snapshot_payload_is_one_role_tagged_pair` | test | [Verification](#verification) |
<!-- raf:generated:end -->
