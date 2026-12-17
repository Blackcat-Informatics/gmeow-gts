---
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: CC-BY-4.0
type: Capability
id: cap:v2-parity-recovery
title: "Version 2 parity judgement and repair"
description: "Judges the parity frames of a version 2 file, resumes a read after damaged bytes at a parity frame, and offers the repaired copy that the accepted repairs write."
state: delivered
bindings:
  code:
    - gmeow_gts::v2::reader::Judgement
    - gmeow_gts::v2::reader::ParityCode
    - gmeow_gts::v2::reader::ParityFinding
    - gmeow_gts::v2::reader::ParityReason
    - gmeow_gts::v2::reader::Patch
  tests:
    - gmeow_gts::test_crate::v2_wire_reader::a_parity_frame_after_a_damaged_region_resumes_the_read_and_detaches_by_its_anchor
    - gmeow_gts::test_crate::v2_wire_reader::a_signed_earlier_parity_frame_in_a_later_version_segment_still_counts_for_condition_six
    - gmeow_gts::test_crate::v2_wire_reader::an_earlier_parity_frame_in_a_later_version_segment_with_a_second_form_signatures_head_still_counts_as_the_later_version_case
    - gmeow_gts::test_crate::v2_wire_reader::an_earlier_parity_frame_in_a_later_version_segment_with_a_second_form_storage_tag_still_counts_as_the_later_version_case
    - gmeow_gts::test_crate::v2_wire_reader::the_total_decoded_length_refusing_a_parity_candidate_is_recorded_on_the_segment
    - gmeow_gts::test_crate::v2_wire_reader::an_incomplete_item_before_a_parity_frame_is_a_damaged_region_and_not_a_torn_tail
    - gmeow_gts::test_crate::v2_wire_reader::an_in_order_parity_frame_with_a_foreign_anchor_is_damaged_and_its_base_is_verified
    - gmeow_gts::test_crate::v2_wire_reader::a_clean_above_capacity_parity_frame_is_exceeds_capacity_whatever_its_table_digest
    - gmeow_gts::test_crate::v2_wire_reader::damage_that_needs_no_payload_takes_precedence_over_exceeds_capacity
    - gmeow_gts::test_crate::v2_wire_reader::a_repaired_copy_is_the_input_with_the_accepted_repair_written_in_place
    - gmeow_gts::test_crate::v2_wire_reader::an_input_with_no_accepted_repair_has_no_repaired_copy
    - gmeow_gts::test_crate::v2_string_index::the_parity_and_repair_cases_match_the_vector
  examples:
    - gmeow_gts::v2::reader::read_wire
depends:
  - cap:v2-wire-reader
---

# Version 2 parity judgement and repair

## Purpose

A file whose bytes are damaged can still carry the evidence to read past the damage and to restore it. The wire reader judges each parity frame, resumes reading at a parity frame after bytes it cannot delimit, reports what parity found as typed findings, and gives the input with every accepted repair written in place.

## Contract

**Judgement of an in-order parity frame.** A parity frame in item order is judged by the first stage of the durability rules: it is damaged, damaged but usable for repair, above the reader's capacity, unchecked because its codec is not implemented, or verified. A frame whose anchor is not its predecessor is damaged, and the same frame with the anchor of its predecessor is verified.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::an_in_order_parity_frame_with_a_foreign_anchor_is_damaged_and_its_base_is_verified -->

**Capacity.** A clean parity frame whose payload is above the reader's capacity is judged `exceeds_capacity` and is not used. Its table digest is not judged, so a wrong table does not change the judgement.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::a_clean_above_capacity_parity_frame_is_exceeds_capacity_whatever_its_table_digest -->

**Precedence.** Damage by a condition that needs no payload takes precedence over the capacity judgement, so such a frame is damaged and not `exceeds_capacity`.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::damage_that_needs_no_payload_takes_precedence_over_exceeds_capacity -->

**Resumption after damage.** When bytes cannot be delimited, the reader resumes at the next parity frame and records the skipped bytes as one damaged region, so the frames after the region are read and their signatures are judged. The frame that takes the `anchor` of the parity frame is detached unless the anchor is the identifier of the ordinary frame before the region.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::a_parity_frame_after_a_damaged_region_resumes_the_read_and_detaches_by_its_anchor -->

An item that is incomplete and followed by a parity resumption point is a damaged region of undelimitable input, not a torn tail.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::an_incomplete_item_before_a_parity_frame_is_a_damaged_region_and_not_a_torn_tail -->

**Total decoded length.** The first parity candidate that the total decoded length refuses is recorded on the segment with the position the next item would have, its offset, the length of its item and the total at the refusal, and no later candidate passes.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::the_total_decoded_length_refusing_a_parity_candidate_is_recorded_on_the_segment -->

**Repaired copy.** The reader gives the input with the bytes of every accepted repair written in place.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::a_repaired_copy_is_the_input_with_the_accepted_repair_written_in_place -->

An input with no accepted repair has no repaired copy; the reader gives none rather than a copy equal to its input.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::an_input_with_no_accepted_repair_has_no_repaired_copy -->

**Payload reference.** A frame whose payload is a stored reference to a damaged frame is verified through the parity stream, with no parity mismatch. When the damaged target is repaired, the repaired copy hashes to the recorded digest, and reading it again verifies the referring frame.
<!-- raf:tested-by gmeow_gts::test_crate::v2_string_index::the_parity_and_repair_cases_match_the_vector -->

## Usage

Read the input with `gmeow_gts::v2::reader::read_wire`. Each frame of a segment carries its `Judgement`. The segment lists its parity findings as `ParityFinding` values, each with a `ParityCode`, and a `ParityReason`, a position, a byte range and a count where the code takes them. The segment lists the accepted repairs as `Patch` values; the read result holds the repaired copy that writes them.

## Examples

A parity frame whose anchor differs from its predecessor is judged damaged. A parity frame whose payload is larger than the capacity of the read is judged `exceeds_capacity`. A vector with one repairable span gives a repaired copy that equals the published repaired file.

## Constraints

- Only an earlier parity frame whose envelope is as its type states can be set aside as a frame of a later version. A signed earlier parity frame is judged on its own state and still counts when a later parity frame is compared with it, so the resumption does not happen in that case.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::a_signed_earlier_parity_frame_in_a_later_version_segment_still_counts_for_condition_six -->
- An earlier parity frame of a later version whose `signatures` head is in a second form still counts as a frame of the later-version case.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::an_earlier_parity_frame_in_a_later_version_segment_with_a_second_form_signatures_head_still_counts_as_the_later_version_case -->
- An earlier parity frame of a later version whose storage tag is in a second form still counts as a frame of the later-version case.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::an_earlier_parity_frame_in_a_later_version_segment_with_a_second_form_storage_tag_still_counts_as_the_later_version_case -->

## Explanation

Resuming at a parity frame lets a reader keep the items after damage, and the anchor of the frame ties the resumed items to the bytes that precede the damage. Returning the repair as patches and as one repaired copy leaves the decision to write a file with the caller, and an input that needs no repair stays exactly the input.

## Verification

The tests read published vectors of the durability corpus and, for the later-version cases, edit one parity frame of a vector by a byte or two. Each asserts the judgement, the recorded refusal, the resumptions, the stop or the repaired copy that the contract states.

<!-- raf:generated:verification-matrix -->
| Item | Kind | Section |
| --- | --- | --- |
| `gmeow_gts::test_crate::v2_string_index::the_parity_and_repair_cases_match_the_vector` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_wire_reader::a_clean_above_capacity_parity_frame_is_exceeds_capacity_whatever_its_table_digest` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_wire_reader::a_parity_frame_after_a_damaged_region_resumes_the_read_and_detaches_by_its_anchor` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_wire_reader::a_repaired_copy_is_the_input_with_the_accepted_repair_written_in_place` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_wire_reader::a_signed_earlier_parity_frame_in_a_later_version_segment_still_counts_for_condition_six` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_wire_reader::an_earlier_parity_frame_in_a_later_version_segment_with_a_second_form_signatures_head_still_counts_as_the_later_version_case` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_wire_reader::an_earlier_parity_frame_in_a_later_version_segment_with_a_second_form_storage_tag_still_counts_as_the_later_version_case` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_wire_reader::an_in_order_parity_frame_with_a_foreign_anchor_is_damaged_and_its_base_is_verified` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_wire_reader::an_incomplete_item_before_a_parity_frame_is_a_damaged_region_and_not_a_torn_tail` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_wire_reader::an_input_with_no_accepted_repair_has_no_repaired_copy` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_wire_reader::damage_that_needs_no_payload_takes_precedence_over_exceeds_capacity` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_wire_reader::the_total_decoded_length_refusing_a_parity_candidate_is_recorded_on_the_segment` | test | [Contract](#contract) |
| `gmeow_gts::v2::reader::read_wire` | doctest | [Usage](#usage) |
<!-- raf:generated:end -->
