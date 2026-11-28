---
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: CC-BY-4.0
type: Capability
id: cap:v2-read-result-parity-findings
title: "Version 2 read result parity findings"
description: "Encodes the parity findings of a segment as the seven-field records of the read result, in the order the read-result contract fixes."
state: delivered
bindings:
  code:
    - gmeow_gts::v2::read_result
  tests:
    - gmeow_gts::v2::read_result::tests::findings_stand_by_frame_then_step_then_encoding
    - gmeow_gts::test_crate::v2_wire_reader::a_damaged_parity_frame_encodes_parity_damaged_with_its_position_alone
    - gmeow_gts::test_crate::v2_wire_reader::a_parity_frame_above_capacity_encodes_its_size_refusal_with_its_item_span
    - gmeow_gts::test_crate::v2_wire_reader::damage_takes_precedence_over_the_capacity_finding_for_one_frame
    - gmeow_gts::test_crate::v2_wire_reader::an_unexplained_shard_is_reported_and_the_span_is_repaired_around_it
  examples:
    - gmeow_gts::v2::read_result::parity_findings
depends:
  - cap:v2-parity-recovery
---

# Version 2 read result parity findings

## Purpose

A conformance corpus and a caller that compares two readers need the findings of the parity layer as bytes, not as the types of one implementation. The read result module turns the parity findings of a segment into the canonical records of the read result.

## Contract

**Record shape.** Each finding is one record `[code, reason, subject, position, offset, length, count]`. An absent field is `[1]` and a present one is `[2, value]`. The subject of a parity finding is always absent. A damaged frame gives `parity_damaged` with its position alone.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::a_damaged_parity_frame_encodes_parity_damaged_with_its_position_alone -->

**Findings by code.** A parity frame above the capacity of the read gives `exceeds_capacity` with the reason `decoded_size`, its position, its item span and its decoded count.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::a_parity_frame_above_capacity_encodes_its_size_refusal_with_its_item_span -->

An erased data shard that no failing item explains gives `parity_mismatch`, `parity_unexplained` and `repaired` at the position of its parity frame, each with the count the finding takes.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::an_unexplained_shard_is_reported_and_the_span_is_repaired_around_it -->

**Precedence.** A frame that is damaged by a condition that needs no payload gives `parity_damaged` alone, never `exceeds_capacity`, even when its payload is above capacity.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::damage_takes_precedence_over_the_capacity_finding_for_one_frame -->

**Order.** The findings of one frame stand together by step of the read and then by encoding. The frames follow in position order, and the findings without a position, those of the segment, follow them, whatever the order in which the reader found them.
<!-- raf:tested-by gmeow_gts::v2::read_result::tests::findings_stand_by_frame_then_step_then_encoding -->

## Usage

Call `gmeow_gts::v2::read_result::parity_findings` with a segment of a wire read. It returns one encoded record per finding, in the order above, or `ReadResultError::OutOfRange` when a position, offset, length or count does not fit the encoding.

## Examples

A damaged parity frame at position 4 encodes as the record of code 30 with the position 4 and every other field absent, followed by the record of the unprotected tail of the segment. A verified frame encodes no finding.

## Constraints

- A parity finding never names a subject; the subject field of its seven-field record is always absent, whatever the code and the reason of the finding.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::a_damaged_parity_frame_encodes_parity_damaged_with_its_position_alone -->

## Explanation

Fixing the order and the form of each record makes the bytes a property of the findings and not of the reader that found them, which is what lets two independent readers be compared byte for byte.

## Verification

The vector tests encode the findings of published parity vectors and check each record against the expected read result of the vector. The unit test builds findings out of order and checks the order of the encoded records.

<!-- raf:generated:verification-matrix -->
| Item | Kind | Section |
| --- | --- | --- |
| `gmeow_gts::test_crate::v2_wire_reader::a_damaged_parity_frame_encodes_parity_damaged_with_its_position_alone` | test | [Contract](#contract), [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_wire_reader::a_parity_frame_above_capacity_encodes_its_size_refusal_with_its_item_span` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_wire_reader::an_unexplained_shard_is_reported_and_the_span_is_repaired_around_it` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_wire_reader::damage_takes_precedence_over_the_capacity_finding_for_one_frame` | test | [Contract](#contract) |
| `gmeow_gts::v2::read_result::parity_findings` | doctest | [Usage](#usage) |
| `gmeow_gts::v2::read_result::tests::findings_stand_by_frame_then_step_then_encoding` | test | [Contract](#contract) |
<!-- raf:generated:end -->
