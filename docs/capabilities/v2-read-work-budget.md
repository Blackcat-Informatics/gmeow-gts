---
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: CC-BY-4.0
type: Capability
id: cap:v2-read-work-budget
title: "Version 2 read under the work budget"
description: "Reads a version 2 file with every key input of the reader under the work budget, labels its folds, and encodes its read result."
state: delivered
bindings:
  code:
    - gmeow_gts::v2::reader::read_wire_with_inputs
    - gmeow_gts::v2::reader::ReadInputError
    - gmeow_gts::v2::reader::ReadUsage
    - gmeow_gts::v2::signature::KeyInputs
    - gmeow_gts::v2::fold
    - gmeow_gts::v2::file_result
    - gmeow_gts::v2::file_result::ReadAccess
  tests:
    - gmeow_gts::test_crate::v2_wire_reader::wire_signature_credit_uses_raw_offers_and_stops_before_verification
    - gmeow_gts::v2::file_result::canonical::storage::tests::reference_encoder_gives_the_generated_header_and_the_storage_choice
    - gmeow_gts::test_crate::v2_work_budget::a_signature_read_stops_at_the_debit_the_cryptographic_credit_cannot_cover
    - gmeow_gts::test_crate::v2_work_budget::repeated_signatures_stop_at_the_first_verification_the_credit_cannot_cover
    - gmeow_gts::test_crate::v2_work_budget::a_signal_observed_at_a_failed_debit_reports_cancelled_and_not_budget
    - gmeow_gts::test_crate::v2_work_budget::a_one_quad_read_stops_at_the_labelling_debit_the_credit_cannot_cover
    - gmeow_gts::test_crate::v2_work_budget::the_sealed_example_reads_as_recorded_at_the_credit_that_covers_it
    - gmeow_gts::test_crate::v2_work_budget::a_healed_frame_is_verified_after_the_opening_of_the_frame_that_heals_it
    - gmeow_gts::test_crate::v2_work_budget::every_labelling_vector_stops_or_reads_as_recorded
    - gmeow_gts::test_crate::v2_work_budget::every_sealed_case_vector_reads_as_recorded_or_is_a_named_gap
    - gmeow_gts::test_crate::v2_work_budget::the_p7_sealed_vectors_read_as_recorded_or_are_named_gaps
    - gmeow_gts::test_crate::v2_work_budget::every_forward_vector_reads_as_recorded_or_is_a_named_gap
    - gmeow_gts::test_crate::v2_work_budget::every_p9_read_vector_reads_as_recorded_or_is_a_named_gap
    - gmeow_gts::test_crate::v2_sealing::a_sealing_input_offered_below_the_sealed_registry_is_a_typed_error
    - gmeow_gts::v2::fold::lines::tests::annotation_multiplicities_sum_and_a_sum_above_the_width_is_refused
    - gmeow_gts::v2::fold::lines::tests::repeated_quads_are_kept_once_and_an_empty_graph_a_row_names_is_dropped
  examples:
    - gmeow_gts::v2::reader::read_wire_with_inputs
depends: []
---

# Version 2 read under the work budget

## Purpose

A read of a file that it does not trust must stop at a bound that the caller chose, in the same place for every reader. The work budget gives each read a labelling credit and a cryptographic credit, and every operation that costs one is debited before it starts.

## Contract

**Debit order.** A whole read debits the key inputs first. It then runs, for each segment in file order, the key resolution and opening of its sealed frames and then its own fold, then the fold of the file, then the signatures of each segment. A forward read labels nothing: for each frame in position order it verifies the stored subject of a healed frame, opens the frame and verifies its signatures, and a healed frame is verified on its computed subject after the opening of the frame that heals it.
<!-- raf:tested-by gmeow_gts::test_crate::v2_work_budget::a_healed_frame_is_verified_after_the_opening_of_the_frame_that_heals_it,gmeow_gts::test_crate::v2_work_budget::the_sealed_example_reads_as_recorded_at_the_credit_that_covers_it -->

**Budget refusal.** A debit that the credit cannot cover ends the read before the operation, with the stage of the debit. A signal observed at a failed debit ends the read as cancelled, never as a budget refusal.
<!-- raf:tested-by gmeow_gts::test_crate::v2_work_budget::a_signature_read_stops_at_the_debit_the_cryptographic_credit_cannot_cover,gmeow_gts::test_crate::v2_work_budget::repeated_signatures_stop_at_the_first_verification_the_credit_cannot_cover,gmeow_gts::test_crate::v2_work_budget::a_signal_observed_at_a_failed_debit_reports_cancelled_and_not_budget,gmeow_gts::test_crate::v2_work_budget::a_one_quad_read_stops_at_the_labelling_debit_the_credit_cannot_cover -->

**Recorded results.** Every forward case with its input present gives the recorded stop or the recorded final stream point byte for byte, including damaged and resynchronised reads. For the labelling, sealed and conversion-read vectors, the check names each undecided case and its exact outcome. A change to either fails the check.
<!-- raf:tested-by gmeow_gts::test_crate::v2_work_budget::every_labelling_vector_stops_or_reads_as_recorded,gmeow_gts::test_crate::v2_work_budget::every_sealed_case_vector_reads_as_recorded_or_is_a_named_gap,gmeow_gts::test_crate::v2_work_budget::the_p7_sealed_vectors_read_as_recorded_or_are_named_gaps,gmeow_gts::test_crate::v2_work_budget::every_forward_vector_reads_as_recorded_or_is_a_named_gap,gmeow_gts::test_crate::v2_work_budget::every_p9_read_vector_reads_as_recorded_or_is_a_named_gap -->

**Usage.** A completed read reports in `usage` the items it delimited, the decoded bytes admitted, the labelling weight and the units it debited from each credit. The cryptographic units equal the credit that exactly covers the read, and the credit pays for key offers as given, including repeated entries.
<!-- raf:tested-by gmeow_gts::test_crate::v2_wire_reader::wire_signature_credit_uses_raw_offers_and_stops_before_verification -->

**Reference encoder.** The canonical storage judgement holds the reference encoder of the storage level on x86-64 only, and refuses elsewhere. The encoder gives the generated header and the storage choice.
<!-- raf:tested-by gmeow_gts::v2::file_result::canonical::storage::tests::reference_encoder_gives_the_generated_header_and_the_storage_choice -->

## Usage

Offer the trusted identifiers, held keys and sealing input as `KeyInputs` to `gmeow_gts::v2::reader::read_wire_with_inputs`, whose rustdoc example reads one segment, with the read capacity and the cryptographic credit. Encode the result with `gmeow_gts::v2::file_result::encode_read_result`. Whole access includes the fold outcomes. Forward access leaves both folds unset.

## Examples

For a file with one quad and one blank subject, a whole read needs 55 labelling units for the segment and 55 for the file. At zero credit, forward access completes with both digests absent. The same credit stops a whole read at stage 3.

The worked example of the cryptographic credit spends 840 units: 644 for the key inputs, 38 and 22 for the resolution and opening of its sealed pack, and 68 for each of its two signatures.

## Constraints

- A sealing input offered to a read that declares registry version 1 is the typed error `ReadInputError::SealingInputBelowRegistry`.
<!-- raf:tested-by gmeow_gts::test_crate::v2_sealing::a_sealing_input_offered_below_the_sealed_registry_is_a_typed_error -->

- The fold of the file keeps a repeated quad once, drops a graph that names no row, and sums the multiplicities of an annotation, refusing a sum above the width.
<!-- raf:tested-by gmeow_gts::v2::fold::lines::tests::repeated_quads_are_kept_once_and_an_empty_graph_a_row_names_is_dropped,gmeow_gts::v2::fold::lines::tests::annotation_multiplicities_sum_and_a_sum_above_the_width_is_refused -->

## Explanation

Only `read_wire_with_inputs` labels: the wire-level readers leave the folds unset, and a forward read labels nothing. A labelling that reaches a state its algorithm rules out ends the read with `ReadInputError::Labelling`, which is an engine defect and never a budget stop.

Debiting before the operation, in one fixed order, makes the stop of a read depend on the file and the credit alone. A frame that heals is judged twice, on the subject that it was stored with and on the subject that the link computes, and each judgement is charged. [P7](../v2/P7.md)

## Verification

The tests read the shared vectors at each recorded credit and compare the stops and results. A file whose healed frame and sealed frame share a credit tests the order of their debits. For complete forward coverage, install the [archived inputs](../../vectors/v2/ABSENT.md) and run `cargo test --manifest-path rust/Cargo.toml --locked --test v2_work_budget every_forward`. The test accounts for each missing archive input by name.

<!-- raf:generated:verification-matrix -->
| Item | Kind | Section |
| --- | --- | --- |
| `gmeow_gts::test_crate::v2_sealing::a_sealing_input_offered_below_the_sealed_registry_is_a_typed_error` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_wire_reader::wire_signature_credit_uses_raw_offers_and_stops_before_verification` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_work_budget::a_healed_frame_is_verified_after_the_opening_of_the_frame_that_heals_it` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_work_budget::a_one_quad_read_stops_at_the_labelling_debit_the_credit_cannot_cover` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_work_budget::a_signal_observed_at_a_failed_debit_reports_cancelled_and_not_budget` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_work_budget::a_signature_read_stops_at_the_debit_the_cryptographic_credit_cannot_cover` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_work_budget::every_forward_vector_reads_as_recorded_or_is_a_named_gap` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_work_budget::every_labelling_vector_stops_or_reads_as_recorded` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_work_budget::every_p9_read_vector_reads_as_recorded_or_is_a_named_gap` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_work_budget::every_sealed_case_vector_reads_as_recorded_or_is_a_named_gap` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_work_budget::repeated_signatures_stop_at_the_first_verification_the_credit_cannot_cover` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_work_budget::the_p7_sealed_vectors_read_as_recorded_or_are_named_gaps` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_work_budget::the_sealed_example_reads_as_recorded_at_the_credit_that_covers_it` | test | [Contract](#contract) |
| `gmeow_gts::v2::file_result::canonical::storage::tests::reference_encoder_gives_the_generated_header_and_the_storage_choice` | test | [Contract](#contract) |
| `gmeow_gts::v2::fold::lines::tests::annotation_multiplicities_sum_and_a_sum_above_the_width_is_refused` | test | [Constraints](#constraints) |
| `gmeow_gts::v2::fold::lines::tests::repeated_quads_are_kept_once_and_an_empty_graph_a_row_names_is_dropped` | test | [Constraints](#constraints) |
| `gmeow_gts::v2::reader::read_wire_with_inputs` | doctest | [Usage](#usage) |
<!-- raf:generated:end -->
