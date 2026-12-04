---
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: CC-BY-4.0
type: Capability
id: cap:v2-labelling
title: "Canonical labelling under the read budget"
description: "Computes the canonical blank-node map, line sequence, digest and structural statistics under the L1 work schedule."
state: delivered
bindings:
  code:
    - gmeow_gts::v2::labelling
    - gmeow_gts::v2::budget
  tests:
    - gmeow_gts::v2::labelling::run::reference_tests::matching_reference_charges_preserves_the_canonical_result
    - gmeow_gts::v2::labelling::run::reference_tests::two_representable_component_charges_can_exceed_the_input_units_width
    - gmeow_gts::v2::labelling::run::tests::one_quad_completes_with_exactly_its_labelling_debits
    - gmeow_gts::v2::labelling::run::tests::one_quad_stops_at_the_final_canonical_line_sequence_debit
    - gmeow_gts::v2::labelling::run::tests::the_empty_input_has_no_positions_and_no_lines
    - gmeow_gts::v2::labelling::run::tests::two_three_cycles_report_three_attaining_children_each
    - gmeow_gts::v2::labelling::input::tests::a_nested_triple_size_saturates_at_the_width_cap
    - gmeow_gts::v2::labelling::input::tests::credit_and_cancellation_gate_each_shared_component
    - gmeow_gts::v2::budget::tests::a_charge_above_the_largest_credit_fails_even_under_the_largest_credit
  examples:
    - gmeow_gts::v2::labelling::label_metered
depends: []
---

# Canonical labelling under the read budget

## Purpose

L1 assigns positions to blank nodes so readers can compare graph content across different source identifiers. A metered invocation spends the calling read's labelling credit.

## Contract

**Canonical result.** Every completed run returns the canonical positions, ordered line encodings, digest and structural record. Each metered run follows the L1 debit order, including the search-free pass and the checks on newly formed maps.
<!-- raf:tested-by gmeow_gts::v2::labelling::run::reference_tests::matching_reference_charges_preserves_the_canonical_result -->

**Budget refusal.** A debit that exceeds the available credit stops the run before the operation. The refusal identifies the labelling resource and the stage supplied by the reader or converter.
<!-- raf:tested-by gmeow_gts::v2::labelling::run::tests::one_quad_stops_at_the_final_canonical_line_sequence_debit -->

## Usage

Intern the terms in a `TermPool` and pass it with the lines to `Input::new`. Pass the input, the read's `WorkBudget`, its `LabellingStage` and the applicable walk limit to `gmeow_gts::v2::labelling::label_metered`.

## Examples

The one-quad example in L1 §8.6 spends 55 units through the final line encoding.
<!-- raf:tested-by gmeow_gts::v2::labelling::run::tests::one_quad_completes_with_exactly_its_labelling_debits -->

Two disconnected three-cycles have two top components of equal identity. Each component records three attaining children.
<!-- raf:tested-by gmeow_gts::v2::labelling::run::tests::two_three_cycles_report_three_attaining_children_each -->

## Constraints

- The metered call observes cancellation at stage entry, including for an empty input. An empty input spends zero labelling credit and returns an empty canonical sequence when it proceeds.
<!-- raf:tested-by gmeow_gts::v2::labelling::run::tests::the_empty_input_has_no_positions_and_no_lines -->

- Term sizes saturate one above the largest representable width.
<!-- raf:tested-by gmeow_gts::v2::labelling::input::tests::a_nested_triple_size_saturates_at_the_width_cap -->

- A charge larger than the maximum credit always fails.
<!-- raf:tested-by gmeow_gts::v2::budget::tests::a_charge_above_the_largest_credit_fails_even_under_the_largest_credit -->

- When individual component counts fit but their sum exceeds a 64-bit result-path field, the labelling returns the `width(units)` refusal.
<!-- raf:tested-by gmeow_gts::v2::labelling::run::reference_tests::two_representable_component_charges_can_exceed_the_input_units_width -->

## Explanation

Several lines can refer to one interned triple. Compact references determine the reachable blank nodes and their connected components. The reader expands the occurrence labels of each component after it pays that component's START charge.
<!-- raf:tested-by gmeow_gts::v2::labelling::input::tests::credit_and_cancellation_gate_each_shared_component -->

## Verification

The shared reference cases compare each debit in order, including zero-cost operations, and check the canonical output. The public API example labels the standard one-quad input under its exact credit. [L1](../v2/L1.md)

<!-- raf:generated:verification-matrix -->
| Item | Kind | Section |
| --- | --- | --- |
| `gmeow_gts::v2::budget::tests::a_charge_above_the_largest_credit_fails_even_under_the_largest_credit` | test | [Constraints](#constraints) |
| `gmeow_gts::v2::labelling::input::tests::a_nested_triple_size_saturates_at_the_width_cap` | test | [Constraints](#constraints) |
| `gmeow_gts::v2::labelling::input::tests::credit_and_cancellation_gate_each_shared_component` | test | [Explanation](#explanation) |
| `gmeow_gts::v2::labelling::label_metered` | doctest | [Usage](#usage) |
| `gmeow_gts::v2::labelling::run::reference_tests::matching_reference_charges_preserves_the_canonical_result` | test | [Contract](#contract) |
| `gmeow_gts::v2::labelling::run::reference_tests::two_representable_component_charges_can_exceed_the_input_units_width` | test | [Constraints](#constraints) |
| `gmeow_gts::v2::labelling::run::tests::one_quad_completes_with_exactly_its_labelling_debits` | test | [Examples](#examples) |
| `gmeow_gts::v2::labelling::run::tests::one_quad_stops_at_the_final_canonical_line_sequence_debit` | test | [Contract](#contract) |
| `gmeow_gts::v2::labelling::run::tests::the_empty_input_has_no_positions_and_no_lines` | test | [Constraints](#constraints) |
| `gmeow_gts::v2::labelling::run::tests::two_three_cycles_report_three_attaining_children_each` | test | [Examples](#examples) |
<!-- raf:generated:end -->
