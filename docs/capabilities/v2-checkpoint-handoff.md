---
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: CC-BY-4.0
type: Capability
id: cap:v2-checkpoint-handoff
title: "Version 2 checkpoint and handoff verification"
description: "Verifies a checkpoint and handoff between two working files from facts the caller admits, writing no working byte and invoking no guest."
state: delivered
bindings:
  code:
    - gmeow_gts::v2::state
  tests:
    - gmeow_gts::test_crate::v2_state_handoff::the_pair_charges_match_the_stated_subcounts
    - gmeow_gts::test_crate::v2_state_handoff::the_pair_and_its_twenty_controls_match_the_vector
    - gmeow_gts::v2::state::image::tests::a_count_above_a_ceiling_is_a_capacity
    - gmeow_gts::v2::state::image::tests::a_last_bit_at_the_top_of_the_range_is_outside_the_extent
    - gmeow_gts::v2::state::image::tests::a_list_above_its_ceiling_is_refused_before_its_entries
    - gmeow_gts::v2::state::image::tests::a_record_above_one_mebibyte_is_a_capacity
    - gmeow_gts::v2::state::image::tests::layout_arithmetic_beyond_64_bits_is_an_overflow
  examples:
    - gmeow_gts::v2::state::verify_handoff
depends:
  - cap:v2-wire-reader
---

# Version 2 checkpoint and handoff verification

## Purpose

A working file holds the state of an application in two banks of fixed-address pages, protected by a private page key, with decisions recorded in fixed slots. A caller that moves the state from one working file to a successor needs to know whether the successor continues the source and is safe to switch to, without trusting either file.

## Contract

**Authority.** The verifier takes every release identifier, extent, pin, key, grant, head, asset name and field mapping from its caller as a `FileAdmission`, a `Trust`, a `Head`, a `View` and a list of `FieldMap` values. Nothing in either file supplies that authority.
<!-- raf:tested-by gmeow_gts::test_crate::v2_state_handoff::the_pair_and_its_twenty_controls_match_the_vector -->

**Procedure.** `verify_handoff` applies the checks in order and stops at the first failure: release admission and asset resolution, the slot inventory, selection of the decisions, the durability barrier, repeat verification and freeze of the source against its admitted pins, the head comparison, key rotation, the lineage and mapping checks, both banks of the candidate and the freshness of the candidate. The `Handoff` result reports every dimension decided before the stop as a `Verdict`; a dimension whose check never ran stays `None`.
<!-- raf:tested-by gmeow_gts::test_crate::v2_state_handoff::the_pair_and_its_twenty_controls_match_the_vector -->

**Export.** The `export` flag is true only when the whole handoff verified through the initialization of the candidate. Only a separate trusted head of the candidate makes the candidate current, and the dependent effects that wait on the switch are released only then.
<!-- raf:tested-by gmeow_gts::test_crate::v2_state_handoff::the_pair_and_its_twenty_controls_match_the_vector -->

**Capacity.** Every pass runs under the `HandoffLimits` ceilings. A refused charge ends the pass and reports the resource and the total that was requested. The totals of a pass are reported as `Charges`, and the pair of the vector reports the same selection opens, candidate opens, field count and zero working bytes as the reference.
<!-- raf:tested-by gmeow_gts::test_crate::v2_state_handoff::the_pair_charges_match_the_stated_subcounts -->

**Layout limits.** The last value bit and the last presence bit of each field are computed as mathematical integers. A position outside the unsigned 64-bit range is `StateError::Overflow`, and a position inside that range but outside the image extent is `StateError::Invalid`. A record length, page count, page length or field count above its ceiling in P12 section 1 is `StateError::Capacity`. The page count and the field count are judged from the head of the list, before any of its entries.
<!-- raf:tested-by gmeow_gts::v2::state::image::tests::a_count_above_a_ceiling_is_a_capacity,gmeow_gts::v2::state::image::tests::a_last_bit_at_the_top_of_the_range_is_outside_the_extent,gmeow_gts::v2::state::image::tests::a_list_above_its_ceiling_is_refused_before_its_entries,gmeow_gts::v2::state::image::tests::a_record_above_one_mebibyte_is_a_capacity,gmeow_gts::v2::state::image::tests::layout_arithmetic_beyond_64_bits_is_an_overflow -->

**Opacity and support.** An unavailable page key reports `source` or `key_rotation` as `Opaque`. A mapping that needs a repeated field or a presence bit reports `mapping` as `Unsupported`.
<!-- raf:tested-by gmeow_gts::test_crate::v2_state_handoff::the_pair_and_its_twenty_controls_match_the_vector -->

**No effect.** A verification writes no working byte and invokes no guest, and the result reports both counts as zero.
<!-- raf:tested-by gmeow_gts::test_crate::v2_state_handoff::the_pair_and_its_twenty_controls_match_the_vector -->

**Vector.** The pair of working files and its twenty controls give the results the vector records.
<!-- raf:tested-by gmeow_gts::test_crate::v2_state_handoff::the_pair_and_its_twenty_controls_match_the_vector -->

## Usage

Admit each file with a `FileAdmission`, collect the `Trust`, heads, mapping and `View` into a `Request`, and call `gmeow_gts::v2::state::verify_handoff` with the two `Storage` values. `check_clone` judges a clone of the source, which is valid only with fresh key material and continues the source only after epoch zero. Storage implementations provide a `LockedFile` with exact reads and writes, and key use is accounted through a `KeyLedger` in nonrollbackable host storage.

## Examples

A successor whose definition continues the source, whose mapping is authorized and whose banks initialize reports `export` and, with a trusted successor head, releases its waiting effects. A source whose head is behind the trusted head is `Stale`.

## Constraints

- A failure that no check of the procedure decides, such as an admission that names no definition, is a `StateError` and not a verdict.
<!-- raf:tested-by gmeow_gts::test_crate::v2_state_handoff::the_pair_and_its_twenty_controls_match_the_vector -->
- Key reservations survive failure, an unknown, exhausted or unavailable counter is denied before key use, and a successful open releases only its own reservation.
<!-- raf:tested-by gmeow_gts::test_crate::v2_state_handoff::the_pair_and_its_twenty_controls_match_the_vector -->

## Explanation

The verifier is a pure judge: authority comes from the caller, so a file cannot vouch for itself, and the result separates what held, what failed and what could not be decided. Stopping at the first failure and reporting the dimensions decided before it lets a caller act on the partial result. Charging every read, hash and operation to ceilings keeps the cost of a pass bounded by the caller.

## Verification

Three unit tests judge layout arithmetic at the edge of the 64-bit range and a count above each ceiling. Two more judge the length of a record at and above its ceiling, and a list above its ceiling whose entries are invalid. One test compares the work totals of the pair with the subcounts that the reference states. One test compares the result rows of the pair and of its twenty controls with the vector and reports every row that differs.

<!-- raf:generated:verification-matrix -->
| Item | Kind | Section |
| --- | --- | --- |
| `gmeow_gts::test_crate::v2_state_handoff::the_pair_and_its_twenty_controls_match_the_vector` | test | [Contract](#contract), [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_state_handoff::the_pair_charges_match_the_stated_subcounts` | test | [Contract](#contract) |
| `gmeow_gts::v2::state::image::tests::a_count_above_a_ceiling_is_a_capacity` | test | [Contract](#contract) |
| `gmeow_gts::v2::state::image::tests::a_last_bit_at_the_top_of_the_range_is_outside_the_extent` | test | [Contract](#contract) |
| `gmeow_gts::v2::state::image::tests::a_list_above_its_ceiling_is_refused_before_its_entries` | test | [Contract](#contract) |
| `gmeow_gts::v2::state::image::tests::a_record_above_one_mebibyte_is_a_capacity` | test | [Contract](#contract) |
| `gmeow_gts::v2::state::image::tests::layout_arithmetic_beyond_64_bits_is_an_overflow` | test | [Contract](#contract) |
| `gmeow_gts::v2::state::verify_handoff` | doctest | [Usage](#usage) |
<!-- raf:generated:end -->
