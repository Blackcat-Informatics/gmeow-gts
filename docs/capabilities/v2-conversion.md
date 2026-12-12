---
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: CC-BY-4.0
type: Capability
id: cap:v2-conversion
title: "Conversion of a first-generation file"
description: "Reads a first-generation source and stops at the first item that its conversion refuses, with the stop that the conversion contract records."
state: delivered
bindings:
  code:
    - gmeow_gts::v2::convert
  tests:
    - gmeow_gts::test_crate::v2_convert::recorded_stops_are_reproduced_or_are_named_gaps
    - gmeow_gts::v2::convert::legacy::tests::floats_widen_by_bits_and_keep_the_payload_of_a_nan
    - gmeow_gts::v2::convert::legacy::tests::the_shortest_form_narrows_a_float_that_a_narrower_width_holds
    - gmeow_gts::v2::convert::legacy::tests::a_torn_item_is_distinguished_from_bytes_that_cannot_be_delimited
  examples:
    - gmeow_gts::v2::convert::convert
depends: []
---

# Conversion of a first-generation file

## Purpose

A first-generation file is read by the converter, which judges its items in source order and reports the first item that cannot be converted, by the reason that the conversion contract names.

## Contract

**Recorded stops.** A conversion that the shared vectors record as a stop gives that stop, with its reason and offset, under the capacity of the case. A conversion that records a result is not decided: the converter ends in `ConvertError::NotPorted`, and the check names each such conversion and each conversion whose stop is decided after the first step.
<!-- raf:tested-by gmeow_gts::test_crate::v2_convert::recorded_stops_are_reproduced_or_are_named_gaps -->

## Usage

Pass a function that returns the bytes of the source and a `ConvertCapacity` to `gmeow_gts::v2::convert::convert`, which the first example of the rustdoc runs. The result is a `Conversion` that stopped, or an error.

## Examples

A stop names the reason, in the vectors by its label, one of `source_damaged`, `source_not_decodable`, `unrepresentable_term`, `unrepresentable_frame`, `source_not_deterministic`, `source_exceeds_capacity` and `content_mismatch`, and the byte offset of the item that it names.

## Constraints

- The mapping of the source to a version 2 fold, the digest of that fold, the canonical compaction and the read of the result are not ported: a source that no item stops ends in `ConvertError::NotPorted`, never in a result or a proof.
<!-- raf:tested-by gmeow_gts::test_crate::v2_convert::recorded_stops_are_reproduced_or_are_named_gaps -->
- A half float widens by its bits: a NaN keeps its sign and payload, and negative zero keeps its sign.
<!-- raf:tested-by gmeow_gts::v2::convert::legacy::tests::floats_widen_by_bits_and_keep_the_payload_of_a_nan -->

- The shortest form of a float is the narrowest width that holds its value, and a value that no narrower width holds stays wide.
<!-- raf:tested-by gmeow_gts::v2::convert::legacy::tests::the_shortest_form_narrows_a_float_that_a_narrower_width_holds -->

- A torn item is distinguished from bytes that cannot be delimited.
<!-- raf:tested-by gmeow_gts::v2::convert::legacy::tests::a_torn_item_is_distinguished_from_bytes_that_cannot_be_delimited -->

## Explanation

Reading the source twice and judging each item in order gives a stop that depends on the source alone, so every converter stops at the same item for the same reason. [P9](../v2/P9.md)

## Verification

One test converts every shared case and compares each recorded stop. The unit tests check the float forms and the framing of a torn source item.

<!-- raf:generated:verification-matrix -->
| Item | Kind | Section |
| --- | --- | --- |
| `gmeow_gts::test_crate::v2_convert::recorded_stops_are_reproduced_or_are_named_gaps` | test | [Contract](#contract), [Constraints](#constraints) |
| `gmeow_gts::v2::convert::convert` | doctest | [Usage](#usage) |
| `gmeow_gts::v2::convert::legacy::tests::a_torn_item_is_distinguished_from_bytes_that_cannot_be_delimited` | test | [Constraints](#constraints) |
| `gmeow_gts::v2::convert::legacy::tests::floats_widen_by_bits_and_keep_the_payload_of_a_nan` | test | [Constraints](#constraints) |
| `gmeow_gts::v2::convert::legacy::tests::the_shortest_form_narrows_a_float_that_a_narrower_width_holds` | test | [Constraints](#constraints) |
<!-- raf:generated:end -->
