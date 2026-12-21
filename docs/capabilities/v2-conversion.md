---
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: CC-BY-4.0
type: Capability
id: cap:v2-conversion
title: "Conversion of a first-generation file"
description: "Converts a first-generation source to the canonical file of its image with a conversion proof, or stops with the reason and offset that the conversion contract records."
state: delivered
bindings:
  code:
    - gmeow_gts::v2::convert
  tests:
    - gmeow_gts::test_crate::v2_convert::recorded_conversions_are_reproduced_or_are_named_gaps
    - gmeow_gts::v2::convert::legacy::tests::floats_widen_by_bits_and_keep_the_payload_of_a_nan
    - gmeow_gts::v2::convert::legacy::tests::the_shortest_form_narrows_a_float_that_a_narrower_width_holds
    - gmeow_gts::v2::convert::legacy::tests::a_torn_item_is_distinguished_from_bytes_that_cannot_be_delimited
  examples:
    - gmeow_gts::v2::convert::convert
depends: []
---

# Conversion of a first-generation file

## Purpose

A first-generation file is converted to the canonical version 2 file of its image, with a proof that binds the source to the content of the result. A source that cannot be converted stops at the first item or step that refuses it, by the reason that the conversion contract names.

## Contract

**Recorded conversions.** Under the capacity of the case, a conversion that the shared vectors record as a stop gives that stop, with its reason and offset; one that records a `read_stopped` ends in that `read_stopped`; and one that records a result gives the recorded bytes of the canonical file and the recorded encoding of its proof. The check names each conversion that it does not reproduce.
<!-- raf:tested-by gmeow_gts::test_crate::v2_convert::recorded_conversions_are_reproduced_or_are_named_gaps -->

## Usage

Pass a function that returns the bytes of the source and a `ConvertCapacity` to `gmeow_gts::v2::convert::convert`, which the first example of the rustdoc runs. The result is a `Conversion`: the canonical file and its `ConversionProof`, or a stop. A failed debit of the labelling credit ends in `ConvertError::Stopped` with its `read_stopped`.

## Examples

A stop names the reason, in the vectors by its label, one of `source_damaged`, `source_not_decodable`, `unrepresentable_term`, `unrepresentable_frame`, `source_not_deterministic`, `source_exceeds_capacity` and `content_mismatch`, and the byte offset of the item that it names.

## Constraints

- The converter performs the five steps of the conversion procedure in order and stops at the first stop: the two reads of the source, the image of the source and its content digest, the canonical compaction, the read of the result with the converter's capacity, and the comparison of the two content digests. It returns no result and no proof when it stops.
- A frame under `zstd` with an in-band dictionary is not decoded: the converter ends in `ConvertError::UnsupportedZstdDictionary`.
<!-- raf:tested-by gmeow_gts::test_crate::v2_convert::recorded_conversions_are_reproduced_or_are_named_gaps -->
- A half float widens by its bits: a NaN keeps its sign and payload, and negative zero keeps its sign.
<!-- raf:tested-by gmeow_gts::v2::convert::legacy::tests::floats_widen_by_bits_and_keep_the_payload_of_a_nan -->

- The shortest form of a float is the narrowest width that holds its value, and a value that no narrower width holds stays wide.
<!-- raf:tested-by gmeow_gts::v2::convert::legacy::tests::the_shortest_form_narrows_a_float_that_a_narrower_width_holds -->

- A torn item is distinguished from bytes that cannot be delimited.
<!-- raf:tested-by gmeow_gts::v2::convert::legacy::tests::a_torn_item_is_distinguished_from_bytes_that_cannot_be_delimited -->

## Explanation

Reading the source twice and judging each item in order gives a stop that depends on the source alone, so every converter stops at the same item for the same reason. [P9](../v2/P9.md)

## Verification

One test converts every shared case and compares each recorded stop, `read_stopped`, result and proof. The unit tests check the float forms and the framing of a torn source item.

<!-- raf:generated:verification-matrix -->
| Item | Kind | Section |
| --- | --- | --- |
| `gmeow_gts::test_crate::v2_convert::recorded_conversions_are_reproduced_or_are_named_gaps` | test | [Contract](#contract), [Constraints](#constraints) |
| `gmeow_gts::v2::convert::convert` | doctest | [Usage](#usage) |
| `gmeow_gts::v2::convert::legacy::tests::a_torn_item_is_distinguished_from_bytes_that_cannot_be_delimited` | test | [Constraints](#constraints) |
| `gmeow_gts::v2::convert::legacy::tests::floats_widen_by_bits_and_keep_the_payload_of_a_nan` | test | [Constraints](#constraints) |
| `gmeow_gts::v2::convert::legacy::tests::the_shortest_form_narrows_a_float_that_a_narrower_width_holds` | test | [Constraints](#constraints) |
<!-- raf:generated:end -->
