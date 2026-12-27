---
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: CC-BY-4.0
type: Capability
id: cap:v2-string-index
title: "Version 2 string indexes and substring probe"
description: "Admits the string index frames of a segment against the units they name and decides a substring literal against a verified index without reading the target body."
state: delivered
bindings:
  code:
    - gmeow_gts::v2::string_index
    - gmeow_gts::v2::reader::WireSegment::string_indexes
  tests:
    - gmeow_gts::test_crate::v2_string_index::unit_keys_are_the_distinct_grams_and_window_minima_in_ascending_order
    - gmeow_gts::test_crate::v2_string_index::string_index_cases_hold_under_every_listed_access
    - gmeow_gts::test_crate::v2_string_index::a_probe_decides_nothing_for_bytes_that_the_evidence_is_not_of
    - gmeow_gts::test_crate::v2_string_index::zero_body_exclusion_names_the_plain_row
  examples:
    - gmeow_gts::v2::string_index::select_string_index
depends:
  - cap:v2-wire-reader
---

# Version 2 string indexes and substring probe

## Purpose

A `string_index` frame binds a `binary_fuse16_w11` filter to one unit: a blob or chunk frame, or a member of a pack. A caller that searches for a literal uses the filter to rule out units that cannot hold it, without reading their bodies.

## Contract

**Unit keys.** The keys of a unit are the distinct overlapping three-byte grams of its bytes and, for each complete 16-byte window, the least of the eleven six-byte grams of the window by rank and then key. They are returned in ascending order.
<!-- raf:tested-by gmeow_gts::test_crate::v2_string_index::unit_keys_are_the_distinct_grams_and_window_minima_in_ascending_order -->

**Admission and comparison.** The reader admits the string indexes of a segment in frame order. A payload whose segment length is not a power of two from 4 to 262144, whose counts the length cannot hold, or whose fingerprint strings or trailing bytes have another size is refused with a typed fault and is not admitted. Each admitted index is compared with the retained occurrence it names: the verdict is `Verified` when the target is retained, its digest holds and every key of its body is in the filter, `Unverified` when the target cannot be compared, and `Contradicted` when the binding or the filter does not agree with the target. The same cases give the same verdicts under every listed way of reading the input.
<!-- raf:tested-by gmeow_gts::test_crate::v2_string_index::string_index_cases_hold_under_every_listed_access -->

**Probe.** A probe decides one literal against a verified index. The decision is `Possible` when every key of the literal is in the filter, `Exclude` when the filter lacks a key, the index carries the `exclusion_attested` law and a qualifying signature authenticates it, and `Unknown` otherwise. A literal of fewer than three bytes, a literal above the literal limit and a probe limit below the probe count of the literal each give `Unknown` and report no index identifier.
<!-- raf:tested-by gmeow_gts::test_crate::v2_string_index::string_index_cases_hold_under_every_listed_access,gmeow_gts::test_crate::v2_string_index::a_probe_decides_nothing_for_bytes_that_the_evidence_is_not_of,gmeow_gts::test_crate::v2_string_index::zero_body_exclusion_names_the_plain_row -->

**Evidence.** A probe names its target by position, member, unit name and length, and is bound to the bytes of the read. Bytes that the read is not of, and a name or length that the index does not hold, decide nothing.
<!-- raf:tested-by gmeow_gts::test_crate::v2_string_index::a_probe_decides_nothing_for_bytes_that_the_evidence_is_not_of -->

## Usage

Read the input with `gmeow_gts::v2::reader::read_wire`, take the admitted indexes of a segment from `WireSegment::string_indexes`, and decide a literal with `gmeow_gts::v2::string_index::select_string_index`. The plan holds the decision, the identifier of the index that decided and the key identifier of the signer of an `exclude` decision.

## Examples

A literal whose keys the filter of an attested index lacks, under a signed index, is excluded. The same literal against bytes that differ from the bytes of the read is `Unknown`.

## Constraints

- A probe reads no target body, checks no signature and uses no key outside the retained evidence.
<!-- raf:tested-by gmeow_gts::test_crate::v2_string_index::a_probe_decides_nothing_for_bytes_that_the_evidence_is_not_of -->
- No count of a payload is trusted for an allocation.
<!-- raf:tested-by gmeow_gts::test_crate::v2_string_index::string_index_cases_hold_under_every_listed_access -->

## Explanation

A filter admits false positives and no false negatives, so a missing key proves that a unit lacks a literal and a present key proves nothing. The index is evidence only after it is compared with its target, and an exclusion needs an attested law and an authenticating signature because the filter alone is a claim of its writer. Binding a probe to the bytes of the read keeps a plan from being applied to a file that the evidence is not of.

## Verification

The tests compare the unit keys, the admission verdicts under every listed access, and the probe plans with the published cases, and check that a probe over other bytes or another unit name decides nothing.

<!-- raf:generated:verification-matrix -->
| Item | Kind | Section |
| --- | --- | --- |
| `gmeow_gts::test_crate::v2_string_index::a_probe_decides_nothing_for_bytes_that_the_evidence_is_not_of` | test | [Contract](#contract), [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_string_index::string_index_cases_hold_under_every_listed_access` | test | [Contract](#contract), [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_string_index::unit_keys_are_the_distinct_grams_and_window_minima_in_ascending_order` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_string_index::zero_body_exclusion_names_the_plain_row` | test | [Contract](#contract) |
| `gmeow_gts::v2::string_index::select_string_index` | doctest | [Usage](#usage) |
<!-- raf:generated:end -->
