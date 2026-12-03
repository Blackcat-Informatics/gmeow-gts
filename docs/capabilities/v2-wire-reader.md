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
  tests:
    - gmeow_gts::test_crate::v2_wire_reader::dispatches_by_the_typed_generation_field
    - gmeow_gts::test_crate::v2_wire_reader::framing_distinguishes_torn_and_undelimitable_tails
    - gmeow_gts::test_crate::v2_wire_reader::the_nesting_bound_applies_from_registry_version_3_in_the_wire_and_in_payloads
    - gmeow_gts::test_crate::v2_frame::the_segment_writer_refuses_an_item_deeper_than_the_nesting_bound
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

## Explanation

Dispatching on the typed generation field, and not on the shape of the bytes, keeps an old or newer file from being read as the current generation. Reporting the tail as data, and not as a failure of the whole read, preserves every item that was fully written.

## Verification

Four tests cover the contract. One reads published vectors of the first generation and of an unsupported generation and a hand-built second-generation opener, and checks the dispatch result. The other appends each kind of bad tail to a valid file and checks the stop and the last complete item. A third reads the nesting corpus at registry versions 2 and 3 and checks the refusal offsets and the payload states. A fourth drives the segment writer past the bound and checks that it refuses and writes nothing.

<!-- raf:generated:verification-matrix -->
| Item | Kind | Section |
| --- | --- | --- |
| `gmeow_gts::test_crate::v2_frame::the_segment_writer_refuses_an_item_deeper_than_the_nesting_bound` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_wire_reader::dispatches_by_the_typed_generation_field` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_wire_reader::framing_distinguishes_torn_and_undelimitable_tails` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_wire_reader::the_nesting_bound_applies_from_registry_version_3_in_the_wire_and_in_payloads` | test | [Constraints](#constraints) |
| `gmeow_gts::v2::reader::read_wire` | doctest | [Usage](#usage) |
<!-- raf:generated:end -->
