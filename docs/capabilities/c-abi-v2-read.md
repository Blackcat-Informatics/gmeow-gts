---
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: CC-BY-4.0
type: Capability
id: cap:c-abi-v2-read
title: "C ABI version 2 read report"
description: "Reads whole-input version 2 bytes through the C ABI and returns a gts-capi-read-v2 report of each segment's opener, scan state, frames, head and framing failure, and the stop reason."
state: implementing
bindings:
  code:
    - gmeow_gts::v2::ReadCapacity
    - gts::gts_v2_read_json
    - gts::v2_read_json
    - gts::gts_v2_read_result
    - gts::gts_v2_read_nested_results
  tests:
    - gts::tests::v2_read_reports_each_segment_and_its_stop
  examples:
    - gts::v2_read_json
depends:
  - cap:v2-wire-reader
---

# C ABI version 2 read report

## Purpose

A caller in a language other than Rust reads a version 2 file through the C ABI and receives the wire observations of each segment as JSON, without linking the Rust engine.

## Contract

**Read.** `gts_v2_read_json` reads the input with the default read capacity of the version 2 reader and returns a `gts-capi-read-v2` report. It writes nothing to the input and returns an error only for an invalid argument or a panic.

**Report.** The report holds `schema`, `input_length`, `segments` and `stop`. Each segment entry holds `opener` (`header`, `header-unreadable`, `resync` or `resync-unreadable`), `scanned`, `frames`, `head` (hexadecimal, or null) and `framing_failure`. `stop` is null when the read reached the end of the input, and otherwise one of `work`, `framing`, `item-limit` or `nesting-depth`.

**Read result.** `gts_v2_read_result` reads the input under a read declaration and returns the `read_result` as deterministic CBOR, with the key inputs that the declaration states. `gts_v2_read_nested_results` reads the same input under the same declaration and returns the list `nested_results` that the bundle profile delivers beside the `read_result`: an array of `[name, depth, read_result]` records, empty when no nested file is read.

> [!PROPOSED change:c-abi-v2-read-bindings]
> The language bindings over `gts_v2_read_json` return the report unchanged. Each binding is complete only when its hosted checks have run.

## Usage

Call `gts_v2_read_json` with the bytes of a file and release the returned buffer with `gts_buffer_free`. The C++ wrapper exposes the same report as `v2_read_json`.

## Examples

A version 2 vector read through the export reports a `header` opener for its first segment and the length of its input.

## Constraints

- The report is an observation of the wire. It carries no verdict on a signature, a payload or a claim.
- The language bindings over this export are not all complete, so the capability stays `implementing` until each binding and the results table are finished.

## Explanation

The export reuses the version 2 wire reader without a second parser, so the report reflects the same observations that the Rust reader produces.

## Verification

The Rust binding test reads the version 2 vector `vectors/v2/P11/source.gts` and checks the schema, the input length and the opener of the first segment.

<!-- raf:generated:verification-matrix -->
| Item | Kind | Section |
| --- | --- | --- |
| `gts::tests::v2_read_reports_each_segment_and_its_stop` | test | [Verification](#verification) |
| `gts::v2_read_json` | doctest | [Verification](#verification) |
<!-- raf:generated:end -->
