---
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: CC-BY-4.0
type: Capability
id: cap:c-abi-formats
title: "The C ABI format conversion exports"
description: "Converts GTS bytes to and from every format in the registry through the C ABI library, selecting a format by its identifier, media type or extension."
state: delivered
bindings:
  code:
    - gts::gts_to_format
    - gts::gts_from_format
  tests:
    - gts::tests::registered_formats_round_trip_through_c_abi
    - gts::tests::media_type_and_extension_dispatch_share_the_registry
    - gts::tests::unsupported_format_reports_structured_error
  examples:
    - gts::gts_to_format
depends: []
---

# The C ABI format conversion exports

## Purpose

A caller converts a graph between GTS and the text formats that the registry supports, such as Turtle and JSON-LD, without running the Rust engine itself. The two exports are the only conversion path of the C ABI for those formats, so they must select a format the same way the engine does.

## Contract

**Serialize.** `gts_to_format` writes the graph of GTS bytes as text in the format that the caller names. An unknown format fails with the invalid-argument status, and its error handle names the format as unsupported.
<!-- raf:tested-by gts::tests::unsupported_format_reports_structured_error -->

**Parse.** `gts_from_format` reads text in a registered format and writes GTS bytes. Bytes that were written this way read back clean through `gts_read_json`.
<!-- raf:tested-by gts::tests::registered_formats_round_trip_through_c_abi -->

**Dispatch.** A media type and a file extension that name the same format select the same codec in the registry.
<!-- raf:tested-by gts::tests::media_type_and_extension_dispatch_share_the_registry -->

## Usage

A caller passes the format name, the media type or the extension to `gts::gts_to_format` or `gts_from_format`, and it receives the text or the GTS bytes in an output buffer that it releases with `gts_buffer_free`. A caller that does not know the format in advance asks `gts_formats_json` for the supported identifiers.

## Examples

The documented export `gts::gts_to_format` is the example. A caller that needs Turtle from a file passes the file's bytes and the Turtle media type, and it receives the text in one call.

## Constraints

- **Format names.** A format name must be a registered identifier, media type or extension, and any other value is refused rather than guessed.
  <!-- raf:tested-by gts::tests::unsupported_format_reports_structured_error -->

## Explanation

Identifiers, media types and extensions all pass through one registry, so a caller that holds a file name and a caller that holds a media type from an HTTP header reach the same codec. A conversion that round-trips through a registered format reads back clean, which is the check that the codec and the GTS writer agree.

## Verification

`cargo test -p gmeow-gts-capi` runs the tests named in the Contract. The C smoke program `rust/capi/examples/smoke.c` calls each export of this capability and runs in hosted CI through `rust/capi/scripts/smoke.sh`.

<!-- raf:generated:verification-matrix -->
| Item | Kind | Section |
| --- | --- | --- |
| `gts::gts_to_format` | doctest | [Usage](#usage), [Examples](#examples) |
| `gts::tests::media_type_and_extension_dispatch_share_the_registry` | test | [Contract](#contract) |
| `gts::tests::registered_formats_round_trip_through_c_abi` | test | [Contract](#contract) |
| `gts::tests::unsupported_format_reports_structured_error` | test | [Contract](#contract), [Constraints](#constraints) |
<!-- raf:generated:end -->
