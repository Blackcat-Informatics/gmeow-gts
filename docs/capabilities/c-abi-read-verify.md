---
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: CC-BY-4.0
type: Capability
id: cap:c-abi-read-verify
title: "The C ABI read, verify and N-Quads exports"
description: "Reads and verifies GTS bytes as JSON reports, and converts between GTS bytes and N-Quads text through the C ABI library."
state: delivered
bindings:
  code:
    - gts::gts_read_json
    - gts::gts_verify_json
    - gts::gts_to_nquads
    - gts::gts_from_nquads
  tests:
    - gts::tests::read_verify_and_nquads_round_trip
    - gts::tests::invalid_nquads_reports_structured_error
  examples:
    - gts::gts_read_json
depends: []
---

# The C ABI read, verify and N-Quads exports

## Purpose

A caller that holds GTS bytes needs to know whether they read cleanly and whether they verify, and it needs to move the graph they carry to and from N-Quads text. These four exports give a caller those answers through the C ABI without linking the Rust engine.

## Contract

**Read.** `gts_read_json` reads GTS bytes and writes a JSON report with the schema `gts-capi-read-v1`. The report states whether the read was clean.
<!-- raf:tested-by gts::tests::read_verify_and_nquads_round_trip -->

**Verify.** `gts_verify_json` checks GTS bytes and writes a JSON report with the schema `gts-capi-verify-v1`.
<!-- raf:tested-by gts::tests::read_verify_and_nquads_round_trip -->

**N-Quads out.** `gts_to_nquads` writes the N-Quads text of the graph that GTS bytes carry, and the text is UTF-8.
<!-- raf:tested-by gts::tests::read_verify_and_nquads_round_trip -->

**N-Quads in.** `gts_from_nquads` writes GTS bytes from N-Quads text. Text that does not parse fails with the error code `parse-error`, which the error handle reports.
<!-- raf:tested-by gts::tests::invalid_nquads_reports_structured_error -->

## Usage

A caller reads GTS bytes with `gts::gts_read_json` before it trusts them, and it checks the `clean` field of the report. A caller that needs the graph as text calls `gts_to_nquads`, and a caller that has N-Quads text calls `gts_from_nquads` to obtain GTS bytes. Every output buffer is released with `gts_buffer_free`.

## Examples

The documented export `gts::gts_read_json` is the example. A caller passes the bytes of a file it received and refuses the file when the report's `clean` field is false.

## Constraints

- **Schema names.** Each JSON report names its layout in a `schema` field, and a caller checks that name before it reads any other field.
  <!-- raf:tested-by gts::tests::read_verify_and_nquads_round_trip -->

- **Text encoding.** `gts_to_nquads` writes UTF-8 text, which a caller decodes as UTF-8 without a second conversion.
  <!-- raf:tested-by gts::tests::read_verify_and_nquads_round_trip -->

## Explanation

Reading and verifying are separate exports because a caller may need the structural report without the signature judgement, or the reverse. N-Quads is the exchange form that other RDF tools read, so the conversion pair lets a caller move a graph in and out of GTS without a Rust toolchain. The error code is a fixed string so that a binding can branch on it without parsing the message.

## Verification

`cargo test -p gmeow-gts-capi` runs the tests named in the Contract. The C smoke program `rust/capi/examples/smoke.c` calls each export of this capability and runs in hosted CI through `rust/capi/scripts/smoke.sh`.

<!-- raf:generated:verification-matrix -->
| Item | Kind | Section |
| --- | --- | --- |
| `gts::gts_read_json` | doctest | [Usage](#usage), [Examples](#examples) |
| `gts::tests::invalid_nquads_reports_structured_error` | test | [Contract](#contract) |
| `gts::tests::read_verify_and_nquads_round_trip` | test | [Contract](#contract), [Constraints](#constraints) |
<!-- raf:generated:end -->
