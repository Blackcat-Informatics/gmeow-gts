---
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: CC-BY-4.0
type: Capability
id: cap:c-abi-handles
title: "The C ABI handles"
description: "Reports the C ABI version and the package version, and releases the buffers and error handles that the C ABI library returns."
state: delivered
bindings:
  code:
    - gts::gts_abi_version
    - gts::gts_version
    - gts::gts_buffer_free
    - gts::gts_error_free
    - gts::gts_error_code
    - gts::gts_error_message
    - gts::GtsBuffer
    - gts::GtsError
  tests:
    - gts::tests::version_and_abi_version_are_reported
    - gts::tests::invalid_nquads_reports_structured_error
    - gts::tests::unsupported_format_reports_structured_error
  examples:
    - gts::gts_abi_version
depends: []
---

# The C ABI handles

## Purpose

A C caller loads the library and needs three things: the ABI version that the library implements, the package version that it was built from, and a way to release what the library hands back. The buffers and error handles are the values that carry the results and failures of every other export.

## Contract

**Version.** `gts_abi_version` returns the C ABI version number, which changes only when the ABI changes. `gts_version` returns the package version as a static NUL-terminated string that the caller does not free.
<!-- raf:tested-by gts::tests::version_and_abi_version_are_reported -->

**Errors.** `gts_error_code` and `gts_error_message` return NUL-terminated strings that the error handle owns, and they are invalid after `gts_error_free` releases the handle.
<!-- raf:tested-by gts::tests::invalid_nquads_reports_structured_error,gts::tests::unsupported_format_reports_structured_error -->

**Buffers.** `gts_buffer_free` releases the bytes of a buffer that an export wrote, once.
<!-- raf:tested-by gts::tests::unsupported_format_reports_structured_error -->

## Usage

A caller compares the result of `gts::gts_abi_version` with the ABI version its header declares before it makes any other call. The caller releases every buffer with `gts_buffer_free` and every error handle with `gts_error_free`, each exactly once.

## Examples

The documented export `gts::gts_abi_version` is the example. A caller that links a library whose number differs from its header refuses to load it.

## Constraints

- **Release.** A buffer or error handle is released by its matching free function, called once for each handle.
  <!-- raf:tested-by gts::tests::unsupported_format_reports_structured_error -->

- **Static version.** The pointer that `gts_version` returns is static, so the caller does not free it.
  <!-- raf:tested-by gts::tests::version_and_abi_version_are_reported -->

## Explanation

The library owns the memory of every result, so the caller needs a fixed release function for each kind of value. Reading the ABI version before any call lets a caller reject a library whose ABI differs from the one its header declares.

## Verification

`cargo test -p gmeow-gts-capi` runs the tests named in the Contract. The C smoke program `rust/capi/examples/smoke.c` calls every export of this capability and runs in hosted CI through `rust/capi/scripts/smoke.sh`.

<!-- raf:generated:verification-matrix -->
| Item | Kind | Section |
| --- | --- | --- |
| `gts::gts_abi_version` | doctest | [Usage](#usage), [Examples](#examples) |
| `gts::tests::invalid_nquads_reports_structured_error` | test | [Contract](#contract) |
| `gts::tests::unsupported_format_reports_structured_error` | test | [Contract](#contract), [Constraints](#constraints) |
| `gts::tests::version_and_abi_version_are_reported` | test | [Contract](#contract), [Constraints](#constraints) |
<!-- raf:generated:end -->
