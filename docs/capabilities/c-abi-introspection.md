---
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: CC-BY-4.0
type: Capability
id: cap:c-abi-introspection
title: "The C ABI introspection reports"
description: "Writes the build metadata, the capabilities and the format registry of the C ABI library as JSON reports."
state: delivered
bindings:
  code:
    - gts::gts_build_metadata_json
    - gts::gts_capabilities_json
    - gts::gts_formats_json
  tests:
    - gts::tests::capabilities_and_build_metadata_are_reported
    - gts::tests::format_registry_reports_supported_codecs
  examples:
    - gts::gts_capabilities_json
depends: []
---

# The C ABI introspection reports

## Purpose

A caller that embeds the library asks what it is before it relies on it: which build it is, which operations and features it offers, and which formats its registry can convert. These three reports answer those questions in JSON, so that a caller can decide what to call without reading the header.

## Contract

**Build metadata.** `gts_build_metadata_json` writes a JSON object with the schema `gts-capi-build-v1`. It names the package, its version, the core package, the library, the ABI version, the build profile and the target architecture, family, operating system and pointer width.
<!-- raf:tested-by gts::tests::capabilities_and_build_metadata_are_reported -->

**Capabilities.** `gts_capabilities_json` writes a JSON object with the schema `gts-capi-capabilities-v1`. It lists the operations the library offers and the feature flags it was built with, one of which reports the format registry.
<!-- raf:tested-by gts::tests::capabilities_and_build_metadata_are_reported -->

**Format registry.** `gts_formats_json` writes a JSON object with the schema `gts-capi-format-registry-v1`. It lists the identifiers of the formats that the registry supports.
<!-- raf:tested-by gts::tests::format_registry_reports_supported_codecs -->

## Usage

A caller reads `gts::gts_capabilities_json` once after it loads the library, and it uses the operations list to choose the exports it calls. The reports are read-only, and each one is released with `gts_buffer_free`.

## Examples

The documented export `gts::gts_capabilities_json` is the example. A caller that needs the format registry asks it once and keeps the identifiers it receives.

## Constraints

- **Fresh buffers.** Each report is a fresh buffer that the caller releases with `gts_buffer_free`.
  <!-- raf:tested-by gts::tests::capabilities_and_build_metadata_are_reported -->

- **Matching version.** The build report carries the same ABI version number that `gts_abi_version` returns.
  <!-- raf:tested-by gts::tests::capabilities_and_build_metadata_are_reported -->

## Explanation

The reports are JSON because a binding in any language can parse them, and each one carries its own schema name so that a later report layout cannot be mistaken for this one. The format registry is reported rather than hard-coded in the bindings, so a binding that asks the library learns the formats the library actually converts.

## Verification

`cargo test -p gmeow-gts-capi` runs the tests named in the Contract. The C smoke program `rust/capi/examples/smoke.c` calls each report of this capability and runs in hosted CI through `rust/capi/scripts/smoke.sh`.

<!-- raf:generated:verification-matrix -->
| Item | Kind | Section |
| --- | --- | --- |
| `gts::gts_capabilities_json` | doctest | [Usage](#usage), [Examples](#examples) |
| `gts::tests::capabilities_and_build_metadata_are_reported` | test | [Contract](#contract), [Constraints](#constraints) |
| `gts::tests::format_registry_reports_supported_codecs` | test | [Contract](#contract) |
<!-- raf:generated:end -->
