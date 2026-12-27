---
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: CC-BY-4.0
type: Capability
id: cap:c-abi-files
title: "The C ABI files exports"
description: "Packs paths into files-profile GTS bytes, unpacks a clean archive into a directory and reports the differences between an archive and a directory, through the C ABI library."
state: delivered
bindings:
  code:
    - gts::gts_files_pack
    - gts::gts_files_unpack
    - gts::gts_files_diff_json
  tests:
    - gts::tests::files_pack_and_diff_report_a_clean_tree_and_a_change
    - gts::tests::unpack_rejects_null_output_before_side_effects
  examples:
    - gts::gts_files_pack
depends: []
---

# The C ABI files exports

## Purpose

A caller archives a directory tree as GTS bytes, restores it into a directory, and checks whether a directory still matches an archive. These three exports give a C caller the files profile of GTS without the Rust engine, so a backup or sync tool in another language can use the same archive format.

## Contract

**Pack.** `gts_files_pack` packs the paths that the caller lists into files-profile GTS bytes, and it writes the bytes to an output buffer that the caller releases with `gts_buffer_free`.
<!-- raf:tested-by gts::tests::files_pack_and_diff_report_a_clean_tree_and_a_change -->

**Diff.** `gts_files_diff_json` compares an archive with a directory and writes a JSON report with the schema `gts-capi-files-diff-v1`. The report's `clean` field is true when no file differs.
<!-- raf:tested-by gts::tests::files_pack_and_diff_report_a_clean_tree_and_a_change -->

**Unpack.** `gts_files_unpack` writes the files of a clean archive into a destination directory. A null output buffer is refused with the invalid-argument status before anything is written to the destination.
<!-- raf:tested-by gts::tests::unpack_rejects_null_output_before_side_effects -->

## Usage

A caller packs a directory with `gts::gts_files_pack`, keeps the archive, and later compares the directory with `gts_files_diff_json` to decide whether it changed. A caller restores an archive into an empty destination with `gts_files_unpack`. Every output buffer is released with `gts_buffer_free`.

## Examples

The documented export `gts::gts_files_pack` is the example. A caller that archives a project directory passes its path in a one-element list and keeps the bytes it receives.

## Constraints

- **Round trip.** An archive that was packed from a directory reports clean against that directory until a file in it changes.
  <!-- raf:tested-by gts::tests::files_pack_and_diff_report_a_clean_tree_and_a_change -->

## Explanation

Packing, diffing and unpacking share one archive format, so a directory that an archive was packed from reports clean against that archive. The packer refuses a symbolic link and any entry that is neither a file nor a directory, so an archive holds only the regular content that was asked for. The output-buffer check runs before the destination is touched, because an unpack that fails after it began writing would leave a partial tree that the caller cannot tell from a successful one.

## Verification

`cargo test -p gmeow-gts-capi` runs the tests named in the Contract. The C smoke program `rust/capi/examples/smoke.c` calls each export of this capability and runs in hosted CI through `rust/capi/scripts/smoke.sh`.

<!-- raf:generated:verification-matrix -->
| Item | Kind | Section |
| --- | --- | --- |
| `gts::gts_files_pack` | doctest | [Usage](#usage), [Examples](#examples) |
| `gts::tests::files_pack_and_diff_report_a_clean_tree_and_a_change` | test | [Contract](#contract), [Constraints](#constraints) |
| `gts::tests::unpack_rejects_null_output_before_side_effects` | test | [Contract](#contract) |
<!-- raf:generated:end -->
