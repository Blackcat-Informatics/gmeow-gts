---
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: CC-BY-4.0
type: Capability
id: cap:v2-canonical-compaction
title: "Canonical compaction of a version 2 file"
description: "Writes the canonical segment of a whole version 2 read: the value and blob regions, the canonical dictionary, rows, bindings, suppression entries, the index with its content digest, and the stored bytes."
state: implementing
bindings:
  code:
    - gmeow_gts::v2::compaction
    - gts::gts_v2_compact
    - gts::v2_compact
  tests:
    - gmeow_gts::test_crate::v2_compaction_vectors::blob_set_is_preserved
    - gmeow_gts::test_crate::v2_compaction_vectors::hidden_blob_is_written_once
    - gmeow_gts::test_crate::v2_compaction_vectors::literal_at_the_threshold_is_a_value
    - gmeow_gts::test_crate::v2_compaction_vectors::typed_octets_share_one_value
    - gmeow_gts::test_crate::v2_compaction_vectors::keyed_source_is_written_in_clear
    - gmeow_gts::test_crate::v2_compaction_vectors::state_referent_binding_is_kept
    - gmeow_gts::test_crate::v2_compaction_vectors::blob_declared_twice_rebuilds_from_one
    - gmeow_gts::test_crate::v2_compaction_vectors::row_frames_hold_one_row_frame_size
    - gmeow_gts::test_crate::v2_compaction_vectors::terms_frames_are_cut_by_the_budget
    - gmeow_gts::test_crate::v2_compaction_vectors::literal_and_value_thresholds
    - gmeow_gts::test_crate::v2_compaction_vectors::storage_form_follows_values
    - gmeow_gts::test_crate::v2_compaction_vectors::hidden_content_is_kept
    - gmeow_gts::test_crate::v2_compaction_vectors::labelling_refused_by_its_width_stops
    - gmeow_gts::test_crate::v2_compaction_vectors::held_row_stops_as_opaque_term
    - gmeow_gts::test_crate::v2_compaction_vectors::blob_without_its_units_stops
    - gmeow_gts::test_crate::v2_compaction_vectors::recipe_with_another_digest_stops_as_damaged
    - gmeow_gts::test_crate::v2_compaction_vectors::entry_with_another_length_stops_as_damaged
    - gmeow_gts::test_crate::v2_compaction_vectors::terms_frame_over_the_formed_total_stops
    - gmeow_gts::test_crate::v2_compaction_vectors::declaration_over_the_rebuilt_total_stops
  examples: []
depends: []
---

# Canonical compaction of a version 2 file

## Purpose

A canonical file has one fixed layout for a given fold, so two writers that compact the same read write the same bytes. The compaction writer produces that layout for the whole read of a version 2 file.

## Contract

`gmeow_gts::v2::compaction::compact` takes a whole read produced by `read_wire_with_inputs` and an optional profile. It returns a `CompactionResult`: `Written` with the canonical segment bytes, or `Stopped` with the finding code and reason of a stop that writes no file (P7 4.5). It returns a typed `CompactionError` only when the construction cannot be completed. `CompactionResult::encode` gives the `compaction_result` of P7 4.5. The function reads no file and writes none.

`gts_v2_compact` exposes the writer through the C ABI. Its declaration is the read declaration of `gts_v2_read_result`, with its key inputs, and an optional `profile` (a uint, or `null` for none). It reads the input with that declaration and returns the canonical file in a buffer. A read that stops before its end is refused with the code `read-stopped`; a declaration or read that cannot be compacted is refused with `invalid-argument`.

## Usage

Read the input with whole access, then compact the read:

```rust
let read = read_wire_with_inputs(input, capacity, &keys, cryptographic_units, None)?;
let outcome = compact(&read, None)?;
```

## Examples

The shared writer vectors in `vectors/v2/P4` and `vectors/v2/P7` name the expected output of each case. The test target `v2_compaction_vectors` checks each named output by its SHA-256 digest.

## Constraints

- The read must be whole. A forward read is refused.
- The stops `exceeds_capacity`, `labelling_refused`, `missing_dependency` (blob chunk), `damaged_frame` (blob length or digest) and `opaque_term` for a held row or record of the fold (P3 "Held") are produced as `Stopped`. A terms frame over the declared `formed_bytes_per_read` stops with the reason `total_formed`, judged before a held row. A blob whose only `recipe` declarations the declared `rebuilt_bytes_per_read` refused stops with the reason `total_rebuilt`; a unit or verified recipe that rebuilds the blob writes the file. The read carries both limits as fields of `ReadCapacity`.
- A fold that meets a condition the writer does not decide returns a `CompactionError` variant instead of a stop.

## Explanation

The writer shares the canonical dictionary construction and the reference encoder with the canonical checker, so a file that the writer produces is checked by the same definitions that judge it.

## Verification

The test target `v2_compaction_vectors` checks the output of each writer-side case against its digest in `vectors/v2/SHA256SUMS`. The gate runs every case except `P7/canonical__constants__rows`, which has one million rows. That case is marked `#[ignore]` and runs by hand with `cargo test --locked --manifest-path rust/Cargo.toml --test v2_compaction_vectors -- --ignored row_frames_hold_one_row_frame_size`.

`scripts/check_wrapper_v2.py` compacts the same cases through `gts_v2_compact`, checks each output against its listed digest, and checks that each C ABI wrapper returns the same bytes.
