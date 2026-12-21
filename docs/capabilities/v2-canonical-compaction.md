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
  examples: []
depends: []
---

# Canonical compaction of a version 2 file

## Purpose

A canonical file has one fixed layout for a given fold, so two writers that compact the same read write the same bytes. The compaction writer produces that layout for the whole read of a version 2 file.

## Contract

`gmeow_gts::v2::compaction::compact` takes a whole read produced by `read_wire_with_inputs` and an optional profile, and returns the canonical segment bytes. It returns a typed `CompactionError` when the read cannot be compacted. The function reads no file and writes none.

`gts_v2_compact` exposes the writer through the C ABI. Its declaration is the read declaration of `gts_v2_read_result`, with its key inputs, and an optional `profile` (a uint, or `null` for none). It reads the input with that declaration and returns the canonical file in a buffer. A read that stops before its end is refused with the code `read-stopped`; a declaration or read that cannot be compacted is refused with `invalid-argument`.

## Usage

Read the input with whole access, then compact the read:

```rust
let read = read_wire_with_inputs(input, capacity, &keys, cryptographic_units, None)?;
let canonical = compact(&read, None)?;
```

## Examples

The shared writer vectors in `vectors/v2/P4` and `vectors/v2/P7` name the expected output of each case. The test target `v2_compaction_vectors` checks each named output by its SHA-256 digest.

## Constraints

- The read must be whole. A forward read is refused.
- The stop outcomes of P7 section 4.5 are not produced as `[2, code, reason]` outcomes. A failed compaction returns a `CompactionError` variant instead.
- Held rows, bindings and entries (`opaque_term`) are not checked by the writer.
- The total-formed refusal is not implemented.

## Explanation

The writer shares the canonical dictionary construction and the reference encoder with the canonical checker, so a file that the writer produces is checked by the same definitions that judge it.

## Verification

The test target `v2_compaction_vectors` checks the output of each writer-side case against its digest in `vectors/v2/SHA256SUMS`. The gate runs every case except `P7/canonical__constants__rows`, which has one million rows. That case is marked `#[ignore]` and runs by hand with `cargo test --locked --manifest-path rust/Cargo.toml --test v2_compaction_vectors -- --ignored row_frames_hold_one_row_frame_size`.

`scripts/check_wrapper_v2.py` compacts the same cases through `gts_v2_compact`, checks each output against its listed digest, and checks that each C ABI wrapper returns the same bytes.
