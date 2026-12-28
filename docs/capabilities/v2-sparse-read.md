---
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: CC-BY-4.0
type: Capability
id: cap:v2-sparse-read
title: "Version 2 read by range"
description: "Answers a query about one segment by reading only the ranges that its index places, each charged before it is read."
state: delivered
bindings:
  code:
    - gmeow_gts::v2::sparse
  tests:
    - gmeow_gts::test_crate::v2_access::every_sparse_vector_reads_as_recorded
  examples:
    - gmeow_gts::v2::sparse::read_by_range
depends: []
---

# Version 2 read by range

## Purpose

A caller that holds a very large file, or a file behind a slow source, needs the content of a few frames. A read by range reaches them through the index of one segment without reading the rest of the file.

## Contract

**Recorded answer.** A read by range gives the recorded answer, reads exactly the recorded ranges in order and charges the recorded total decoded length, for every shared case that records them.
<!-- raf:tested-by gmeow_gts::test_crate::v2_access::every_sparse_vector_reads_as_recorded -->

## Usage

Pass a `RangeSource`, a `Query` and the read capacity to `gmeow_gts::v2::sparse::read_by_range`. The result is an `Answer` in place of a read result, and the rustdoc example reads an empty source. A read that the source fails, a capacity that refuses it or a check that fails ends it with the outcome `unknown` and the reason of that failure.

## Examples

A query of one segment reads the locator at its end, the `offsets` item before it and the ranges that the index places, and returns the items that the query selects with their visibility.

## Constraints

- A range is charged before it is read and is never read or charged twice.
<!-- raf:tested-by gmeow_gts::test_crate::v2_access::every_sparse_vector_reads_as_recorded -->
- A sparse read takes no key input and runs no labelling or cryptographic operation, so it debits nothing from the work budget.
<!-- raf:tested-by gmeow_gts::test_crate::v2_access::every_sparse_vector_reads_as_recorded -->
- The locator may name either index kind. Both give the same graph and unit answers. At the header check, a sparse reader requires a readable generation 2 opener declaring registry 3. A foreign declaration fails this check with reason `header`.
<!-- raf:tested-by gmeow_gts::test_crate::v2_access::every_sparse_vector_reads_as_recorded -->

## Explanation

The procedure of the specification names every range in order, so two readers of one file make the same reads and the same charges, whatever their source. [P7](../v2/P7.md)

## Verification

One test reads every shared sparse case and compares the answer, the ranges and the charge with the recording. The test reports each differing answer, range or charge and fails on any difference.

<!-- raf:generated:verification-matrix -->
| Item | Kind | Section |
| --- | --- | --- |
| `gmeow_gts::test_crate::v2_access::every_sparse_vector_reads_as_recorded` | test | [Contract](#contract), [Constraints](#constraints) |
| `gmeow_gts::v2::sparse::read_by_range` | doctest | [Usage](#usage) |
<!-- raf:generated:end -->
