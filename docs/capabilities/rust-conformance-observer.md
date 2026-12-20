---
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: CC-BY-4.0
type: Capability
id: cap:rust-conformance-observer
title: "The Rust conformance observer"
description: "Reads the shared v2 read work list through the C ABI library and writes one JSON observation per job, with the profile report of each read that asks for one."
state: implementing
bindings:
  code: []
  tests: []
  examples:
    - gmeow_gts_capi::example_crate::observe_reads
depends: []
---

# The Rust conformance observer

## Purpose

The conformance comparison of every engine reads one shared work list. The Rust observer reads that list through the C ABI library and reports what each read produced, so the Rust engine takes part in the comparison with the other engines.

## Contract

**Observation.** `observation` reads one work-list job and answers its observation: the job identifier, the two digests, and either the read result as hexadecimal or the error code of a failed read.

**Profile report.** `profile_report` answers the profile report of a read result: each failed profile check with the sum of the counts of its `profile_violation` findings, in ascending check order.

## Usage

Build the example from the `gmeow-gts-capi` crate and run it with the work list and an output path as its two arguments.

## Examples

The work list is the one that `scripts/v2_read_work.py` writes. Its consumer is the comparison in `scripts/count_ts_reads.py`.

## Constraints

A job whose read fails with an I/O error is recorded with that error and no read result. A profile row whose read result is not well-formed CBOR stops the observer with an error; it is not recorded as an observation.

## Explanation

The profile report is a projection, not a verdict: the observer reports the counts the read produced, and the comparison decides whether they match the corpus.

## Verification

The observer runs over the work list and its observations are compared with the corpus. No Rust unit test binds this capability yet.
