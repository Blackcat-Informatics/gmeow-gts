---
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: CC-BY-4.0
type: Change
id: change:rust-conformance-observer
title: "Add the Rust conformance observer"
description: "Adds the Rust example that reads the shared v2 read work list through the C ABI library and writes its observations, and keeps the capability implementing until the observer's comparison passes in the merge gate."
changes: [cap:rust-conformance-observer]
affects: []
contract_effect: changes
items: []
---

## Summary

The Rust observer is the example target `observe_reads` of the `gmeow-gts-capi` crate. It reads each job of the work list that `scripts/v2_read_work.py` writes, and it answers the profile report of each read that asks for one. It is the Rust engine's part of the conformance comparison.

## Scope

The record covers the example target and its capability document. It changes no code that ships in the library, and no specification or vector.

## Completion

The capability stays implementing until the merge gate passes with the observer in the tree and its observations match the corpus.
