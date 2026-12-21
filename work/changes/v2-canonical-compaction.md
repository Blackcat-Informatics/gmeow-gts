---
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: CC-BY-4.0
type: Change
id: change:v2-canonical-compaction
title: "Write the canonical compaction of a version 2 file"
description: "Adds the compaction writer for the writer-side vectors, and keeps the capability implementing until its stop outcomes, held rows, bindings and total-formed refusal are implemented."
changes: [cap:v2-canonical-compaction]
affects:
  - cap:v2-canonical-compaction#contract
contract_effect: changes
items: []
---

## Summary

The compaction writer produces the canonical segment for the 21 writer-side cases, and returns the stop `labelling_refused` of P7 section 4.5 as an outcome. The writer does not yet produce the other stops of section 4.5, check held rows, bindings and entries, or refuse a total formed beyond its bound. The capability stays implementing until those are done.
