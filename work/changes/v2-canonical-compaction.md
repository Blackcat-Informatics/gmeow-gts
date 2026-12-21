---
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: CC-BY-4.0
type: Change
id: change:v2-canonical-compaction
title: "Write the canonical compaction of a version 2 file"
description: "Adds the compaction writer for the writer-side vectors with every stop outcome of P7 4.5, and carries the declared formed and rebuilt limits of the read to the fold and the writer."
changes: [cap:v2-canonical-compaction]
affects:
  - cap:v2-canonical-compaction#contract
contract_effect: changes
items: []
---

## Summary

The compaction writer produces the canonical segment for the writer-side cases and returns every stop of P7 section 4.5 as an outcome: `labelling_refused`, `missing_dependency`, `damaged_frame`, `opaque_term` and `exceeds_capacity` with the reasons `total_formed` and `total_rebuilt`. `ReadCapacity` carries the declared `formed_bytes_per_read` and `rebuilt_bytes_per_read` to the fold and to the blob region, in place of the constant of the format.
