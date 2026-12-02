<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# GIP — Evidence for compound snapshot queries

**Decision status** — `accepted`. Compound answers carry the rows and absence proofs that decide their solutions. Each operator states when its result is complete. [P10 §7](../v2/P10.md#7-compound-query-evidence)

## 5. Vectors

The compound query vectors are in [`vectors/v2/P10/snapshot-query-evidence/`](../../vectors/v2/P10/snapshot-query-evidence/INDEX.md).
Each case gives its primitive scans with their results, a compound query and the expected typed result, including the
scans that decide it.
