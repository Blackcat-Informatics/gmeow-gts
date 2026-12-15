<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Field reference

Use [P2](../v2/P2.md) for the exact assignments. Codes are local to their table.
For instance 14 names a commit in the frame table and a stored-check warning in the
finding table. Keep the table name with the number in a diagnostic.

## Read an envelope

| Registry | Frame codes in order | Look up |
|---|---|---|
| 1 | 1 terms, 2 quads, 3 reifier_bindings, 4 annotations, 5 empty_graphs, 6 bindings, 7 suppress | [P3](../v2/P3.md) |
| 1 | 8 chunk, 9 blob, 10 recipe, 11 value, 12 external, 13 pack | [P4](../v2/P4.md) |
| 1 | 14 commit, 15 index, 16 parity | [P5](../v2/P5.md) |
| 2 | 17 keys, 18 sealed | [P8](../v2/P8.md) |
| 3 | 19 snapshot, 20 certification | [P10](../v2/P10.md), [P11](../v2/P11.md) |
| 3 | 21 structural_index, 22 summary | [P5](../v2/P5.md) |
| 3 | 23 state_page, 24 executable | [P12](../v2/P12.md) |
| 3 | 25 string_index | [P5](../v2/P5.md#46-unit-substring-indexes) |
| 3 | 26 source_index | [P5](../v2/P5.md#47-source-indexes) |

Parity and state pages are transparent. A `snapshot_locator` is an item kind.
A `sealed_members` record is an inner type. Neither occupies a row in the frame table.

For algorithms start with [items, storage and algorithms](../v2/P2.md#41-items-options-storage-codecs-and-algorithms)
and [hash contexts](../v2/P2.md#46-the-hash-context-table). Check P8 for sealing contexts,
L1 for labelling, P11 for certification policy and P12 for the private slot schedule.
The ordinary signature suite combines ML-DSA-65 and Ed25519. The archival policy uses
different algorithms and evidence. Do not select a verifier from a key length alone.

## Decide which profile to apply

A segment header can name one profile. Choose core alone when none of these additional
checks is needed. A multi-segment artifact can use different profiles subject to their
individual placement rules. A profile declaration alone supplies no verification result.

| Code and profile | Choose it for | Also establish independently |
|---|---|---|
| 1 [dist](../v2/PF-dist.md) | One canonical distribution segment within the frame ceilings | Whole-read capacity and verification outcome |
| 2 [evidence](../v2/PF-evidence.md) | Trusted signatures covering commits | Signing authority and any time requirement |
| 3 [stream](../v2/PF-stream.md) | Commit cadence and parity spans in a live feed | Durability of the receiving store and resume point |
| 4 [bundle](../v2/PF-bundle.md) | Declared nested files with shared limits | Application acceptance of each required child |
| 5 [files](../v2/PF-files.md) | File tree semantics | Safe mapping to the actual host |
| 6 [container](../v2/PF-container.md) | Successive exports of web resources and containment | Access to the origin and completeness of collection |
| 7 [rollset](../v2/PF-rollset.md) | Ordered catalogue of rolled member files | Agreement of the external members with the catalogue |

## Diagnose a result

Look up severity, reason, required subject and position in [P2 §§5–6](../v2/P2.md).
Read findings in their specified order. For a stopped read inspect the stop separately.

| Code or outcome | First question | Follow-up |
|---|---|---|
| 9 `torn_tail` | Did the source really end? | Preserve the suffix and confirm the object version. |
| 11 `chain_break` or 12 `healed_link` | Which predecessor did the next frame use? | Compare stored and effective identifiers and re-evaluate coverage. |
| 13 `damaged_frame` or 14 `stored_check_mismatch` | Did storage, decoding, reconstruction or content verification fail? | Retain both the stored check and decoded result. |
| 15 or 16 | Was the opener counted as a leaf? | Compare frame count and recompute the root independently. |
| 17 `uncommitted_tail` | Which ordinary positions follow the committed prefix? | Apply both closing-index exceptions. |
| 18 `index_claim_failed` | Which checked claim disagrees? | Inspect actual frame positions before trusting a lookup. |
| 19 `missing_dependency` | Is the referenced object declared and available? | Resolve the missing dependency under the admitted policy. |
| 20 `exceeds_capacity` | Which bound or mark applied? | Inspect omissions in the resulting read. |
| `budget` or `cancelled` | Where did the read stop? | Keep the typed stop. Publish no normal result. |
| `indeterminate` | Is this a transaction, exchange or signed policy outcome? | Use the operation-specific rules. Never translate uncertainty to success. |
