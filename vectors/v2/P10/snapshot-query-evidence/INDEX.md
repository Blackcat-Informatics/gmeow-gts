<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Compound query evidence

Each expected result follows from the composition laws of [P10 §7](../../../../docs/v2/P10.md#7-compound-query-evidence).
The independent evaluator in `python/tests/test_snapshot_query_evidence.py` checks the recorded rows and deciding evidence.

`cases.json` names three `snapshots`. The snapshots `visible` and `visible-other-layout` share one
binding and have distinct layout pins. The snapshot `whole` differs in variant and dataset digest.
Each primitive scan names its `snapshot` and supplies its pattern and scan result. It also gives a compound query and the expected result with the scans that decide it. A scan result is
taken as input: the vectors assume the checks listed under `assumes`, and they test no block.

For these observations only, order `solutions`, `undecided` and complete `witnesses`
by the bytes of each element's JSON encoding with sorted object keys, ASCII escapes,
a space after each comma and a space after each colon. Preserve duplicates and keep
each proof with its solution. Keep the recorded order of scans and evidence. This
presentation gives a unique array for comparing the solution bag under P10 §7.2.

Each expected result gives its `consulted` list: the scans read, in reading order. An exact result also gives `decided_by`, the scans that decide it. An incomplete result gives no `decided_by`; it gives `witnesses`, each observed solution with its proof, the scans whose verified rows make it a match. An existence answer reports the proof of its witness as `decided_by`, so a compound witness can name several scans. The reading order is the fixture policy; a production planner may read in another order under the same laws. Scans are read left operand first and outer before inner, and an operation stops once a deciding result is known. A scan that is never read cannot fail the operation.

Terms are written in N-Triples form and compared as opaque strings. A blank node `_:b0` stands for a projected
blank-node label. A `null` graph is the default graph. A slot that begins with `?` is a variable. Digests and evidence
entries are opaque labels.

| case | law | result |
|---|---|---|
| `join-exact-shared-blank-node` | join of complete scans across two layouts of one dataset | `exact` |
| `join-empty-exact-both-complete` | empty exact join | `exact`, no solution |
| `join-absent-side-decides` | a complete empty left side decides alone; the right side is not read | `exact`, no solution |
| `join-partial-side-observed` | partial side | `incomplete` with observed solutions |
| `ask-witness-under-partial-scan` | existence from one verified row | `exact` true |
| `ask-partial-scan-without-witness` | no false answer from partial coverage | `incomplete` |
| `ask-false-from-complete-scan` | false answer from complete coverage | `exact` false |
| `not-exists-correlated-complete` | negation decided per outer solution | `exact` |
| `not-exists-correlated-undecided` | partial inner scan with no row | `incomplete` with an undecided solution |
| `not-exists-partial-outer` | partial outer side | `incomplete` |
| `exists-correlated-partial-witness` | witness in a partial inner scan | `exact` |
| `bind-join-absent-outer` | complete empty outer side | `exact`, no solution |
| `bind-join-partial-inner` | partial inner scan | `incomplete` |
| `count-bag-of-witnesses` | bag count of a projection | `exact` 3 |
| `count-distinct-bindings` | `DISTINCT` count of the same projected mappings | `exact` 2 |
| `count-exact-zero` | empty exact count | `exact` 0 |
| `count-withheld-continuation-lower-bound` | withheld continuation | `incomplete`, lower bound 2 |
| `count-distinct-withheld-continuation-lower-bound` | `DISTINCT` lower bound | `incomplete`, lower bound 1 |
| `graph-variable-ranges-over-named-graphs` | graph variable over named graphs only | `exact` |
| `graph-bound-named-scope` | bound named graph joined with the default graph | `exact` |
| `term-equality-lexical-form` | no value equality | `exact`, no solution |
| `term-equality-language-text` | no case folding | `exact`, no solution |
| `binding-other-variant` | scans of two bindings | `unsupported`, `binding` |
| `failed-scan-after-empty-side-not-read` | a deciding empty left operand short-circuits; a failure is not read | `exact`, no solution |
| `failed-scan-observed-propagates` | a failure that is read propagates | `failed` |
| `ask-witness-ignores-unrelated-scan` | one witness reads no unrelated scan | `exact` true |
| `unsupported-scan-propagates` | propagation of `unsupported` | `unsupported` |
| `ask-compound-witness-spans-two-scans` | a compound witness proved by rows of two scans | `exact` true |
| `ask-nested-negative-witness` | a NOT EXISTS witness carries its inner absence proof | `exact` true |

`invocations.json` composes the authority and publication vectors into invocation rows. Each row names the row it reproduces
in `snapshot-authority/cases.json` (derivations, checkpoints and combined rows) or in `snapshot-publication/discovery.json`,
with the SHA-256 of that file. Authority rows also name the Git commit and blob of the file. The selected rows are examples: the authority file holds 29 derivations and 13 checkpoints. The checker compares each row's
inputs and expected outputs with the file, and it fails when the authority file is absent from the tree. It composes the
authority file with this branch's corpus at the pinned commit in a temporary tree under `.stage/`. The publication rows are
checked against `discovery.json` on this branch.
