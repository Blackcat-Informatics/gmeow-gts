<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Vectors of the compound query evidence proposal

These vectors belong to the proposal
[evidence for compound snapshot queries](../../../../docs/proposals/GIP-snapshot-query-evidence.md), whose decision status
is `proposed`. Every file of this directory is a proposal vector: none is accepted conformance and none is listed in the
corpus. Each expected result is written by hand from the proposal's laws, and
`python/tests/test_snapshot_query_evidence.py` checks the cases against an implementation of those laws.

`cases.json` names three bindings: `visible`, the same dataset in a second layout as `visible-other-layout`, and `whole`,
which differs in variant and dataset digest. Each case gives its primitive scans, each with a binding, a pattern and a
scan result. It also gives a compound query and the expected result with the scans that decide it. A scan result is
taken as input: the vectors assume the checks listed under `assumes`, and they test no block.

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
| `count-distinct-bindings` | `DISTINCT` count of the same projection | `exact` 2 |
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

`invocations.json` restates twelve of these cases as invocations. Each entry names its source case and gives the operation,
the bindings of its scans, the audience, the trust inputs the caller supplies, the default selection, the scans withheld or
refused in transport, the scans consulted, the scans deciding the outcome and the claim-specific outcome, kept apart as
separate fields. A withheld scan does not by itself make a result `incomplete`: `ask-exact-under-partial-scan` is exact
while its scan is withheld, because one verified row decides the existence. The file has no trust-input case: every entry
supplies no pin, certification or checkpoint. `python/tests/test_snapshot_query_evidence.py` checks each entry against its
source case. The entries are qualification of a proposal and state no conformance claim.
