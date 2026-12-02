<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Vectors of the snapshot descriptor proposal

These vectors belong to the proposal [scoped snapshot descriptors](../../../../docs/proposals/GIP-snapshot-descriptors.md),
whose decision status is `proposed`. They are logical cases: each gives a binding, descriptors with their verification and
attestation inputs, a card if any, the core scan result, the query and the expected outcome. None is a physical byte vector,
and none is listed in the corpus.

| case | outcome | note |
| --- | --- | --- |
| `label-prefix-verified-candidates` | `exact` | advisory candidates verified against a complete core scan |
| `label-prefix-disabled` | `exact` | the same case disabled; exact rows equal (QM-C1) |
| `unknown-kind-advisory-ignored` | `exact` | an unknown kind is ignored and reported |
| `unknown-revision-required-unsupported` | `unsupported` | an unknown revision is unsupported, not a mismatch (QM-2, QM-3) |
| `unknown-required-other-class-exact` | `exact` | the same required descriptor does not block a class it does not serve |
| `true-mismatch-required-unsupported` | `unsupported` | a binding that differs in a field is a mismatch that blocks its class |
| `true-mismatch-advisory-ignored` | `exact` | a foreign advisory descriptor is never used |
| `authentic-exclusion-unverified` | `exact` | an exclusion that is neither verified nor attested is not used (QM-4) |
| `verified-exclusion-used` | `exact` | a verified exclusion agrees with the core scan and prunes its candidates |
| `attested-exclusion-used` | `exact` | a scoped attestation that covers the law is accepted (QM-4) |
| `approximate-candidates-cannot-exclude` | `exact` | candidates that miss r2 do not remove it (QM-4a) |
| `planner-estimate-no-exclusion` | `exact` | an estimate of zero rows does not exclude the row the core returns (QM-4a) |
| `partial-core-no-exact` | `incomplete` | a partial core scan is incomplete when nothing verified decides it |
| `partial-core-disabled` | `incomplete` | the same partial case without the accelerator has the same status (QM-C2) |
| `verified-witness-does-not-decide-partial` | `incomplete` | a witness is a candidate only and never decides existence on an incomplete scan (QM-C2, QM-4a) |
| `unverified-witness-not-exists` | `incomplete` | an unverified witness does not prove existence |
| `verified-exclusion-absent-on-partial` | `exact` | a verified exclusion covering the extent gives exact absence (QM-C2) |
| `count-certified-bound-partial` | `incomplete` | a certified bound gives the upper bound beside the verified lower bound (QM-5) |
| `count-complete-ignores-bound` | `exact` | a complete core count is exact and the bound is not used |
| `payload-failure-advisory-falls-back` | `exact` | a failed payload pin is not used; the core result stands (QM-6) |
| `payload-failure-required-unsupported` | `unsupported` | a required descriptor with a failed payload blocks its class (QM-6) |
| `release-card-foreign-ignored` | `exact` | a card for another binding contributes nothing (QM-7) |
| `release-card-matching-verified` | `exact` | a card for this binding lists a descriptor that is then verified (QM-7) |

`python/tests/test_snapshot_descriptors.py` evaluates each case and checks each accelerator pair.

`physical/` holds the byte vectors: `segment.bin` is written by the publication arena: the header, one label descriptor (kind 1),
one postings descriptor (kind 2) and one catalog body keyed by the binding. Each frame names the identifier before it. `physical/cases.json` gives the frame offsets, lengths,
payload pins and the metadata bytes of each query class. `python/scripts/gen_snapshot_descriptor_vectors.py` generates
them, and `python/tests/test_snapshot_descriptor_vectors.py` reproduces them byte for byte and checks the pins and costs.
