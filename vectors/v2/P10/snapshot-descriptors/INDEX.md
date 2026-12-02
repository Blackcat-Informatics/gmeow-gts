<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Snapshot descriptors

These vectors exercise the snapshot descriptors of [P10 section 4.7 and section 8.6](../../../../docs/v2/P10.md#47-snapshot-descriptors).
The logical cases give a binding, descriptors with their verification and attestation inputs, a card if any, the core scan
result, the query and the expected outcome. The byte vectors are in `physical/`.

| case | outcome | note |
| --- | --- | --- |
| `label-prefix-verified-candidates` | `exact` | advisory candidates verified against a complete core scan |
| `label-prefix-disabled` | `exact` | the same case disabled; exact rows equal (QS-14) |
| `unknown-kind-advisory-ignored` | `exact` | an unimplemented kind is unsupported: the advisory descriptor is ignored and reported |
| `unknown-revision-required-unsupported` | `unsupported` | an unknown revision is unsupported, not a mismatch (QS-14) |
| `unknown-required-other-class-exact` | `exact` | the same required descriptor does not block a class it does not serve |
| `true-mismatch-required-unsupported` | `unsupported` | a binding that differs in a field is a mismatch that blocks its class |
| `true-mismatch-advisory-ignored` | `exact` | a foreign advisory descriptor is never used |
| `authentic-exclusion-unverified` | `exact` | an exclusion that is neither verified nor attested is not used (QS-15) |
| `verified-exclusion-used` | `exact` | a verified exclusion agrees with the core scan and prunes its candidates |
| `attested-exclusion-used` | `exact` | a scoped attestation that covers the law is accepted (QS-15) |
| `approximate-candidates-cannot-exclude` | `exact` | candidates that miss r2 do not remove it (QS-15) |
| `planner-estimate-no-exclusion` | `exact` | an estimate of zero rows does not exclude the row the core returns (QS-15) |
| `partial-core-no-exact` | `incomplete` | a partial core scan is incomplete when nothing verified decides it |
| `partial-core-disabled` | `incomplete` | the same partial case without the accelerator has the same status (QS-14, QS-15) |
| `verified-witness-does-not-decide-partial` | `incomplete` | a witness is a candidate only and never decides existence on an incomplete scan (QS-15) |
| `unverified-witness-not-exists` | `incomplete` | an unverified witness does not prove existence |
| `verified-exclusion-absent-on-partial` | `exact` | a verified exclusion covering the extent gives exact absence (QS-14, QS-15) |
| `count-certified-bound-partial` | `incomplete` | a certified bound gives the upper bound beside the verified lower bound (QS-15) |
| `count-complete-ignores-bound` | `exact` | a complete core count is exact and the bound is not used |
| `payload-failure-advisory-falls-back` | `exact` | a failed payload pin is not used; the core result stands (QS-14) |
| `payload-failure-required-unsupported` | `unsupported` | a required descriptor with a failed payload blocks its class (QS-14) |
| `release-card-foreign-ignored` | `exact` | a card for another binding contributes nothing (QS-13) |
| `release-card-matching-verified` | `exact` | a card for this binding lists a descriptor that is then verified (QS-13) |

`python/tests/test_snapshot_descriptors.py` evaluates each logical case and checks each accelerator pair.

## Byte vectors

Each segment in `physical/` is written by the publication arena: the header, one label descriptor (kind 1), one postings
descriptor (kind 2), a paged catalog of role-2 pages (body tag 4) and an eight-field manifest whose families are the six
core families of the native tiny dataset. Each frame names the identifier before it. `physical/cases.json` gives the
manifest locator of each segment and the expected results.

| segment | content |
| --- | --- |
| `segment.bin` | one entry per leaf, catalog height 2 |
| `segment-single-leaf.bin` | all entries in one leaf, catalog height 1 |
| `segment-mask-empty.bin` | a mask bit set for a class that has no secondary entry |
| `segment-secondary-length.bin` | the secondary entry gives a decoded length that differs from the primary entry |
| `segment-secondary-identity.bin` | the secondary entry gives a payload digest that differs from the primary entry |
| `segment-secondary-missing.bin` | the secondary entries of the required descriptor are omitted |
| `segment-secondary-coverage.bin` | the secondary entry gives a coverage that differs from the primary entry |

| case | outcome | note |
| --- | --- | --- |
| `packing-two-leaf` | `exact` | the label lookup reads four frames |
| `packing-single-leaf` | `exact` | the same lookup reads three frames |
| `withheld-catalog` | `incomplete` | the lookup stops at the withheld root and reads no payload |
| `core-scan-fallback` | `exact` | the core scan reads the manifest only, with the catalog served or withheld |
| `pruning-assertion-matches` | `exact` | an assertion that matches binding, manifest and payload prunes |
| `stale-binding-manifest` | `exact` | an assertion for another manifest does not prune; the core result stands |
| `stale-binding-source` | `exact` | an assertion for another source state does not prune |
| `stale-binding-kind` | `exact` | an assertion for another kind does not prune |
| `stale-binding-payload` | `exact` | an assertion for another payload does not prune |
| `absence-below-first-minimum` | `absent` | a key below the first minimum of the verified root is a verified absence; the key is `01 01 00`, below `01 01 01` |
| `withheld-payload` | `incomplete` | a withheld payload leaves the lookup incomplete with the located digest still owed |
| `mask-mismatch` | `failed` | certification rejects a mask that is not the union of the classes of required descriptors |
| `projection-mismatch` | `failed` | certification rejects secondary entries that are not the projection of the primary entries |
| `catalog-agrees` | `exact` | the secondary entry agrees with the primary entry |
| `secondary-length-mismatch` | `failed` | certification rejects a decoded length that differs |
| `secondary-coverage-mismatch` | `failed` | certification rejects a coverage that differs |
| `secondary-identity-mismatch` | `failed` | certification rejects a payload digest that differs |

`python/scripts/gen_snapshot_descriptor_vectors.py` generates the segments and `physical/cases.json`.
`python/tests/test_snapshot_descriptor_corpus.py` reads them through the paged catalog and checks the cases, and
`python/tests/test_snapshot_descriptor_vectors.py` checks the pins, costs and the height rule.

## Unexercised requirements

No vector or test exercises the following requirements of P10 section 4.7 and section 8.6. They are gaps, and no claim of
conformance rests on them.

- A manifest whose arity is neither 7 nor 8 fails structure.
- The optional eighth field of the set manifest of P10 section 9.
- The located-reference checks of a catalog child or payload: a positive backward distance and an encoded length that
  fits before the leaf. The test reader does not apply them, and the vectors hold no reference that breaks them.
- The admission of the encoded and decoded length of every body before it is fetched or allocated. The 4,096-byte cap
  applies to catalog pages only, and no vector holds a page above it.
- The other limits of a catalog page: 1 to 16 children, strictly ascending keys and the inherited fences.
- A malformed table value, or a target of the wrong shape, fails structure.
- A well-formed requirement, coverage or served-class value that the reader does not implement is unsupported. Only an
  unimplemented kind and revision are covered, by the logical cases.
- A descriptor payload that does not parse has the finding `payload`. The logical cases mark a payload as failed, and no
  byte vector holds an unparsable payload. A payload pin that fails is covered by the altered-block test.
- That a detached assertion covers the coverage law of the descriptor. The logical cases take the result of that check as
  an input.
- A payload whose nested located references are more than two deep.
- The content rules of the kind 1 payload: entries sorted by key then subject, one entry per subject and key, the
  smallest label kept, White_Space collapse and trim, Normalization Form C, the 512-byte cut and Final_Sigma. The one
  label payload of the vectors is not compared with an independent computation.
- The content rules of the kind 2 payload: the split on scalar values that are not Alphabetic or General_Category N,
  dropping runs of fewer than two scalar values, lowercasing, the empty scope list, and an unknown scope version covering
  nothing. The one postings payload is not compared with an independent computation, and the postings descriptor is
  unimplemented by the test reader.
- Kinds 3 and 4 payloads.
