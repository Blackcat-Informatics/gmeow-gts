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
| `core-only-ignores-unsupported-required` | `exact` | a core-only invocation consults no descriptor (QS-14) |
| `core-empty-is-absent` | `absent` | a complete core scan with no row is `absent` (QS-9) |
| `required-withheld-incomplete` | `incomplete` | a withheld extent of a required descriptor is incomplete, not the core result (QS-14) |
| `accelerator-withheld-falls-back` | `exact` | a withheld extent of an optional accelerator falls back to the core scan (QS-14) |
| `unknown-revision-kind-3-unsupported-advisory` | `exact` | the reader does not implement the statistics revision (QS-14) |
| `unknown-revision-kind-4-required-unsupported` | `unsupported` | a required summary revision that the reader does not implement blocks its class (QS-14) |
| `required-discovery-without-certification-incomplete` | `incomplete` | a required invocation without certificate or local verification is incomplete (QS-11, QS-14) |
| `required-discovery-empty-class-core-result` | `exact` | a required invocation whose certified discovery finds nothing returns the core result |
| `required-unverified-candidate-only` | `exact` | an unverified well-formed required descriptor is candidate-only and does not block the class (QS-15) |
| `accelerator-skips-unsupported-required-serving-class` | `exact` | an accelerator skips a required descriptor that serves its class, with no finding (QS-14) |
| `accelerator-skips-withheld-required-serving-class` | `exact` | the same for a withheld required descriptor |
| `unknown-kind-advisory-ignored` | `exact` | an unimplemented kind is unsupported: the advisory descriptor is ignored and reported |
| `unknown-revision-required-unsupported` | `unsupported` | an unknown revision is unsupported, not a mismatch (QS-14) |
| `unknown-required-other-class-exact` | `exact` | the same required descriptor does not block a class it does not serve |
| `true-mismatch-required-unsupported` | `unsupported` | a binding that differs in a field is a mismatch that blocks its class |
| `true-mismatch-advisory-ignored` | `exact` | a foreign advisory descriptor is never used |
| `authentic-exclusion-unverified` | `exact` | an exclusion that is neither verified nor attested is not used (QS-15) |
| `verified-exclusion-used` | `exact` | a verified exclusion agrees with the core scan and prunes its candidates |
| `attested-exclusion-used` | `exact` | a scoped attestation that covers the law is accepted (QS-15) |
| `approximate-candidates-cannot-exclude` | `exact` | candidates that miss r2 do not remove it (QS-15) |
| `count-bound-of-another-state` | `incomplete` | the foreign bound cannot refine the current count |
| `estimate-cannot-claim-exclusion` | `unsupported` | the catalog coverage contradicts the statistics revision |
| `planner-estimate-no-exclusion` | `exact` | an estimate of zero rows does not exclude the row the core returns (QS-15) |
| `partial-core-no-exact` | `incomplete` | a partial core scan is incomplete when nothing verified decides it |
| `partial-core-disabled` | `incomplete` | the same partial case without the accelerator has the same status (QS-14, QS-15) |
| `verified-witness-does-not-decide-partial` | `incomplete` | a witness is a candidate only and never decides existence on an incomplete scan (QS-15) |
| `unverified-witness-not-exists` | `incomplete` | an unverified witness does not prove existence |
| `verified-exclusion-absent-on-partial` | `absent` | a verified exclusion covering the extent gives the `absent` result (QS-14, QS-15) |
| `count-certified-bound-partial` | `incomplete` | a certified bound gives the upper bound beside the verified lower bound (QS-15) |
| `count-complete-ignores-bound` | `exact` | a complete core count is exact and the bound is not used |
| `payload-failure-advisory-falls-back` | `exact` | a failed payload pin is not used; the core result stands (QS-14) (finding `payload`) |
| `payload-failure-required-unsupported` | `unsupported` | a required descriptor with a failed payload blocks its class (QS-14) (finding `payload`) |
| `release-card-foreign-ignored` | `exact` | a card for another binding contributes nothing (QS-13) |
| `release-card-matching-verified` | `exact` | a card for this binding lists a descriptor that is then verified (QS-13) |

`python/tests/test_snapshot_descriptors.py` evaluates each logical case and checks each accelerator pair. Every case names its
invocation: core-only, accelerator or required. Statistics and summary cases exercise revision 1 and the required and advisory rules for unknown revisions.

## Byte vectors

The catalog packing and routing variants in `physical/` share this construction: the header, one label descriptor (kind 1), one postings
descriptor (kind 2), a paged catalog of role-2 pages (body tag 4) and an eight-field manifest whose families are the six
core families of the native tiny dataset. Each frame names the identifier before it. `physical/cases.json` gives the
manifest locator of each segment and the expected results.

| segment | content |
| --- | --- |
| `segment.bin` | one entry per leaf, root level 1 and two pages on a full path |
| `segment-single-leaf.bin` | all entries in one leaf, root level 0 and one page on a full path |
| `segment-mask-empty.bin` | a mask bit set for a class that has no secondary entry |
| `segment-secondary-length.bin` | the secondary entry gives a decoded length that differs from the primary entry |
| `segment-secondary-identity.bin` | the secondary entry gives a payload digest that differs from the primary entry |
| `segment-secondary-missing.bin` | the secondary entries of the required descriptor are omitted |
| `segment-secondary-omitted-clear.bin` | the secondary entries are omitted and the mask is clear |
| `segment-secondary-partial.bin` | two required descriptors serve class 3 and one secondary entry exists |
| `segment-fence-valid.bin` | exact entries, mask and digests routed through two leaves |
| `segment-fence-minimum.bin` | the same, with the second child's minimum raised to the class 4 key and its leaf unchanged |
| `segment-fence-duplicate.bin` | a full key written twice in one leaf |
| `segment-fence-lowered.bin` | the second child's minimum is lowered below the least key of its leaf, inside the inherited range |
| `segment-fence-upper.bin` | a leaf key lies above the minimum of the next sibling |
| `segment-mask-clear.bin` | the mask is clear while a required descriptor serves class 3 |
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
| `clear-bit-with-certificate` | `absent` | under a catalog certificate a clear bit settles discovery with one request, the manifest |
| `clear-bit-verified-locally` | `absent` | without a certificate the reader reads every page once, certifies, then settles the bit |
| `clear-bit-uncertified-over-budget` | `incomplete` | the local verification does not fit the limit: incomplete with the finding `certification` |
| `uncertified-withheld-page` | `incomplete` | without a certificate a withheld page of the local verification leaves discovery incomplete with the finding `withheld` |
| `withheld-page-accelerator-and-required` | `incomplete` | one withheld leaf: an accelerator ignores it with the finding `withheld` and returns the core result, and required discovery without a certificate is `incomplete` with the finding `withheld` |
| `mask-clear-with-secondary` | `failed` | a clear bit over a served class: no certificate exists, local verification rejects the catalog |
| `omitted-secondary-with-clear-bit` | `failed` | the class prefix alone finds nothing, so it cannot decide; local verification rejects the catalog |
| `partial-secondary-with-set-bit` | `failed` | the class prefix alone finds one of two descriptors, so it cannot decide; local verification rejects the catalog |
| `set-bit-with-certificate` | `exact` | under a certificate the class prefix scan reads four frames and finds one entry |
| `set-bit-uncertified-exact-budget` | `exact` | local certification returns its matches, so five requests suffice |
| `fence-valid-neighbour` | `exact` | exact routing certifies and class 3 has its one entry |
| `fence-child-minimum-raised` | `failed` | certification rejects a falsified child minimum although entries, mask and digests are exact |
| `fence-child-minimum-lowered` | `failed` | certification rejects a lowered minimum: only the exact-minimum check catches it |
| `fence-key-above-upper` | `failed` | certification rejects a key above its upper fence, which a lookup would route to a false absence |
| `certificate-of-another-catalog-not-used` | `failed` | a certificate of another manifest and catalog is not used; the local traversal rejects the catalog |
| `duplicate-full-key` | `failed` | certification rejects a repeated full key before map insertion |
| `catalog-agrees` | `exact` | the secondary entry agrees with the primary entry |
| `secondary-length-mismatch` | `failed` | certification rejects a decoded length that differs |
| `secondary-coverage-mismatch` | `failed` | certification rejects a coverage that differs |
| `secondary-identity-mismatch` | `failed` | certification rejects a payload digest that differs |

`shapes.json` records catalog pages, located references, manifest arities and masks, nesting depths and admissions, each with
the result that P10 section 8.6 gives: `ok`, `unsupported`, `structure` with its cause, or `incomplete`. `witnesses.json` records
label and token witnesses derived by hand: whitespace collapse, Normalization Form C, Final_Sigma, the 512-byte cut,
non-ASCII tokenization, the complete (key, subject) entries with the smallest label kept, the posting lists and the scope
rule. The catalog and payload checks of the test reader are validators in `python/tests/test_snapshot_descriptor_corpus.py`.

`python/scripts/gen_snapshot_descriptor_vectors.py` generates the segments, `physical/cases.json`, `shapes.json` and
`witnesses.json`. `python/tests/test_snapshot_descriptor_corpus.py` reads them through the paged catalog and checks the cases, and
`python/tests/test_snapshot_descriptor_vectors.py` checks the pins and costs. Count the leaf at level zero. A path from a root at level 64 visits 65 pages before a payload read.

The scoped-count publication carries statistics and progressive summaries over four source quads in the default and a named graph, plus an explicitly empty named graph. The reader checks the pinned source and native GSPO rows, reads independently located levels, and derives their predicate and object-tag counts. The first predicate estimate misses one matching graph. The complete core scan finds both. The whole-scope interval narrows from [0, 3] to [2, 2]. A stale binding and a statistics descriptor claiming exclusion fail the logical acceptance checks.

## Unexercised requirements

No vector or test exercises the following requirements of P10 section 4.7 and section 8.6. They are gaps, and no claim of
conformance rests on them.

- A descriptor payload that does not parse has the finding `payload`. The logical cases mark a payload as failed, and no
  byte vector holds an unparsable payload. A payload pin that fails is covered by the altered-block test.
- That a detached assertion covers the coverage law of the descriptor. The logical cases take the result of that check as
  an input.
- The depth-three refusal uses a supplied depth. The scoped-count corpus follows a root-to-detail reference to read a bounded level.
- The derivation of the kind 1 entries and the kind 2 postings from a selected projection, with its label predicate and graph
  scope, and their comparison with a payload. The witnesses derive the lists from lexical inputs, and the one label payload
  and the one postings payload of the segments hold subject numbers that no projection supplies. A certificate for the
  catalog is a test input, not a certificate over a projection.
- The test reader does not implement the postings descriptor.
- Paged payloads. Revision 1 of kinds 1 and 2 is one block, so no vector holds a projection that exceeds a block, and the
  corpus makes no claim about one.
