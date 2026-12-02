# Vectors of the snapshot descriptor proposal

These vectors belong to the proposal [scoped snapshot descriptors](../../../../docs/proposals/GIP-snapshot-descriptors.md),
whose decision status is `proposed`. They are logical cases: each gives a binding, descriptors with their acceptance inputs, a
card if any, the core scan result, and the expected outcome. None is a byte vector, and none is listed in the corpus.

| case | outcome | what it checks |
| --- | --- | --- |
| `label-prefix-accepted` | `exact` | advisory candidates verified against a complete core scan |
| `label-prefix-disabled` | `exact` | the same rows with the accelerator disabled (QM-C1) |
| `unknown-advisory-ignored` | `exact` | an unknown advisory kind is ignored and reported (QM-3) |
| `unknown-required-text-unsupported` | `unsupported` | an unknown required kind blocks the classes it serves (QM-3) |
| `unknown-required-other-class-exact` | `exact` | the same kind does not block a class it does not serve (QM-3) |
| `wrong-binding-required-unsupported` | `unsupported` | a required descriptor bound to another manifest (QM-2, QM-3) |
| `wrong-binding-advisory-ignored` | `exact` | a foreign advisory descriptor is never used (QM-2) |
| `approximate-candidates-cannot-exclude` | `exact` | postings that miss a row do not remove it (QM-4) |
| `certified-exclusion-verified` | `exact` | a certified exclusion prunes candidates that agree with the core (QM-4) |
| `planner-estimate-no-exclusion` | `exact` | an estimate of zero rows does not exclude a row (QM-4) |
| `partial-core-no-exact` | `incomplete` | a partial core scan is never exact (QM-5, QM-C2) |
| `partial-core-accelerator-disabled` | `incomplete` | the same status without the accelerator (QM-C2) |
| `count-certified-bound-partial` | `incomplete` | a certified bound gives the upper bound beside the verified lower bound (QM-5) |
| `count-complete-ignores-bound` | `exact` | a complete count is exact and the bound is not used (QM-5) |
| `payload-failure-advisory-falls-back` | `exact` | a failed payload falls back to the core result (QM-6) |
| `payload-failure-required-unsupported` | `unsupported` | a failed required payload blocks its classes (QM-6) |
| `release-card-foreign-ignored` | `exact` | a card for another manifest contributes nothing (QM-7) |
| `release-card-matching-verified` | `exact` | a card for this manifest lists a descriptor that is then verified (QM-7) |

`python/tests/test_snapshot_descriptors.py` evaluates each case against the requirements and checks each accelerator pair.
