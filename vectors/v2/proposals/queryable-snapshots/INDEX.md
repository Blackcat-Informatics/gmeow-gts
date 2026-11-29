# Vectors of the queryable snapshot proposal

These vectors belong to the proposal
[queryable snapshots](../../../../docs/proposals/GIP-queryable-snapshots.md), whose
decision status is `proposed`. Every file of this directory is a proposal vector: none
is accepted conformance and none is listed in the corpus.
`python/scripts/gen_snapshot_vectors.py` writes every file of this directory.

| vector | outcome | notes |
|---|---|---|
| `snapshot/spog-public` | built and matches | `source.bin` is a canonical file of one segment; `snapshot.bin` is the snapshot of the state that its last commit names, in the order `spog`, with pages of three rows. Cases: `certify`, `hit`, `absent-neighbour`, `absent-withheld` |
| `snapshot-embedded.bin` | built and matches | the blocks of `snapshot.bin` as blob frames of one GTS segment, in order, then a commit; `python/tests/test_queryable_snapshot_embedded.py` checks them |
| `snapshot-external.json` | built and matches | the external packing: `snapshot.bin` is the separate immutable object, and the record gives its physical bytes (length, SHA-256, trailer), its logical rows and its projection identity, equal to those of the embedded packing; `python/tests/test_queryable_snapshot_external.py` checks them |
| `snapshot-evidence.json` | built and matches | per query (`hit`, `absent-neighbour`, `absent-withheld`), the deciding blocks by identity with the interval each covers and the missing blocks, defined by block identity and independent of request coalescing; derived from the deciding-block rule and the block layout |
| `snapshot-ranges.json` | built and matches | per query, the byte ranges read in the order of the procedure (the trailer as a suffix range, then one range per block, including a range the holder did not serve), kept apart from the result; derived from the located ranges of the blocks |

Notes on the proposal text. They record gaps; none changes the proposal.

- The text of section 6 says that each query case records its HTTP transcript. `snapshot.json` keeps that transcript, and `snapshot-ranges.json` repeats it apart from the result. Moving the transcript out of `snapshot.json` needs an amendment of section 6.
- The proposal names a snapshot identity, a dataset digest and a projection (`law`, `variant`) but no single projection identity. `snapshot-external.json` records the tuple of the law, the variant, the audience and the dataset digest as that identity.
- Section 4.11 checks that each block of the evidence has a served range. It does not say whether a transcript lists a request that the holder did not serve, as it does for the withheld page. These vectors list it with `served` false and keep it out of the evidence.
