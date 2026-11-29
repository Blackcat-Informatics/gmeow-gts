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
| `blank-nodes/` | built and matches | `source.bin` holds blank nodes (one of them in the default graph and in two named graphs, as subject and object), a triple term and a triple term nested in a triple term; `snapshot.bin` has the layout `[2, 16]`. Cases: `certify`, `hit-iri`, `hit-blank`, `hit-nested-triple`, whose rows carry the blank nodes and the triple terms |
| `layouts/` | built and matches | `snapshot-2x3.bin` is the snapshot of the state of `source.bin` with the layout `[2, 3]` (a root above two directories). Cases: `certify-2x3`, `hit-2x3`, `absent-neighbour-2x3` and `agreement`, which records that the dataset digest and the state name equal those of `snapshot.bin`, the snapshot identities differ and the answers are equal |
| `high-degree/` | built and matches | `source.bin` holds a subject of ten rows among other subjects; `snapshot.bin` has the layout `[2, 3]`, so the rows span six pages and three directories of level 1 under a root of level 2. Cases: `certify`, `hit-high-degree`, `hit-high-degree-predicate`, `hit-left-neighbour`, `absent-between`, `hit-withheld-directory` |
| `hostile/` | built and matches | snapshot objects whose blocks all verify against their own identities (`false-fence.bin`, `false-count.bin`, `omitted-row.bin`, `non-deterministic.bin`), two objects with a bad trailer (`trailer-tag.bin`, `trailer-range.bin`) and holders that replace a block of `snapshot.bin`. Cases: for each authentic object a `-certify` case (not certified against `source.bin`) and the queries that the reader's checks fail (`failed/fence`, `failed/count`, `failed/structure`) or cannot fail (`exact` over a false fence, a false count or an omitted row), `replaced-page` and `replaced-manifest` (`failed/identity`), `trailer-tag` and `trailer-range` (`failed/trailer`) |
| `outcomes/` | built and matches | `unsupported-version.bin`, `unsupported-projection.bin` and `unsupported-audience.bin` are objects with a changed manifest, and `snapshot-6x16.bin` is a snapshot with the layout `[6, 16]`. Cases: one `unsupported` case for each reason (`version`, `projection`, `audience`, `order`, `pattern`), `capacity-block`, `capacity-blocks`, `capacity-page` (`incomplete` with the missing reason `capacity`), `withheld-manifest`, and `truncated-block` and `stale-block` (`failed/identity`) |

A file name in a case is relative to this directory. Each directory of an entry holds a `snapshot.json` in the form of the base entry. The cases of the entries after the base entry also record `outcome`, the plain name of the result. A query case records the pin, the withheld blocks, the bytes a holder substitutes (`replaced`) and the capacity when they are not the default, the encoded query and `snapshot_result`, the rows in plain form, the evidence and the transcript. The evidence lists the blocks that passed every check of step 4 in the order of the procedure; a `failed` or `unsupported` result carries none. A hostile query case also records the rows that the source holds for the query.

Notes on the proposal text. They record gaps; none changes the proposal.

- The text of section 6 says that each query case records its HTTP transcript. `snapshot.json` keeps that transcript, and `snapshot-ranges.json` repeats it apart from the result. Moving the transcript out of `snapshot.json` needs an amendment of section 6.
- The proposal names a snapshot identity, a dataset digest and a projection (`law`, `variant`) but no single projection identity. `snapshot-external.json` records the tuple of the law, the variant, the audience and the dataset digest as that identity.
- Section 4.11 checks that each block of the evidence has a served range. It does not say whether a transcript lists a request that the holder did not serve, as it does for the withheld page. These vectors list it with `served` false and keep it out of the evidence.
- Step 2 of 4.9 states no `bytes_per_block` check for the manifest, and step 3 states it for the blocks of the descent. No case gives a manifest over `bytes_per_block`. The case `capacity-blocks` counts the manifest among the blocks obtained, because 4.1 calls it a block and section 8 bounds the blocks read after the trailer by `blocks_per_query`; step 3 does not restate that the manifest counts.
- Section 4.9 does not say which variants of the law a reader implements. The case `unsupported-projection` changes the law, so it does not depend on that choice; no case changes the variant.
- The result record of `unsupported` and `failed` has no field for evidence, and 4.8 defines evidence as the deciding blocks obtained and verified. The cases list the blocks that passed every check of step 4, so the manifest of `unsupported-version`, which passes only the identity and array checks, is not listed.
- Section 11 (TRANSPORT OUTCOMES) lists changed validators during a read as beyond \
the identity failure and the withheld record. The text defines no outcome for them, \
so no case has one.
- Section 11 (TRANSPORT OUTCOMES) lists mixed representations the same way. The text \
defines no outcome for them, so no case has one.
- Section 4.9 step 1 names the outcome when the trailer cannot be obtained, and a transcript names a withheld range by the identity of its block. The trailer has none, so no case withholds the trailer.
- The label of a blank node is `E(position)` in the labelling of `IMPORT(rdf(S, v))`. The generator reads each label from the canonical source, which holds quad and empty-graph lines only, so its labelling is that of the import of its projection (P3 10a.5).
