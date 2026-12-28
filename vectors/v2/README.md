# Conformance corpus of format generation 2

This is the conformance corpus for the [GTS v2 specification](../../docs/GTS-SPEC.md).

The corpus uses the registry assignments of [P2 §9](../../docs/v2/P2.md). Registry 3 is closed.
Preserve the version in each stored opener. Compare current reads with the registry 3
records described below. In the P7 claim examples
encode all eleven capacity fields, with both credits in P7 §1.1 order. A ten-field
encoding omits a credit and cannot represent either documented record.

The [application examples](examples/INDEX.md) have their own checksums. They describe
host decisions under existing rules and are outside the conformance manifest.

Use the [record comparison procedure](../../docs/GTS-CONFORMANCE.md#compare-recorded-results)
to enumerate all jobs, authenticate their inputs and compare observations.
The [suite index](../../docs/v2/SUITE.json) pins the manifest and comparison schedule.
When changing a case, review the inventory and update the part counts and witnesses.
Compute `schedule_sha256` with `schedule_digest` in the [checker](../../scripts/check_v2_conformance.py).
It hashes a compact JSON array in ascending job ID order. Each row holds
the ID, comparison scope, access and sorted list of output fields. Use ASCII escapes and no whitespace.
Keep the index outside the manifest to avoid a circular digest.

## What it holds

One directory for each part that has vectors (`P1` to `P12`) and one for each of the seven profile documents. The vectors of the
labelling text `L1` stand in `P3`. Each directory has an `INDEX.md` that lists its entries.

To enumerate the entries, read every path ending in `.json` in `SHA256SUMS`, expanding any packed file as described below.
For P11, use the [certification suite index](P11/INDEX.md) for signed files, trust grants and negative cases.

- [Working state evidence](P12/working-state-evidence/INDEX.md) compares cold page proofs, incremental digests, signed receipts and lifecycle controls.
- [Working-file handoff](P12/working-state-handoff/INDEX.md) pairs two encrypted P12 inputs with independent pins, a mapping and expected outcomes.

For P12, use the [state operation index](P12/INDEX.md) for the shared inputs,
working files, public test material, signed carrier and operation judgments.
For cross-part admission, work and publication cases compare the fields
named by the case against the specified base. Their partial assertions
are separate from encoded P7 result records.
For P10, use the [snapshot suite index](P10/INDEX.md) for query-specific inputs and results. For P1 through P9 and the profiles,
use the `name` field to look up the entry in its part's index. Resolve a case's `input_file` relative to the part directory.
For example, the description `P7/read/value-after-term.json` names `read/value-after-term.same-segment.bin` within `P7`.
A description has these keys:

| key | holds |
|---|---|
| `name` | the name of the entry |
| `status` | how the recorded values were obtained |
| `note` | what the entry tests |
| `section` | the part and section whose rule the entry tests, where stated |
| `cases` | the cases of the entry |

A case names its input (`input_file`), states the `capacity` of the read, and records the expected typed value as the
hexadecimal of its deterministic encoding (`read_result`, or the record that the case names). The typed records are those of
`docs/v2/P7.md`, "The typed result of reading", and of the part that the entry belongs to.

Use registry 3 in all reader declarations. A case requiring another declaration
cannot qualify. Preserve the opener on the input. For a foreign declaration
check P2 §7, including the segment finding. Replay the full result including
stream points, profile checks, budget outcomes and output files. Audit every
job in the schedule, including those with missing registry 3 coverage.

Match the reader's claims and read inputs to the case before comparing results (P7-10). For example,
`P7/canonical/check/verified-and-no-encoder` uses the same file twice and changes only `holds_reference_encoder`.
In `P9/reader/first-and-second`, compare the enclosing fields and the `first_generation` variant tag with the recorded case.
Compare the embedded byte string with the output of the implementation's own first-generation reader on that input
(P9-3). Its recorded contents illustrate one first-generation reader's output.
Compare the required companion values when a case supplies them. For example, the outer `read_result` of
`PF-bundle/bundle-nested-damaged-untrusted-unopened` has its ordered `nested_results` alongside it, and
`P7/idx-true-offsets` supplies the values of the answer items in `items_plain`.

A case states every further input of its read or judgement:

- `read`: the inputs of the read that are not the default: `profiles`, `trusted_keys`, `held_keys`, `sealing_input`, `marks`,
  `registry_version`, `readers` (the generations that the reader claims to read), `holds_reference_encoder`
  (whether the reader holds the reference encoder of the storage level) and `read_failure` (the `offset` and `length` of a
  read of the input that fails).
  A recorded `read_result` itself holds the `capacity`, the `inputs`, the `profiles` and the `marks` of its read; where a case
  has no `read` key, those fields of the record state them. `SHA256SUMS` gives the digest of the expanded input.
  `PACKED.md` and `ABSENT.md` also give its byte length for inputs distributed separately or compressed.
- a key that ends in `_file`: a second file of the case, such as the source of a conversion, the later file of a proof, a
  proof, or a result.
- `projection`, `compaction_result`: the projection of the fold in plain values and the encoded outcome of a compaction.
- `input_cut`, in place of `input_file`: an input that is a prefix of a corpus file and is not stored, stated as the
  `file`, the `length` of the prefix and its `sha256`.
- `input_edit`, in place of `input_file`: an input that is a corpus file changed by an edit and is not stored, stated as
  the `file`, the `edit` in words, ordered half-open `slices`, optional overwrite `patches`
  and the `length` and `sha256` of the result.
- `output_read_result`: the read of the file that a compaction of the case's input writes; `later_read_result`: the read
  of the later file of a file proof.
- An entry that reads no file states its known answer in plain values, under keys that name them (`key`, `nonce`,
  `plaintext`, `result` and the like).
- `compaction`: the `profile` input of a compaction of the case's input and, where it was written, its outcome.
- `dataset`: the input to IMPORT, in plain values. A projection case can use the imported fold directly.
- `nested_results`: in an entry of the bundle profile, the hexadecimal of the list of the records `[name, depth,
  read_result]` of the nested reads; `nested` and `children` state the same reads and the nested files in plain values.
- `holder`: in an entry of the rollset profile, the input and the expected outcome of the holder procedure of
  `docs/v2/PF-rollset.md`, section 4, one record for each entry of the catalogue: its `ordinal`, the `member_file` that stands
  for it (`null` when none stands) and the `outcome` (`complete`, `missing`, `replaced` or `rewritten`).
- `signing_rnd`: the random input with which a signature of the input was made, where it is not the deterministic one.
- `label`: the name of the case within its entry, the part of its file names between the name of the entry and `.bin`; empty
  when the entry has one case.
- `note`: what the case tests, in words, where the note of the entry does not say it.
- `query`, `answer`, `ranges`, `charged`: in an entry of reading by range (`docs/v2/P7.md`, "Reading by range"), the query
  (`segment_end`, `target`, `suppression`), the hexadecimal of the deterministic encoding of the answer in place of
  `read_result`, the ranges `[offset, length]` that the read reads in order, and the total it charges to
  `decoded_bytes_per_read`.
- `selection_hex`: the hexadecimal encoding of the complete P7-141 record. In each
  `plan`, decision names denote the local codes of P7-141 and hexadecimal digests denote byte strings.
  In a collection result, compare the outer record as well as every returned unit record.
- `stream_points`: the stream points of a read with the access `forward`, one for each input point: its offset `at`, `end`,
  the SHA-256 of the encoded `read_result` of the point and its `listing` in plain values; the last is the `read_result` of
  the case. `failed_read_result` and `whole_read_result`: the `read_result` at the point where a forward read fails, and that
  of the same input read with the access `whole`. Every digest covers the deterministic
  encoding of its point's result, including both work credits. `P7/forward-result-preimages.bin` contains the
  otherwise unrecorded results as a deterministic CBOR array, ordered by the SHA-256 of each encoded result.
  The digest identifies the result across cases. Verify the complete set with
  `python python/scripts/migrate_work_budget_capacity.py --check`.
- `stream-budget-fragmentation`, `stream-pending-signature-budget` and `stream-recovered-segment-budget` use the same item boundaries for both delivery patterns in `result.chunk_sizes`.
  Each `work_at_boundaries` entry gives the cumulative accepted debits of positive cost and both spent credits at that byte offset.
  A debit is encoded as `[resource, stage, item, units]`. Successful points include their listing and result digest.
  A stopped case gives its typed `read_stopped` and the last listing already handed over in `result.retained_listing`.
  In `stream-pending-signature-budget`, observe each listed point in order. Compare a nonfinal prefix's `end` `true` result
  by projecting it from the live reader or by an independent read of that prefix. Continue the live read from its `end` `false`
  state. Repeated observations at one boundary share its cumulative work. The unchanged-subject control uses the opener as the
  third and final item permitted by its capacity. In `stream-recovered-segment-budget`, the sealed frame and signed
  keys frame belong to the recovered prefix at byte 3968. At byte 12171 the segment has disappeared. Compare the accepted
  debits and the retained listing across both boundaries.
- `repaired_copy_read_result`: the read of the repaired copy of a recovery (`repaired_copy_file`). `output_read`: the inputs
  of the read of the file that a compaction writes, where they differ from the case's own `read`.
- `verify`: the hexadecimal of the finding that verifying the proof of the case gives. `roots`, `replaced`: the commit
  positions, counts and roots between which a proof is checked, and the path element that a negative case replaces.
  `append_outcome`: the outcome of an append to the case's input, as its label and code. `converter`, `proof`: in a
  conversion entry, the inputs of the converter and the hexadecimal of the proof of conversion it writes.
- `items_plain`, `lines_plain`, `blob_set_plain`, `values`, `fold_lines`, `whole_lines_order_positions`: the content
  delivered beside the recorded record, in plain values: the rows of an answer, the lines, blob set and order of lines of a
  whole read, and the bytes of a unit as `length` and `sha256`.
- `input`: the plain application input of an entry that reads no file. `result`: in such an entry, its known answer; in a case
  that reads a file, a value that the case states and no record holds, in plain values under keys that name it.
  `capacities_read`: the capacities of further reads of the input that the `result` of the case describes, the case's own
  `capacity` among them.
- For `payload-reference`, `segment-summary`, `source-index` and `string-index`, compare only the named fields of `result`
  as plain values for the designated frame. Digests and byte strings are hexadecimal.
  When `capacities_read` pairs whole and forward access, every stated field must agree
  under both capacities. End the stream at the last input byte.
  `selection` supplies the sparse test applied to evidence from the indicated read.
  Its `plan` uses the option tags of P2. A frame-local finding omits unrelated findings.
- For `P5/source-index` apply each `test` to the indicated index item with the stated
  limits. Compare the plans and the fields named by the case. Use both accesses.
  For `P5/collection-search` use the stated stream order and an output limit of 65,536 bytes unless specified. A repeated occurrence
  contributes every time it appears. Compare logical byte offsets after exact checks.
- In `P5/string-index`, apply each literal and probe limit in `plans` to the target tuple
  in its `plan`. Compare the selection decision and bytes read before any exact scan.
  For `scan_offsets` compare exhaustive matches in query order. For `stream_order`
  concatenate the units at those ordinary positions before the exhaustive scan.
  `evidence_file` supplies previously verified bytes for the stale-evidence control.
  Use the same authorized clear audience throughout. The key cases operate on raw bytes.
- `read_stopped`: in place of `read_result`, the hexadecimal of the deterministic encoding of the `read_stopped` of a read that a
  debit of the work budget or the caller's signal ended (`docs/v2/P7.md`, "The work budget"); such a read has no
  `read_result`, and a conversion case states it in the entry of `conversions` in place of `stopped`. The `capacity` of
  the case holds the two credits; `read.signal` says that the caller's signal is observed at the first observation point.
  A case that stops at a credit and one that reads at the next credit share one input file.
- `whole_findings_sample`, `whole_parity_findings`, `whole_item_classes`, `lengths`, `empty_result_sha256`,
  `forward_end_result_sha256`, `input_points`: statements of a further read of the case's input that no recorded record
  holds.

`SHA256SUMS` lists the SHA-256 of all 6,556 files of the corpus in its expanded form.

## Large inputs

A file of at most 1 MiB stands here as it is. There are 6,418 such files.

Another 53 files are stored as `<name>.zst`, each a self-contained Zstandard frame of at most 1 MiB.
[PACKED.md](PACKED.md) lists their expanded sizes and SHA-256 digests. Expand one with `zstd -d` before use.

The release archive supplies 31 files totaling 875,159,317 bytes. [ABSENT.md](ABSENT.md) lists their sizes,
SHA-256 digests and download location. Extract the archive at the root of a checkout and compare each SHA-256 before use.

Four PF-stream inputs are stored as `<name>.bin.patch.zst` against the released `PF-stream/stream-pass.bin`.
After extracting the archive, expand and verify those inputs using [PACKED.md](PACKED.md#pf-stream-patches).

## How the recorded values were obtained

An entry whose `status` is `built and matches` holds the value that the program that built the corpus gave, and that value
agrees with the rules of `docs/v2/`. An entry whose `status` is `derived from the text` holds a value derived directly from
those rules. Where an entry and
the text differ, the text governs.

## What the corpus does not cover

Each entry of `docs/v2/FIXTURES.md` names the corpus entry that holds its files, or says why none does: the entry states a
duty of a writer or a contract of an application that no file holds, or it is a measurement.

Inputs that are not in this directory. The inputs listed in `ABSENT.md` are recorded by length and SHA-256 with their
expected results, and a case whose input is a prefix or an edit of such a file states it by `input_cut` or `input_edit`. A
reader of this corpus checks those cases only with the release archive that `ABSENT.md` names.

Values computed a second time. The [sealed snapshot reads](P7/read__sealed-snapshot.json), `segment-summary`, `string-index`, `collection-search`, `source-index`, P11 certification results and P10 paged cases give specification-derived
expectations for cross-engine comparison. For the other entries a reader independent of
the program that wrote them checked the values against the text. These values were also computed a second time from the text, with library primitives and code written from the text and
not with that program, and agree with the recorded values:

- the content digests and refusals of every fold whose canonical labelling needs the search of `docs/v2/L1.md`, with the unit
  counts of the entries that the labelling limit refuses; the code reproduces the fifteen worked examples of `L1`;
- the stored bytes of the storage level: every compressed payload of a segment whose storage is `verified` encodes again to
  the same bytes under the reference encoder that `docs/v2/P7.md` names, and every choice between stored and compressed holds;
- the parity bytes and tables of every used parity frame, the solving of every damaged stripe, and every repaired copy;
- the sealed frames, wrapped keys, key identifiers and member indexes of the sealing entries, and the first test vector of the
  X-Wing draft (`P8/xwing-kat`);
- the lineage ordinals of every input of two or more segments, and the lineage findings of their reads.

Two kinds of bytes of an input were not computed a second time, and no recorded value depends on them: the parity bytes
of the stale frames of `P5/parity-stale-equal` and `P5/parity-stale-geometry`, which protect data that the corpus does not
hold and which no reader uses (`docs/v2/P5.md`, "Checking a parity frame"), and the recipient entries of
`P7/stream-delivery-order` whose identifier is zero, which name no key and which no reader tries.

## Vectors of proposals

The directory `proposals/` holds the vectors of proposals under review ([governance](../../docs/GTS-GOVERNANCE.md)). They are
not entries of this corpus: `SHA256SUMS` above does not list them, and no claim of `docs/v2/P7.md` covers them. Each proposal
directory has its own `INDEX.md` and `SHA256SUMS`, and its descriptions use the keys above. There `built and matches` means
that the program named in its `INDEX.md` built the value and that the value agrees with the text of the proposal. When a
proposal is accepted, its vectors move into the directory of the part that adopts it.

The proposal on [sealed member indexes](proposals/sealed-member-partial-reads/physical/cases.json) is in both places. The corpus
entries `p8-members-first-names-neighbour` and `p8-members-first-below-boundary` of `P8` tell the adopted rule of `P8-62` from the
rule it replaced, and are listed in `SHA256SUMS` above. The logical traces and the physical segments in the proposal directory
check the proposal and its reading; they are not entries of this corpus and no claim of `docs/v2/P7.md` covers them.

- [External-layout experiments](proposals/queryable-snapshots/INDEX.md) supply public source inputs and historical comparison cases for the [native snapshot GIP](../../docs/proposals/GIP-queryable-snapshots.md).
- [Sealed member indexes](proposals/sealed-member-partial-reads/INDEX.md) hold the logical traces and the physical sealed segments of the [sealed member index GIP](../../docs/proposals/GIP-sealed-member-partial-reads.md). They state findings by access and stay here as an explicit exception to the move-on-acceptance rule: deriving full typed results for them is costly, and no independent producer exists to check such results; the two corpus entries that carry the rule in typed form are in `P8`.
