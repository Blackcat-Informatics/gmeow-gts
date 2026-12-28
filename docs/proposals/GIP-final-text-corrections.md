<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Correct the generation 2 text before publication

**Decision status** — `accepted`. Change class: core (reader and writer requirements, conformance
claims, the registry and the conformance corpus of P1 to P8, P10 to P12, L1 and the profiles
`bundle`, `files` and `rollset`) under [governance](../GTS-GOVERNANCE.md).

## Summary

The generation 2 specification holds passages that give one input two results, requirements with
no conforming subject or no observable result, rules stated without a key word or an identifier,
and worked examples built on bytes that no conforming writer produces. This proposal gives each
defect one rule. The specification is the canonical artifact: the corpus and the six
reference engines follow the corrected text, and where a stored expectation disagrees with it the
expectation is corrected.

The corrections fall into five groups: (B) registry version `3`
as the only registry in every part; (C1) P1 and P2; (C2) P7 and P8; (C3) P10, P12 and the profiles;
(C4) P3, L1, P4, P5, P6, P9 and P11. One registry assignment is added: hash context `17`,
`secure_acceptance`.

## Change class and affected parts

Core. Affected parts: `P1` (sections 1, 2, 3, 4.1, 5.4, 6.3a, 6.7), `P2` (sections 3, 4.6, 5.1, 7,
8, 9, 9a, 9b), `P3` (sections 0, 1.4, 5.1, 6.3, 6.5, 7.2, 9.4), `P4` (sections 0, 1.1 and 8), `P5`
(sections 0, 3.1, 6.6), `P6` (sections 0, 1, 2, 4, 10, 11.5), `P7` (sections 1 to 3, 3.9a to 3.9d,
7, 8), `P8` (sections 0, 2, 3, 4, 7.2, 9, 10.2, 13), `P10` (sections 3, 4, 7, 8, 9, QD-3, QSA-3), `P11`
(every section), `P12` (section 5), `L1` (sections 1, 5.5, 8.6, 13.2), `PF-bundle`, `PF-files`,
`PF-rollset`, the summary of `docs/GTS-SPEC.md` and its translations, `docs/v2/FIXTURES.md`, the
standards-review entry in `ietf/`, and two capability documents under `docs/capabilities/`.

No change touches the grammar, a hash or signature preimage, the fold or the header shape.

## Motivation and non-goals

Registry version `3` is the one registry a reader implements and the one version a writer writes
(P2-15). Several parts still describe readers of versions `1` and `2`, condition requirements on
them, or teach headers of those versions; each such passage either binds no conforming reader or
gives one input two conforming results. Other defects are local: a requirement whose subject is
undefined, a term defined three ways, a bound that one encoding exceeds, an outcome named in prose
and absent from the result. A reader cannot implement a rule whose result is not fixed, and two
engines cannot be compared against such a rule.

Non-goals:

- No new format generation, no new frame type, codec, algorithm or profile number.
- No registry addition beyond hash context `17`. The results of separate operations (the selection
  records of P7, the certification result of P11, the secure acceptance outcomes of P7 section 8)
  are local tags under P2 section 1.
- No renumbering of an existing requirement and no reuse of an unused identifier.

## Registry

THE ADDITION. Hash context table of P2, code `17`, label `secure_acceptance`, spelling
`gts2 secure acceptance`, message `E([1, P, W])`, the checkpoint preimage of P7, "The exact-byte
checkpoint". It is assigned in registry version `3`: a row in section 9b, a row in the section 9a
log naming this proposal, and P2-27 restated as "Version `2` adds row `16`, defined by `P8`, and
version `3` adds row `17`, assigned in section 9b; the codes continue from `16` (`P2-7`)." P7
section 8.1 states the checkpoint value as `H_ctx(secure_acceptance, E([1, P, W]))`. The spelling is
the string P7 already hashes, so every checkpoint value is unchanged. With the row, P2-26 holds as
written: the table is the one list of contexts, and its pairwise-distinct check covers every
key-derivation context but the two of L1 that P2 4.6 excludes.

THE CLOSURE. P2 section 9 states: "Registry version `3` is the final registry. It holds the values
of sections 4 to 8, hash context `17` included, and is closed. A value is added, withdrawn or
retired only by an accepted proposal of section 9a that reopens version `3` and closes it in the
same change; no value changes its code, label or meaning, and none is removed. There is no
registry version `4`." Every passage that sends a later
assignment, withdrawal or retirement to a later version is rewritten to that contract in the same
change (correction C1-10). `docs/proposals/GIP-registry-closure.md` is updated in the same change
to state the closed registry with row `17`.

NOT IN THE REGISTRY. The selection decisions of P7 sections 3.9a to 3.9d, the certification result
of P11 and the outcome codes of P7 section 8 are local tags of separate operations (P2 section 1).
The coverage and `serves` table of P10 section 8.6 is local to P10, which allocates its values.

## Corrections

Each entry names the clause, states the defect in one sentence, gives the rule, the requirement
identifiers it introduces, and its effect on the corpus and on the engines. "Not established" means
the engine was not traced for the behavior; the regenerated corpus decides.

### B. Registry version 3 as the only registry

**B-1. The depth bound applies to every reader** (P1 Notation, NESTING IS BOUNDED, P1-84, 6.3a with
ROOTS AND DEPTH and SHALLOW FINDINGS, P1-115; P2 section 9b on `nesting_depth`, P2-101; P3 1.4
step 2; P7 section 3, `R11`, P7-93; P8 7.2 DEPTH).

- Defect: the bound and the reason `nesting_depth` are scoped to "a reader that declares registry
  version `3` or later", so a reader of version `1` or `2` reads an item at depth `1025` as an
  ordinary item. The text also leaves open which payloads are roots, and which finding a frame has
  when a rule of its part and the refusal both apply.
- Rule: the limit, the refusal and the reason apply to every item a reader decodes, in a segment of
  any declared registry version; a segment's declared version does not switch off a reader limit.
  A decoded payload is a root where the reader's registry holds the frame type and its payload is
  CBOR; in a sealed frame, `inner` and the decoded inner payload of a type that the reader holds are
  roots.
- Order: a rule on the content record stands before the refusal, and so does a typed failure that
  the bytes before the refusal point decide. The refusal stands where no rule of the part is judged.
  It is not made for a payload that the payload check leaves `damaged` or `unchecked`. A value that
  the reader does not hold, in a newer segment, is no typed failure; a later typed failure stands
  before the refusal only where the part continues the judging past the value, as `P8-59` does. In a
  sealed frame the refusal is a result of step 8 for `inner` and of step 10 for the inner payload.
- New identifiers: none.
- Corpus: nine historical reader cases are removed from `P1/nesting-wire`, `P1/ser-deep-list`,
  `P1/torn-deep`, `P1/delimited-deep`, `P1/undelimitable-deep` and `P3/bindings-leaf-deep`. The
  cases `P8/p8-nesting-depth`, `P1/nesting-precedence-shallow-*`,
  `P1/nesting-precedence-damaged-payload` and `P1/nesting-precedence-trailing-chain` are added, with
  further cases in `P1/nesting-wire`, `P1/nesting-payload` and `P3/bindings-leaf-deep`.
  `docs/v2/FIXTURES.md` FX-109, FX-110 and FX-123 and `ietf/README.md` follow.
- Engines: the six engines judge the bound with no reader-version input, in clear and in sealed
  payloads.

**B-2. The framing test is judged by registry version 3** (P1 6.7 THE RULE, THE FRAMING TEST tests
1 and 3, NOT PART OF THE TEST, THE LIMITS, THE CANDIDATE TEST part 2, P1-100; P1 2.1a; P2-64).

- Defect: the test judges every item "as a reader of registry version `1` judges", so a kind `6`
  in a segment that declares version `2`, which no conforming writer can write there, passes, and
  limits 1(d) and 4(a) exist only because of that basis.
- Rule: every reader judges the framing test by registry version `3` (2.7 with `r = 3`). An item
  that a step of 2.2 makes `opaque` with `malformed_value` fails the test, including a kind of no
  version and a version 3 kind in a version 1 or 2 segment; a kind that 3.3 handles as unknown (a
  segment declaring a version above `3`) does not fail. Test 3 judges the grammar of every item of a
  closing kind (2.5, 2.6, 2.6a) and the content record of every frame type of registry version `3`.
  Limits 1(d) and 4(a) are restated as inputs that are found.
- New identifiers: none.
- Corpus: `P1/resync-limit-torn-ends-at-new-kind` and case `v2` of
  `P1/resync-limit-torn-signature-at-new-kind` change to `R` accepted; add kind `6` in a version 2
  segment (fails, scanned), kind `7` in a version 3 segment (fails), a `summary` frame with a
  three-element content record (fails test 3), and a well-formed snapshot locator misplaced
  mid-segment (passes).
- Engines: Python and TypeScript implement the version 1 basis and disagree; Rust, Go, Kotlin and
  Smalltalk not established.

**B-3. The undamaged-file example** (P1 6.7 A FILE WITHOUT DAMAGE SCANS NOTHING).

- Defect: the example `H(registry_version 3) T Q1 K Q2` with `K = 82 06 01` is a misplaced
  snapshot locator whose grammar fails test 3, so it is damage under B-2.
- Rule: the example becomes a segment that declares registry version `4`, a version no registry
  defines and that a reader meets only in a foreign file, with `K` an item of kind `7`, opaque with
  `unknown_item_kind`; the files of conforming writers of versions `1` and `2` are
  stated as undamaged.
- New identifiers: none.
- Corpus: `P1/resync-newer-kind-not-scanned` is regenerated with a version 4 header and `K = 82 07
  01` (expected: `unsupported_registry_version`, `K` opaque, nothing scanned); add
  `P1/resync-misplaced-snapshot-locator-scanned` holding the present input, with `K` failing and the
  run scanned.
- Engines: as B-2.

**B-4. The writer's size proof of the resync item** (P1 2.1a, the writer's rule; the largest
honest item).

- Defect: the bound is proven for "a writer of registry version `1`" with 48 finding codes, a
  writer that does not exist.
- Rule: the proof is stated for registry version `3`, 53 finding codes: 55 marks of at most
  `152 + 53 * 37 + 37 + 22 = 2172` bytes, leaving room for 9 `hostile` marks of the largest size.
- New identifiers: none. Corpus: none. Engines: none.

**B-5. Codes known in a mark** (P1 2.4a, KNOWN codes).

- Defect: a code is known by "the reader's own registry version" and the example describes readers
  of versions `1` and `2` applying a mark differently.
- Rule: a code is known when it is a code of registry version `3`; a mark naming finding `50` is
  applicable and, as every `observed_defect` mark, decides nothing (2.4b); a mark naming finding
  `54` is ignored and counted.
- New identifiers: none.
- Corpus: add `P1/resync-mark-finding-version-two` (finding `50`, `readable`, not counted as
  ignored). Engines: not established.

**B-6. A storage rewrite only in a segment of registry version 3** (P1-40, P1-40a, 3.1 A STORAGE
REWRITE).

- Defect: P1-40a narrates which segments admit `stored_reference`, and storage rewrites of version
  1 and 2 segments produce new bytes of a version a writer does not write.
- Rule: a writer rewrites storage only in a segment whose opener states registry version `3` and
  keeps that opener; P1-40a states the permission to write `stored_reference`, the rewrite of every
  `offsets` item, locator and parity frame the rewrite changes, and that no exact-byte
  certification carries over. An older segment is preserved or compacted into a new file at version
  `3`. Co-signing by storage rewrite falls under the same rule.
- New identifiers: none.
- Corpus: `P1/equal-heads-different-bytes` (FX-002) and any other storage-rewrite fixture whose
  files declare version `1` or `2` are rebuilt at version `3`; reader expectations are otherwise
  unchanged. Engines: none on the reader side.

**B-7. The worked examples of P1 at registry version 3** (P1 2.1a the example letters, 2.4 the
header example, 3.4 the transparent types).

- Defect: the examples of a conforming writer's output use the header `[1, 2, 1, ...]` that P1-22
  forbids, and the transparent-type sentence lists version 1 only.
- Rule: every example of writer output uses `registry_version` `3`; the transparent types of
  registry version `3` are `parity` and `state_page`. No stated digest depends on these headers.
- New identifiers: none. Corpus: none (stored openers of reader inputs keep their versions).

**B-8. P2 requirements whose subject is a reader of version 1 or 2** (P2 section 3, P2-51,
section 8, P2-68, P2-73, the outcome `sealing_input_refused` in section 9, the section 9b sentence
on section 7).

- Defect: these requirements bind "a reader of registry version `1`" or "`2` or later", subjects
  that no conforming reader is.
- Rule: each is restated for the one reader. Section 3: versions `1` and `2` are sets of
  assignments a segment can declare, and no reader implements them as a mode. P2-51 defines the
  version 1 reasons only (P2-36 binds the reader). P2-68 and section 8 bind every reader. P2-73
  reads a frame whose type is not a code of version `3`, in a segment declaring a version above
  `3`, by section 7.
- New identifiers: none.
- Corpus: every case whose `read.registry_version` is `1` or `2` (see "Conformance vectors") is
  read at `3` or removed where it compares only a historical reader.
- Engines: every engine that accepts a reader registry version below `3` loses that input (Python
  reader; the corpus key); see "Packages" for released interfaces.

**B-9. P7 and P8 conditions on a reader's registry version** (P7 section 1.4 and P7-93, 2.2 THE
CALLER KEY-INPUT SCHEDULE and the charges, 3.1 `R3`, 3.6 heading and first paragraph, the stage
rules of 3.7 and 3.8, P7-11, P7-12, P7-54; P8-3, P8-16, P8-35, P8-64, P8 7.2 DEPTH).

- Defect: rules carry "registry version `2` or later", "a reader of registry version `1`", "every
  reader that declares registry version `3` or later", and a read "of registry version `1`" with no
  `sealing_input`, conditions that are either always true or describe no reader.
- Rule: each condition is deleted; a property of a segment's declared version is stated as such
  (P2-57). The heading of 3.6 becomes "A segment of another registry version, and sealing"; a read
  with the access `sparse` takes no key input and its four lists are empty; the inputs of a read are
  its `profiles` (1.1). `ietf/README.md`, `docs/capabilities/v2-wire-reader.md` and
  `docs/capabilities/v2-read-work-budget.md` drop their reader-version statements.
- New identifiers: none. Corpus: as B-8. Engines: as B-8.

**B-10. `unopened_sealed` in every segment** (P7 1.3 VISIBILITY, 3.1 `R3`, 3.6 VISIBILITY; P3 9.4;
P2-32).

- Defect: three parts state `unopened_sealed` is `0` "under registry version `1`", which gives a
  frame of type `sealed` in a version 1 segment a rule contrary to the count of P7 3.6.
- Rule: `unopened_sealed` counts every frame of type `sealed` that is not `folded` at the end of the
  read, in a segment of any registry version. P7 3.6 VISIBILITY states it once; P7 1.3, P3 9.4 and
  P2-32 cite it.
- New identifiers: none.
- Corpus: add a version 1 segment holding one frame of type `sealed`: `malformed_value` with
  `forbidden_combination`, opaque, `visible` incomplete with `unopened_sealed` `1`.
- Engines: Rust counts only in segments of version `2` or above and disagrees; Python and the others
  not established.

**B-11. P8-5 states the registry** (P8 section 3, P8-5).

- Defect: P8-5 binds "an implementation of registry version `2`", which no conforming reader is.
- Rule: P8-5 states what registry version `2` holds; inner type `11` is a value of version `3`,
  which every reader implements with versions `1` and `2` (P7-26).
- New identifiers: none. Corpus: none. Engines: none.

**B-12. The worked examples of P7 section 7 at registry version 3** (P7 7.1 to 7.3).

- Defect: the typed result shows `read_result = [2, 1, ...]`, and the example files use a version 1
  header that no writer may produce.
- Rule: the examples use the header `[1, 2, 3, 1, [1], [1], [1]]` and the result `[2, 3, [], ...]`;
  every byte count is unchanged and symbolic identifiers are not printed.
- New identifiers: none.
- Corpus: `P7/read__minimal`, `P7/read__torn-tail` and `P7/read__damaged-and-healed` are
  regenerated with a version 3 header. Engines: none.

**B-13. The worked examples of P8 section 13 at registry version 3** (P8 13.1 to 13.7).

- Defect: the one known-answer test of sealing uses a header of registry version `2`.
- Rule: the example segment opens with `[1, 2, 3, 1, [1], [1], [1]]`; every value that follows
  from `h0` is recomputed (the `keys` identifier, `AD`, the commitment, nonce, ciphertext, the
  sealed frame's digest and identifier, the mutations, `E(wrap_info)` and the wrapped keys).
- New identifiers: none.
- Corpus: `P8/p8-seal-kat`, `P8/p8-wrap-kat`, `P8/p8-inner-count`, `P8/p8-inner-count-and-digest`,
  `P8/p8-inner-count-and-decode`, `P8/p8-16.5-mutations` and `P7/read__budget__sealed-example` are
  regenerated; the present `p8-seal-kat` bytes stay as a reading case of a version 2 segment under a
  new name. Engines: none beyond the regenerated values.

**B-14. The digest notation of P8** (P8 section 0, notation).

- Defect: `digest` is "32 bytes in registry versions `1` and `2`", which omits the version a reader
  implements.
- Rule: `digest` is 32 bytes, the length that `blake3_256` fixes (P2 4.1).
- New identifiers: none. Corpus: none. Engines: none.

**B-15. P6-51 binds every reader** (P6 section 10, P6-51).

- Defect: the one-subject rule binds "a reader of registry version `1`" and so no conforming reader.
- Rule: a reader MUST NOT verify a signature record of section 1 over any subject other than that
  of section 2. The signatures of a certification carrier are verified under P11.
- New identifiers: none. Corpus: the `P6/subject-*` cases agree. Engines: none.

**B-16. Statements of fact keyed to version 1 in P4, P5 and P6** (P4 section 0 and section 8 hash
of names; P5 and P6 notation; P6 sections 0, 1 and 4).

- Defect: facts are stated "in registry version `1`" (the digest length, the one signature
  algorithm, the one hash of unit names, the scope of P4 1.1).
- Rule: each fact is stated of the one registered value (`blake3_256`, `mldsa65_ed25519` code `2`)
  or of a segment's declared version (P4 1.1 concerns the indexes and searches of version `3`).
- New identifiers: none. Corpus: none. Engines: none.

**B-17. Storage tag 3 in a version 1 segment** (P2-57, P1-40b; corpus record).

- Defect: `P2/registry__unknown__storage_kind` expects `unregistered_value` for tag `3` in a
  version 1 segment, a result of a reader of version `1`, while P2-57 and P1-40b give
  `forbidden_combination` for a value the reader implements in a segment that does not declare it.
- Rule: the text stands; the expectation becomes `forbidden_combination`, payload `damaged` at step
  0, frame opaque.
- New identifiers: none.
- Corpus: that case is regenerated; add `P2/registry__unknown__storage_kind_none` (tag `4`, in no
  version: `unregistered_value`).
- Engines: Rust and Python agree with the text and disagree with the stored case.

**B-18. Writer output in the corpus at registry version 3** (P2-15; corpus records of P10 and P12).

- Defect: fixtures that model current writers open at version `1` (the P10 snapshot publication,
  native layout, shard and projection-fidelity sources) or `2` (the P12 working-state handoff
  pair), and the Python engine's default header declares version `1`.
- Rule: no specification text changes; every segment a writer of this generation produces opens at
  version `3`, including a sealed segment.
- New identifiers: none.
- Corpus: `P12/working-state-handoff` (`source.gts`, `successor.gts`, `pair.json`), the
  `P10/snapshot-publication` files and `discovery.json`, and the version 1 sources of
  `P10/snapshot-native-layout`, `P10/snapshot-shards` and `P10/snapshot-projection-fidelity` are
  regenerated with every dependent pin (`locator.json`, `snapshot-budget/cases.json`, the discovery
  digest in `snapshot-query-evidence/invocations.json`).
- Engines: Python's header default becomes `3` and the legacy version 2 path of its state release
  writer is removed; the Rust, Go, TypeScript, Kotlin and Smalltalk handoff tests are rechecked for
  the registry byte.

### C1. P1 and P2

**C1-1. The late close** (P1-86, P1-86a, CLOSING A SEGMENT, P1-17, 2.1a APPENDING A SEGMENT, 2.6a,
6.7; P7 1.4 on closing items).

- Defect: "closing items" means the closing index, final parity, `offsets` and locator in CLOSING A
  SEGMENT but only the non-frame items in P1-17, and P1-86 forbids the frames that P1-86a admits.
- Rule: CLOSING ITEMS are the list of CLOSING A SEGMENT; the items of kind `offsets`, `locator`
  and `snapshot_locator` are the items of a CLOSING KIND. P1-86 names the late close as an
  exception. P1-86a admits a late close of a version 3 segment after a whole read that ends at an
  item boundary and verifies every claim, appended in one call at the end of the read and never to
  a longer file; after the closing index the late closer writes exactly the parity frames P5-26
  places when the segment as read holds every parity frame P5-26 places before the index, and writes
  none otherwise. No frame follows a late close.
- New identifiers: none.
- Corpus: `P1/orphan-closed-by-later-writer` and `P1/frame-after-closing-items` agree; add a late
  close of a parity-bearing segment (packed input above one span) and a late close of a segment
  missing a full-span parity frame (no parity written, `unprotected_tail` on read).
- Engines: no engine writes a late close; reader rules are unchanged.

**C1-2. One gate for the content-record rules** (P1 1.4, P1-9, P1-12, 2.7, 3.1 ORDER OF THE FIELD
CHECKS, P1-36, 3.3, P1-45; P2 section 7 rows, P2-57, P2-63).

- Defect: the gate is stated as "payload has verified", as "link state `linked` or `healed`", and as
  both.
- Rule: a frame JUDGED FOR ITS CONTENT is one whose payload has verified and whose link state is
  `linked` or `healed`, defined once in 3.1 and cited everywhere.
- New identifiers: none.
- Corpus: add `P1/content-value-zero-payload-damaged` (`damaged_frame` with `payload_digest`, no
  `malformed_value`). Engines: not established.

**C1-3. The filler and the depth limit** (P1 2.1 THE FILLER, HOW A RUN OF `00` COMPLETES AN ITEM,
THE TEARS NO FILLER COMPLETES).

- Defect: the closed list of tears no filler completes omits a tear at depth `1024`, where the first
  `00` would stand at depth `1025`.
- Rule: completion meets no malformation and no item above `NESTING_LIMIT`; the list gains that
  tear, which a writer cannot fill (P1-120).
- New identifiers: none.
- Corpus: add `P1/filler-none-at-depth-limit` (header and 1,024 bytes `81`; the append is a resync
  item alone). Engines: not established.

**C1-4. Identifiers for unnumbered requirements** (P1 2.1 LINEAGE OF AN APPENDED SEGMENT, 2.6a,
3.1a).

- Defect: normative MUSTs on dedicated-segment headers, checked lineage, `snapshot_locator`
  placement and reference failure carry no identifier, and 2.6a has none.
- Rule: P1-121 (each dedicated segment opens with the exact minimal header), P1-122 (the lineage of
  a checked append), P1-123 (the checks of 2.6a, in order), P1-125 (no decoded byte on a failed
  lookup, no empty substitute, refusal of a complete-decoding operation). P1-17 cites P1-123.
- New identifiers: P1-121, P1-122, P1-123, P1-125. Corpus: none. Engines: none.

**C1-5. The stored-reference writer rule** (P1 3.1a, the paragraph after P1-40a).

- Defect: "Writers MUST restrict reuse to one disclosure audience" has an undefined subject and no
  observable result.
- Rule: P1-124 states where a writer may write a `stored_reference`, the equality it compares, the
  fields it keeps and the index `t`; it states as a fact that a reference discloses equal payloads
  and their distance to every reader of the segment.
- New identifiers: P1-124. Corpus: none. Engines: none.

**C1-6. `lineage` `present` in the first segment** (P1-24, P1-88).

- Defect: P2-42 states `lineage_mismatch` with `ordinal`, and P1 gives it in prose only; P1-24 and
  P1-88 do not state it.
- Rule: P1-24 and P1-88 state the result of P2-42: `lineage_mismatch` with `ordinal`, and no other
  lineage finding, for a first segment whose `lineage` is `present`, unless its opener is
  `links_unavailable`.
- New identifiers: none. Corpus: `P1/lineage-first-present` agrees. Engines: not established.

**C1-7. The context list of P1 4.1** (P1 4.1).

- Defect: the list is "the only list of contexts of registry version `1`" and stops at version 2.
- Rule: registry version `3` holds one hash algorithm; the list holds the rows this part uses,
  `1` to `15`; rows `16` (P8) and `17` (P7 section 8) are used by those parts.
- New identifiers: none. Corpus: none. Engines: none. Lands with C1-9.

**C1-8. Header `profile` code 0** (P2-21, P2 section 7 row `profile`; P1 2.4 table).

- Defect: P2-21 reads code `0` as "not in the table" (`profile_not_checked`) while P2-63 makes it
  `malformed_value` with `unregistered_value`.
- Rule: P2-21 and the section 7 row cover codes of at least `1`; code `0` is judged by P2-63.
- New identifiers: none. Corpus: `P1/header-profile-zero` and `P2/registry/zero/profile` agree.

**C1-9. Hash context 17** (P2 4.6, P2-27, section 9b, section 9a log; P7 8.1).

- Defect: P2-26 makes the table the one list of contexts while P7 8.1 hashes in derive-key mode
  with a context in no row.
- Rule: as "Registry". New identifiers: none.
- Corpus: no byte changes; the P7 secure-acceptance cases stay. Engines: Python agrees byte for
  byte; engines that compute the checkpoint name the context by its table label.

**C1-10. The closure of registry version 3** (P2-14; P2 section 8 introduction; section 9 first
paragraph and its paragraphs on X-Wing; section 9a CONCURRENT PROPOSALS, REGISTRY CLOSURE, AN
ERRONEOUS ASSIGNMENT, RETIREMENT OF AN ALGORITHM, EMERGENCY; P2-91, P2-92, P2-95, P2-96; P8
section 0).

- Defect: the text closes versions `1` to `3` and sends every later assignment, withdrawal and
  retirement to version `4` or later, a version that does not exist.
- Rule: the closure statement of "Registry". P2-14: a further algorithm is added only by an
  accepted proposal that reopens version `3`, and every conforming reader implements it in full.
  P2-91: a value has one `assigned` row; a registry version gains a value only by such a proposal
  and never loses or renumbers one. A withdrawal or a retirement is a `withdrawn` or `retired` row
  of version `3` in the log and keeps the code, label and meaning. P2-92: a value assigned in error
  becomes withdrawn by such a row, and a writer does not write it. P2-95 and P2-96 bind every
  writer and every reader from the specification revision whose log holds the `retired` row, and a
  conformance claim names that revision (P7 section 5); no record of a read changes. The section 8
  introduction, the paragraphs on X-Wing and P8 section 0 state a later addition, withdrawal or
  retirement as a row of version `3`. EMERGENCY, CONCURRENT PROPOSALS and the paragraph grouping
  later proposals under a next version are deleted.
- New identifiers: none. Corpus: none. Engines: none.

**C1-11. The citation in P2-100** (P2-100).

- Defect: the parenthesis cites P2-15, which judges nothing, and omits P2-16 and P2-56.
- Rule: the parenthesis cites P2-3, P2-16, P2-56, P2-57 and P2-63.
- New identifiers: none. Corpus: none. Engines: none.

**C1-12. The reason lists of P2 5.1** (P2 5.1, codes 7, 13, 18 and 20).

- Defect: P2-35 binds a reason to the list of its code, and the lists omit `padding`,
  `sealed_ordinal`, `sealed_members` and `failed_openings`, which a reader reports.
- Rule: each list holds every reason of registry version `3`, the version 2 and version 3 additions
  marked; codes `49` to `53` are listed in P8.
- New identifiers: none. Corpus: the P8 cases agree. Engines: none.

**C1-13. The P11 row of the log and the repeated pointer** (P2 sections 3 and 9, section 9a log,
P2-89).

- Defect: the log row of `frame_type` `20` names the part `P11` as its proposal although P2-89
  identifies a row by a proposal, and sections 3 and 9 repeat one sentence on version 2.
- Rule: the row reads "none: assigned with part `P11`", as the version 1 and version 2 rows read,
  and P2-89 admits that form for a value a part assigns where it is defined. Section 9 states the
  fact of version 2 once; section 3 points to sections 9 and 9b.
- New identifiers: none. Corpus: none. Engines: none.

### C2. P7 and P8

**C2-1. A depth refusal under the access `forward`** (P7 3.1 THE FATE OF A DEPTH REFUSAL, P7-93,
3.7 STEPS BY ACCESS, 3.8 PENDING and THE STREAM POINT, P7-52; P1 6.3a STOP RULE).

- Defect: the stream point with `end` `false` omits the depth refusal, so it shows the prefix
  result after the reader has stopped.
- Rule: the refusal stands from the input point that directly follows the refused byte, with the
  same result for both values of `end`; that point ends the stream read, and a pending frame it
  decides enters no listing.
- New identifiers: none.
- Corpus: add a forward case over `P1/nesting-wire.array-1025-refused-with-tail.bin` at the refused
  offset and one past it, with both values of `end`.
- Engines: Rust records the stop; its forward point not established. Python has no forward reader.

**C2-2. The producing step of `nesting_depth`** (P7 1.4, THE STEPS AND THE FINDINGS EACH PRODUCES
rows `R2`, `R7`, `R11`, 3.6 CONTENT; P1 5.4 and P1-65, 6.3a form 2; P8 7.2 DEPTH).

- Defect: no row of the step table produces the refusal, and the step number is the first sort key
  of every findings list.
- Rule: the wire form is an `R2` finding; the decoded-payload form of a frame that is not sealed is
  an `R7` finding of the payload check, which gains a step before `verified`; the inner record or
  inner payload of a sealed frame is an `R11` finding.
- New identifiers: none.
- Corpus: add a parity-repaired frame whose restored payload is refused (`R7` before `R9`), and a
  sealed inner payload refused beside a later `R11` finding. Engines: Rust and Python agree.

**C2-3. What the refusal of a `sealing_input` depends on** (P7-12; 2.2 THE CALLER KEY-INPUT
SCHEDULE).

- Defect: P7-12 says the outcome is a function of the `sealing_input` and the credit alone, while
  the schedule scans and orders all four offered lists first.
- Rule: whether the read ends with `sealing_input_refused`, `budget` or `cancelled` depends on the
  four offered lists, the cryptographic credit and the observation point of a signal; the `reason`
  and `index` depend on the `sealing_input` alone.
- New identifiers: none.
- Corpus: add duplicate `segment_keys` with one held composite key, at the exact credit
  (`sealing_input_refused`) and one unit below (`budget`, stage `9`). Engines: not established.

**C2-4. Totality** (P7 3, the statement that the procedure is TOTAL).

- Defect: the totality statement omits a read that ends with `read_stopped`.
- Rule: totality holds for a read that ends with no `read_stopped`, and under `forward` up to the
  end of the stream read.
- New identifiers: none. Corpus: the `read__budget__*` cases agree. Engines: none.

**C2-5. The selection records** (P7 3.9a to 3.9d, P7-78a, P7-1; P2 section 1).

- Defect: the results of 3.9a to 3.9d are given as loose tuples with a Boolean `exclude`, a kind
  `0` that is no code, a decision measured "as ASCII text", and `limit` as a decision value.
- Rule: THE SELECTION RECORDS define `summary_selection`, `unit_selection`, `source_selection` and
  `collection_selection` with one local enumeration `selection_decision` (`1` `unknown` to `6`
  `order`) under P2 section 1; `kind` is `option(enum(summary_kind))`; 3.9d returns `[1, results]`
  or `[2]` and charges the lengths of the deterministic encodings.
- New identifiers: P7-141.
- Corpus: `P5/collection-search` (output limit) and `P5/segment-summary` (record form) are
  regenerated; `P5/string-index` and `P5/source-index` record encoded bytes; add one encoded case
  per record and a 3.9d case at the exact limit and one byte below.
- Engines: Python returns decisions as text and Rust as an enumeration; both encode the code.

**C2-6. Imperatives bind** (P7 and P8 REQUIREMENT LANGUAGE; P7 the `PF-bundle` nested reads at
`R21`; P8-28; P8-33).

- Defect: procedures and numbered requirements are written in the imperative while the key-word
  paragraph names only MUST, MUST NOT and MAY.
- Rule: an imperative step of a procedure or numbered requirement binds as MUST, its negative as
  MUST NOT; the nested-read paragraph, P8-28 and P8-33 are restated with key words.
- New identifiers: none. Corpus: none. Engines: none.

**C2-7. The working-file paragraph of P7 3.7** (P7 3.7 first paragraph).

- Defect: the paragraph uses terms of P12 with no citation and ends with a sentence on older
  registries.
- Rule: the paragraph cites P12 section 3, P12-4 and P2 section 9b for each term and drops the
  older-registry sentence.
- New identifiers: none. Corpus: the P12 working-state cases agree. Engines: none.

**C2-8. Credits under the access `sparse`** (P7 section 2 on the credits of a read, 2.2 THE EVENT
SEQUENCE, P7-84).

- Defect: a sparse read debits "the operations that the query requests", an empty set, and has no
  observation point for the caller's signal.
- Rule: a sparse read makes no debit and never ends with `budget`; it observes the signal before the
  first range of each query, and a read stopped there returns no `answer` for that query or later.
- New identifiers: none.
- Corpus: add a sparse query with both credits `0` that answers and a sparse read cancelled before
  its first range. Engines: not established.

**C2-9. The compression channel** (P8 10.2, What leaks, by design).

- Defect: the rule on `stored_plain` for mixed secret data is an unnumbered MUST in undefined terms.
- Rule: P8-83 requires `stored_plain` for an inner frame whose payload holds a value the writer
  keeps secret and a value it did not produce or cannot exclude an outside party from choosing; the
  writer decides from the provenance of its inputs, and no reader judges it.
- New identifiers: P8-83. Corpus: none. Engines: no reader check.

**C2-10. Unnumbered requirements of P7** (P7 3.9 targets, 3.9a, 8.1).

- Defect: MUSTs in 3.9, 3.9a and 8.1 carry no identifier, while P7 numbers every requirement.
- Rule: P7-142 (a recipe name, value name or byte interval is no unit selector); P7-143 (a selection
  of 3.9a to 3.9d changes no range, check, charge or answer of 3.9); P7-144 (one observation from
  one session); P7-145 (the acceptor verifies the observation digest, refuses with
  `observation_not_bound`, and never combines an independent result with a digest or length);
  P7-146 (the expected checkpoint never comes from `B`); P7-147 (a forward acceptance only at a
  stream point with `end` `true`, with the lengths equal).
- New identifiers: P7-142, P7-143, P7-144, P7-145, P7-146, P7-147. Corpus: none. Engines: none.

**C2-11. Index derivation from sealed material** (P8 section 0, string and source indexes).

- Defect: unnumbered MUSTs restrict a string index to "the disclosure audience" of its units and
  forbid source postings for "a broader audience", terms with no field and no check.
- Rule: P8-84 forbids a `string_index` derived from, or naming, the bytes of a sealed frame or
  sealed pack member, opened or not, in writing, repacking and export; P8-85 forbids `source_index`
  postings derived from sealed material, protected dictionary dependencies included. Each part
  states as a fact that an index discloses what its postings reveal to every reader of its segment.
- New identifiers: P8-84, P8-85. Corpus: none. Engines: none.

**C2-12. The tag-9 sentences of P7-38** (P7-38).

- Defect: "Compare child capacities and stops" uses a term of `PF-bundle` uncited and does not
  say what is compared with what.
- Rule: tag-9 debits are made on the lists as offered (P7-133), so two reads with equal canonical
  inputs can differ in remaining credit and stop; the `capacity` a nested read of `PF-bundle` states
  (PF-bundle-14) and a `read_stopped` are comparable only between reads with the same offered lists
  and the same observation points (2.2).
- New identifiers: none. Corpus: none. Engines: none.

### C3. P10, P12 and the profiles

**C3-1. One definition of binding** (P10 section 3, 4.7, QS-13, QD-3, QD-4, QD-6, QT-1, 7.1, 7.2,
8.1, 8.6, 8.7, QS-17, section 9, 10.2).

- Defect: a binding is defined with the layout manifest pin in 4.7, without it in 7.1, and as a
  grammar record in QD-3.
- Rule: THE BINDING, defined once in section 3, is the source state name with its hash algorithm,
  the projection law, the variant, the audience and the projected dataset digest; the manifest pin
  is never part of it. The QD-3 record is a LISTING; the word in the SPARQL-mapping sense becomes
  "mapping" or "substitution". Grammar names carry no bytes.
- New identifiers: none.
- Corpus: `P10/snapshot-query-evidence/cases.json` renames `bindings` to `snapshots` and `binding`
  to `snapshot` (hand-maintained), with its `INDEX.md`; `join-exact-shared-blank-node` and
  `binding-other-variant` agree. Engines: the Python evidence tests and operation readers follow the
  key rename.

**C3-2. An `absent` scan in the composition laws** (P10 7.1, 7.3).

- Defect: the laws speak of "`exact` with no solution", which no primitive scan returns, so an
  `absent` operand falls to `incomplete`.
- Rule: the laws of 7.3 take an `absent` scan as `exact` with no solution.
- New identifiers: none. Corpus: the absent-side cases agree. Engines: none.

**C3-3. One level limit for paged structures** (P10 QS-12, 8.4, 8.6, section 9).

- Defect: the descriptor catalog root level is "below 64" while the selector catalog, native
  directory and shard directory accept level 64, and "height" counts levels in 8.6 only.
- Rule: every paged structure has leaf level `0`, each child one level below its parent and a root
  level of at most `64`; a level above `64` fails `structure`; height in 8.4 and section 9 is that
  level.
- New identifiers: none.
- Corpus: `P10/snapshot-descriptors/INDEX.md` states root levels; add a descriptor catalog root at
  level 64 (accepted) and roots at level 65 in each of the four structures.
- Engines: the Python descriptor vector check rejects level 64 and disagrees.

**C3-4. QSA-3 inconclusive** (P10 QSA-3).

- Defect: "inconclusive" names no outcome of the four.
- Rule: a comparison with a separately built manifest is not the local check and proves nothing;
  when no completed local check decides, the outcome is `attested` for an accepted assertion and
  `unestablished` otherwise.
- New identifiers: none. Corpus: the 29 derivation rows agree. Engines: Python agrees.

**C3-5. The shard directory** (P10 section 9).

- Defect: "inventory" names both the family 1 graph inventory and the shard directory.
- Rule: the field is `shards` and the tree the shard directory; "graph inventory" names family 1.
- New identifiers: none. Corpus: none (no bytes change). Engines: none.

**C3-6. Revision 1 descriptors: coverage and `serves`** (P10 8.6, 8.7).

- Defect: revision 1 fixes no `serves` list for any kind and no coverage for kinds 1 and 2, so a
  descriptor claiming an unrelated class cannot be refused.
- Rule: a P10-local table fixes, per kind at revision 1, coverage and the exact `serves` list
  (`1`: `1`, `[2]`; `2`: `1`, `[3]`; `3`: `3`, `[1]`; `4`: `4`, `[4, 5]`); any other value fails the
  payload check under QS-14. 8.7 states the same for its revisions.
- New identifiers: none.
- Corpus: `P10/snapshot-descriptors` is regenerated (kind 2 at coverage 1, kind 3 serving `[1]`,
  and the logical rows that use other values); add a kind 1 entry serving class 4 and a kind 2
  entry at coverage 2 (`unsupported` with `payload` when required, ignored when accelerating).
- Engines: the Python generator writes kind 2 at coverage 2 and kind 3 serving `[1, 4, 5]`.

**C3-7. PF-bundle-15** (PF-bundle section 4 and PF-bundle-15).

- Defect: the requirement omits `not_run` and forbids only check 3 where the prose forbids checks 3
  to 5 for the same term.
- Rule: a term whose bound blob is UNCHECKED (P4) is judged by checks 1 and 2 only; PF-bundle-15
  states it and keeps the capacity-limited rule for checks 4 and 5.
- New identifiers: none. Corpus: the bundle cases agree. Engines: Python agrees.

**C3-8. The safe-extraction contract of PF-files** (PF-files section 7, PF-files-9).

- Defect: section 7 uses MAY and unnumbered MUSTs where the profile admits MUST and MUST NOT only
  and numbers every requirement.
- Rule: PF-files-16 binds an extractor that claims safe host extraction version `1` to every step
  and to refusal where a condition fails; the steps are stated in the declarative; PF-files-9 names
  the extractor.
- New identifiers: PF-files-16. Corpus: `PF-files/safe-extraction` unchanged. Engines: none.

**C3-9. The variant of the publication root** (P10 QD-3, QD-5).

- Defect: the 212-byte bound of the root payload fails with a nine-byte variant, which QD-5's
  418-byte limit then refuses.
- Rule: the variant is `1` or `2`; any other value fails `structure`; the bound states the one-byte
  fields.
- New identifiers: none.
- Corpus: add a root with variant `3` (`structure`) and a root of exactly 212 decoded bytes that
  publishes. Engines: Python agrees.

**C3-10. Terms of P10 used once and undefined** (P10 4.4 the native layout paragraph, QS-13, 8.5).

- Defect: `bytes_per_block`, "release card" and "source handle" are used and defined nowhere.
- Rule: the graph inventory "can exceed one page of 4096 bytes (8.4) without a proportional
  increase of the manifest"; a detached assertion is "a published scoped attestation or a delegated
  certification", and "A card for another binding" becomes "An assertion for another binding"; the
  source handle is "its P3 source identifier `E([ordinal, label])` (QS-3)".
- New identifiers: none. Corpus: none (suite titles are names). Engines: none.

**C3-11. What the release commit of P12-10 covers** (P12-10).

- Defect: "a valid commit covering all three" follows four objects: the descriptor, its P3
  binding, the code and the definition.
- Rule: the commit covers the descriptor frame, the frame of its P3 binding and every frame through
  which the code and definition asset IRIs resolve.
- New identifiers: none.
- Corpus: add a release whose code asset frame stands after the commit (refused before dispatch).
  Engines: not established.

**C3-12. The form of PF-rollset** (PF-rollset section 0).

- Defect: the profile declares four key words it never uses and has no numbered requirement.
- Rule: the key-word sentence names MUST only; PF-rollset-1 requires a reader that implements the
  profile to give the result of the parts it depends on with the findings of its checks added and
  nothing else changed, as each sibling profile states.
- New identifiers: PF-rollset-1. Corpus: the rollset cases unchanged. Engines: none.

**C3-13. The summary of the profile `evidence`** (`docs/GTS-SPEC.md`, profiles; translations under
`docs/i18n/`).

- Defect: the summary says the profile shows that a trusted key signed every commit, while
  PF-evidence establishes it for every commit whose `signatures` field is well formed.
- Rule: the summary states the profile's own claim: a trusted key signed every commit whose
  signature list is well formed, and each such commit covers the frames before it; it shows neither
  which key signed when the commit was written nor that a written signature is still in the file.
- New identifiers: none. Corpus: none. Engines: none.

### C4. P3, L1, P4, P5, P6, P9 and P11

**C4-1. Step 1 of P3 1.4 for `bindings` and `suppress`** (P3 1.4, P3-74).

- Defect: "no rule before step 3" can be read to defer the payload-type checks of step 2.
- Rule: step 1 has no rule for these frames because their content record holds only
  `entry_count`, which step 3 judges; step 2 judges the payload in byte order first.
- New identifiers: none.
- Corpus: add `P3/bindings-unregistered-tag-before-count` (`unregistered_value`). Engines: not
  established.

**C4-2. The basis of the size of the labelled set** (P3 6.5, P3-60).

- Defect: the count of declarations is said to come from content records, but it needs the member
  tags of each folded pack's directory.
- Rule: the third number is a function of frame types and of the pack directories of decoded
  payloads; each number is read from payloads verified before folding.
- New identifiers: none.
- Corpus: add `P3/labelling-size-pack-members` (one `blob` and one `chunk` member count `1`).
  Engines: not established.

**C4-3. The root of a leaf** (P3 6.3, P3-36; P1 6.3a ROOTS AND DEPTH).

- Defect: leaf depth is counted in "the binding payload", which names no defined root.
- Rule: a leaf is an item of the root that is the complete decoded payload of the `bindings` or
  `suppress` frame holding it; P1 6.3a lists the decoded payload of a frame and an authenticated
  inner record as roots.
- New identifiers: none.
- Corpus: add `P3/suppress-leaf-depth-1025`. Engines: the depth cases agree.

**C4-4. Answers from index-selected candidates** (P3 5.1).

- Defect: an unnumbered MUST in terms P3 does not define governs index-assisted answers.
- Rule: P3-118 gives such an answer the lines, counts, bindings, VALUES pairs and visibility of the
  fold over the whole selected source; no posting or dictionary count stands for an annotation
  count, a VALUES pair or visibility.
- New identifiers: P3-118. Corpus: none. Engines: none.

**C4-5. Snapshots and working state in P3 7.2** (P3 7.2 NAMES A STATE; P3 section 0).

- Defect: two list items use terms P3 does not define ("admitted", "derived layout",
  "generation", "frame binding").
- Rule: the items state, in P3 terms with citations, what clause (3) and the fold give for the
  frame types `snapshot`, `sealed` with inner type `snapshot`, `state_page` and `executable`; the
  dependency list gains P10.
- New identifiers: none.
- Corpus: add `P3/state-after-opaque-executable` (`state_unavailable`). Engines: not established.

**C4-6. L1 as a part, and the parts it cites** (P3 section 0; L1 13.2).

- Defect: P3 calls L1 an external document, and L1 cites P7, P9 and `PF-bundle` without listing
  them.
- Rule: P3 states that L1 is a part of this specification cited by headings word for word; L1 13.2
  lists P7, P9 and `PF-bundle` as parts cited where its work budget is enforced, and defines nothing
  through them.
- New identifiers: none. Corpus: none. Engines: none.

**C4-7. The SPLIT charge of L1** (L1 5.5 Remark, 8.6 schedule item 4).

- Defect: "every actual SPLIT call" charges calls that the Remark makes optional, so two engines
  differ in charge.
- Rule: the charge is for SPLIT calls on the cells that step 2 of REFINE lists; any other call is
  charged nothing.
- New identifiers: none. Corpus: the labelling debit cases agree. Engines: not established.

**C4-8. The `PF-bundle` paragraph of L1 8.6** (L1 8.6).

- Defect: L1 restates a debit order that P7-130 and `PF-bundle` section 4 own.
- Rule: a read under `PF-bundle`, nested files included, is one read for the credit, debited in the
  order P7-130 and `PF-bundle` section 4 fix.
- New identifiers: none. Corpus: the bundle credit cases agree. Engines: none.

**C4-9. Unit occurrences** (P4 1.1; P5 4.6).

- Defect: 1.1 is written in the imperative with no key word, and "eligible occurrence", its name
  and length, on which P5-23f relies, are defined nowhere.
- Rule: 1.1 defines a UNIT OCCURRENCE; P4-60 (what is an occurrence and its bytes), P4-61 (its
  name and length, its unit digest checked first, no substitute occurrence), P4-62 (matches across
  unit boundaries and recipe entries in order).
- New identifiers: P4-60, P4-61, P4-62.
- Corpus: add `P4/occurrence-stored-reference` and `P4/join-three-short-units`. Engines: the string
  index cases agree; the two new cases not established.

**C4-10. Counts in a proof** (P5 3.1, 3.5).

- Defect: "every count of a proof is a leaf count" contradicts `file_proof_entry.count`, which is
  `c_k` and can be `0`.
- Rule: the general sentence covers the three range proofs; the `count` of a `file_proof_entry` is
  `c_k`.
- New identifiers: none.
- Corpus: add `P5/proof-file-header-only-source` (entry `[0, 0, h0, absent]`). Engines: the proof
  cases agree.

**C4-11. When a parity frame is USED** (P5 6.6 stage 1).

- Defect: "decodes into the grammar of 6.5" leaves open whether a payload with the wrong number of
  digests is used.
- Rule: USED requires the stored payload to be one deterministic `parity_payload` with the counts
  and lengths condition 4 states for its span.
- New identifiers: none.
- Corpus: add `P5/parity-digest-count-short` (`parity_damaged`, not used). Engines: not established.

**C4-12. The algorithm in the P6 example** (P6 11.5).

- Defect: the worked `signature_result` shows algorithm `1`, which is no code of a result.
- Rule: the example shows algorithm `2`.
- New identifiers: none. Corpus: the P6 cases agree. Engines: none.

**C4-13. Which frames a writer signs** (P6-3, P6-9).

- Defect: P6-9 permits a signature on a frame of any type while P6-3 keeps the empty lists of P10,
  P11 and P12.
- Rule: P6-3 is the one permission with the exceptions as MUST NOT; P6-9 requires the subject to be
  formed the same way for every type.
- New identifiers: none. Corpus: `P11/admission` agrees. Engines: none.

**C4-14. The classical component as a predicate** (P6 4.2 THE POLICY, P6-17 to P6-22).

- Defect: MUSTs require component reasons that no result or finding ever reports.
- Rule: the classical component fails exactly when any of its four checks fails, and the composite
  then has the result of step 3; the order of the checks changes no result.
- New identifiers: none. Corpus: the `composite-classical-*` cases agree. Engines: none.

**C4-15. Byte order within a signature record** (P6 section 1; P1 2.1 the completed-item table;
corpus records of P1 marks).

- Defect: `P1/marks-torn-tail-recorded` and `P1/marks-filler-no-effect` expect `wrong_type` for a
  record `[1, 0, 0]`, which byte order makes `unregistered_value` at `algorithm`, and their record
  is one no conforming writer writes.
- Rule: the text stands; P6 section 1 adds that each field of a record is judged when read, its type
  before its value.
- New identifiers: none.
- Corpus: the two cases are regenerated with the record written at algorithm `2` and torn after
  `algorithm` (`wrong_type` at `key_id`); add `P6/sig-grammar-algorithm-before-key-id`
  (`unregistered_value`).
- Engines: Rust and Python agree with the text and disagree with the stored cases.

**C4-16. Requirement language and identifiers of P11** (P11 every section).

- Defect: P11 uses MUST and MAY with no `P11-n` identifier and no key-word paragraph.
- Rule: P11 gains the key-word paragraph of P7 (MUST, MUST NOT, MAY; an imperative binds as MUST)
  and identifiers in document order: P11-1 (carrier), P11-2 (records and statement fields), P11-3
  (role binding and independent caller inputs), P11-4 (generic reader checks), P11-5 (signing
  policies and the CMS form), P11-6 (policy 1 and revocation at verification time), P11-7 (policy 2
  timestamp), P11-8 (infrastructure algorithms), P11-9 (writer verifies before release), P11-10
  (role grants), P11-11 (revocation evidence), P11-12 (renewal revocation), P11-13 (renewal
  chains), P11-14 (caller allow-list), P11-15 to P11-17 (C4-18), P11-18 (resource bounds).
- New identifiers: P11-1 to P11-14, P11-18. Corpus: none. Engines: none.

**C4-17. Digest lengths of P11** (P11 section 1).

- Defect: "Hashes in this part are full 64-byte outputs" contradicts the SHA-256 and SHA-384
  signatures the infrastructure table admits.
- Rule: every digest a P11 record holds is a full 64-byte output; digests inside CMS and
  certificate signatures are those of the tables of sections 2 and 3.
- New identifiers: none. Corpus: the P11 cases agree. Engines: none.

**C4-18. The certification result** (P11 section 4; P2 section 1).

- Defect: section 4 names outcomes in prose with no record, and the unseen-checkpoint status shares
  the label `checkpoint_mismatch` of a P7 secure finding.
- Rule: one `certification_result` record with three local enumerations (`certification_status`
  `1` to `8`, `checkpoint_relation` `1` to `4`, `evidence_outcome` `1` to `5`) under P2 section 1.
  P11-15: one result; the first torn, invalid, untrusted or refused event in byte order ends the
  walk; a clean walk gives `checkpoint_unseen`, `no_carrier`, `certified` or `uncertified_suffix` in
  that order. P11-16: the checkpoint relation in every status. P11-17: acceptance exactly at
  `certified`, compare-and-swap only after it.
- New identifiers: P11-15, P11-16, P11-17.
- Corpus: `P11/negative.json` renames `absent` to `no_carrier` and `checkpoint_mismatch` to
  `checkpoint_unseen`, reassigns `invalid_policy` to `invalid` or `refused` by meaning, and records
  evidence outcomes; add `uncertified_suffix`, `ancestor` and a revocation that withdraws the head.
- Engines: Python agrees in structure and disagrees in two labels and in its digest and signer
  lists; Rust implements the generic checks only.

P9 needs no correction.

## Compatibility

WIRE. No grammar, preimage, header shape or format generation changes. Hash context `17` hashes
the bytes P7 already hashes. Reader results change for these inputs only: an item of a version 3
kind or a version 3 content shape in a segment that cannot hold it fails the framing test and is
scanned (B-2); an item deeper than `1024` in a segment of version `1` or `2` is refused (B-1); a
frame of type `sealed` in a version 1 segment counts in `unopened_sealed` (B-10); storage tag `3` in
a version 1 segment is `forbidden_combination` (B-17); a descriptor with a coverage or `serves`
value outside the revision 1 table is refused (C3-6); a publication root of variant `3` fails
`structure` (C3-9); a descriptor catalog root at level 64 is accepted (C3-3); a forward read
stops at the point of a depth refusal (C2-1). The selection results (C2-5) and the certification
result (C4-18) gain encoded records. Writer obligations
narrow: storage rewrites only in version 3 segments (B-6), a late close by its exact rule (C1-1),
compression of mixed secret data refused (C2-9), indexes never derived from sealed material
(C2-11).

CORPUS. Every changed expectation is a correction: the stored result disagrees with the corrected
text, either because it records a reader of version `1` or `2` that P2 section 3 excludes, or
because it records writer output of a version P2-15 forbids, or because it predates a rule fixed
here. The list is in "Conformance vectors".

PACKAGES. Engines remove reader inputs that select a registry version below `3` and the Python
header default of version `1`. An interface that has appeared in a released package follows the
deprecation policy of governance section 5.1; an unreleased one is removed directly. Selection and
certification results gain encoded forms. Release notes state the specification and corpus
revision.

PROFILES. No profile number changes and no profile changes core parsing or fold semantics.
`PF-bundle` judges fewer checks for an UNCHECKED term; `PF-files` and `PF-rollset` gain one
numbered requirement each, with unchanged behavior; the P10 descriptor table fixes values that a
revision 1 descriptor already had to mean.

MIGRATION AND MILESTONE. No file conversion is needed; files of every registry version remain
readable. Every correction lands before publication of document version 2.0. A conformance claim
names a corpus revision that holds all of them.

## Conformance vectors

Regenerate or correct, by corpus directory:

- `P1`: `resync-newer-kind-not-scanned` (version 4 header, `K = 82 07 01`),
  `resync-limit-torn-ends-at-new-kind`, `resync-limit-torn-signature-at-new-kind` case `v2`,
  `equal-heads-different-bytes` and every storage-rewrite fixture at version 1 or 2,
  `marks-torn-tail-recorded`, `marks-filler-no-effect` (both cases), `nesting-wire` (remove the
  registry-2 reader case; `python/scripts/gen_nesting_bound_vectors.py`), and `INDEX.md` notes.
- `P2`: `registry__unknown__storage_kind`.
- `P5`: `collection-search`, `segment-summary`, `string-index` and `source-index` (encoded records).
- `P7`: `read__minimal`, `read__torn-tail`, `read__damaged-and-healed`,
  `read__budget__sealed-example` (`python/scripts/gen_work_budget_vectors.py`, after the P8 wrap
  case), and the reader-version cases `idx-sealed.version-1-reader` and `read__older-registry`
  (removed where only the reader is old).
- `P8`: `p8-seal-kat` (the present bytes kept under a new name as a version 2 segment case),
  `p8-wrap-kat`, `p8-inner-count`, `p8-inner-count-and-digest`, `p8-inner-count-and-decode`,
  `p8-16.5-mutations`, `p8-input-precedence` (reader at `3`, outcome unchanged).
- Every case that records a reader of registry version `1` or `2`, in `P1`, `P2`, `P3`, `P5`, `P7`,
  `P8`, `P12`, `PF-bundle`, `PF-container`, `PF-dist`, `PF-files` and `PF-stream`: read at `3`
  with the result recomputed, or removed where it compares only a historical reader. Inputs whose
  segments declare version `1` or `2` stay.
- `P10/snapshot-publication` (all files, `discovery.json`, `locator.json`;
  `python/scripts/gen_snapshot_publication.py`), `P10/snapshot-budget/cases.json`,
  `P10/snapshot-query-evidence/invocations.json` and `cases.json` (key rename), `INDEX.md`;
  `P10/snapshot-native-layout` (`python/scripts/gen_native_snapshot_vectors.py`);
  `P10/snapshot-shards` (`python/scripts/gen_snapshot_shard_vectors.py`);
  `P10/snapshot-projection-fidelity`; `P10/snapshot-descriptors` and its `INDEX.md`
  (`python/scripts/gen_snapshot_descriptor_vectors.py`).
- `P11/negative.json`, `INDEX.md`, `manifest.json`.
- `P12/working-state-handoff` (`source.gts`, `successor.gts`, `pair.json`, `INDEX.md`).
- Every affected `SHA256SUMS` and `vectors/v2/SHA256SUMS`; `docs/v2/FIXTURES.md` FX-002, FX-109,
  FX-110 and the safe-extraction rule line.

Add:

- `P1`: two late closes (`python/scripts/gen_orphan_close_vectors.py`);
  `resync-misplaced-snapshot-locator-scanned`; kind `6` in a version 2 segment; kind `7` in a
  version 3 segment; a three-element `summary` content record; a well-formed misplaced snapshot
  locator; `content-value-zero-payload-damaged`; `filler-none-at-depth-limit`;
  `resync-mark-finding-version-two`; the forward depth refusal at the refused offset and one past it.
- `P2`: `registry__unknown__storage_kind_none`.
- `P3`: `bindings-unregistered-tag-before-count`, `labelling-size-pack-members`,
  `suppress-leaf-depth-1025`, `state-after-opaque-executable`, a version 1 segment holding a frame of
  type `sealed` (`unopened_sealed` `1`).
- `P4`: `occurrence-stored-reference`, `join-three-short-units`.
- `P5`: `proof-file-header-only-source`, `parity-digest-count-short`, one encoded case per selection
  record, a 3.9d case at the exact output limit and one byte below.
- `P6`: `sig-grammar-algorithm-before-key-id` (`python/scripts/gen_p6_read_results.py` for its read
  result).
- `P7`: a parity-repaired frame refused for depth (`R7` before `R9`); a sealed inner payload refused
  beside a later `R11` finding; duplicate `segment_keys` at the exact credit and one unit below; a
  sparse query with both credits `0`; a sparse read cancelled before its first range.
- `P10`: level 64 and level 65 roots (`gen_snapshot_descriptor_vectors.py`,
  `gen_snapshot_publication.py`); a kind 1 entry serving class 4 and a kind 2 entry at coverage 2;
  a root of variant `3` and a root of exactly 212 decoded bytes (`gen_snapshot_publication.py`).
- `P11`: `uncertified_suffix`, `ancestor`, a revocation that withdraws the head.
- `P12`: a release whose code asset frame follows the release commit.

Fixture sets with no working generator in the repository: the P1 resync, marks, lineage and
storage-rewrite cases; the P2 registry cases; the P7 section 7 read examples; the P8 section 13
known-answer cases and the cases built on them; the P5 selection cases; `P11/negative.json`;
`P10/snapshot-budget/cases.json` and `snapshot-publication/locator.json`;
`P10/snapshot-projection-fidelity` (its old generator writes to the proposal directory); and the P12
handoff pair. The handoff pair and the projection-fidelity sources gain a generator, and the others
are built from the text with the second computation that `vectors/v2/README.md` requires.

## Affected engines and implementation plan

A change that implements a correction links this proposal and changes the specification, its
translations and review entry where affected, the corpus and the engines it affects together.

- **Rust.** Count `unopened_sealed` in segments of every version (B-10); encode selection
  decisions as codes in the four records (C2-5); confirm the forward stream point of a depth refusal
  (C2-1); judge the framing test and the depth bound with no reader-version input; meet the
  regenerated P1 marks and P2 storage cases, which its frame checks already satisfy.
- **Python.** Remove the reader-version gate of the depth bound (B-1) and the version 1 framing
  basis (B-2); set the header default to version `3` and remove the version 2 state-release path
  (B-18); encode selection decisions (C2-5); adopt the P11 result record, labels and evidence
  outcomes (C4-18); accept descriptor catalog level 64 (C3-3); follow the evidence-case key rename
  (C3-1); its secure acceptance bytes stay.
- **TypeScript.** Replace the version 1 framing basis with registry version `3` (B-2); remove reader
  registry inputs below `3`; recheck the handoff test's registry byte.
- **Go, Kotlin, Smalltalk.** Not traced for these behaviors. Each runs the regenerated corpus and
  corrects every disagreement under the rules above; the Go and Smalltalk handoff tests are
  rechecked for the registry byte.
- **All engines.** Read every corpus case at registry version `3`; remove registry inputs below `3`
  under the deprecation policy where released.

## Security and privacy considerations

- The depth bound in every segment removes a path by which a segment's declared version re-enables
  unbounded parser state (B-1).
- The framing test by registry version `3` fails closed: a value no conforming writer can place
  starts a bounded scan, and no undamaged file of a conforming writer is scanned (B-2).
- `unopened_sealed` counts every unfolded frame of type `sealed`, so the visibility is never
  `complete` while a frame that names `sealed` is unopened (B-10).
- A late close writes no frame a later writer could chain to and never appends to a file longer than
  its verified read (C1-1).
- The refusal of a sealed inner payload stands at `R11`, after the cipher and commitment accept, so
  it is no decryption oracle (C2-2).
- One hash context table makes domain separation checkable in one place (C1-9).
- P1-124, P8-84 and P8-85 state what a reference or an index discloses to every reader of its
  segment; P8-83 keeps the compression channel closed for mixed secret data (C1-5, C2-9, C2-11).
- The QD-3 variant bound keeps every publication root within the pre-marker distance a reader
  enforces (C3-9); the revision 1 descriptor table keeps a descriptor from pruning on a claim its
  revision does not make (C3-6).
- PF-files-16 binds an extractor to every refusal condition of safe extraction (C3-8).
- The P11 result reports no secret and keeps torn, invalid, untrusted and refused outcomes distinct,
  and acceptance occurs only at `certified` (C4-18).

## Alternatives considered

- **Reword P2-26 to admit operation-local contexts outside the table.** Rejected: two lists of
  contexts leave domain separation unchecked in one place; one row costs one code.
- **Keep the version 1 basis of the framing test as a fixed computation.** Rejected: it keeps limits
  1(d) and 4(a), and damage that places a version 3 value in an older segment is never found.
- **Register the selection decisions and the certification result in P2.** Rejected: they are
  results of separate operations written in no file, which P2 section 1 places outside the registry.
- **Include the layout manifest pin in a binding.** Rejected: every cross-layout join of P10 7.2
  would be refused and the canonical-term rules would be dead text.
- **A late close of `offsets` and locator only.** Rejected: a locator needs a closing index, so a
  late close would give no `sparse` access, the purpose of the accepted orphan-close proposal.
- **Storage rewrites in segments of every version.** Rejected: a writer would produce new bytes of
  versions P2-15 forbids.
- **Count `unopened_sealed` only in segments of version 2 or above.** Rejected: it gives a frame of
  type `sealed` two rules and reports `complete` visibility over an unopened frame.
- **Make the classical component reasons observable.** Rejected: a new field for an order whose only
  use is diagnostics, while the composite result is already fixed.
- **A fifth outcome `inconclusive` in QSA-3.** Rejected: it carries no information beyond
  `unestablished` and gives two answers for one input.
- **Raise the QD-3 bound for a nine-byte variant.** Rejected: it admits roots no reader can
  interpret and moves three constants.
- **Number each step of the safe-extraction contract.** Rejected: the contract is claimed whole;
  one requirement binds it.
