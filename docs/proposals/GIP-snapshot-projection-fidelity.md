<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# GIP — Snapshot projection fidelity

**Decision status** — proposed. This companion to the [queryable snapshot proposal](GIP-queryable-snapshots.md) defines the public source and consumer views. It uses the existing P3 fold, import and projection. A manifest, block identity or P2 assignment requires no change.

## Source and projected identities

The source of a view is the state selected under P3 §7.2, for the audience that can establish that state. A public consumer uses empty sealing input. A consumer seeking a richer result obtains the selected source under this same admission rule. A snapshot pin permits access to its projected rows. Erased distinctions require access to the source.

| View | Content and equality | Evidence returned with the view |
| --- | --- | --- |
| Selected source fold | The five components of P3 §5.1, including annotation counts, typed VALUES, bindings, the suppression set and the blob set. Compare the components up to a consistent blank-node renaming. | Source hash algorithm, effective identifier of the naming commit and audience. P3 §7.2 leaves a state unlabelled. A separately reported P3 file-fold digest describes the file's fold at the recorded extent and coverage. Appending another segment can change it while preserving the selected state. |
| Snapshot projection | The pair `(Q, G0)` from P3 §10a.1 for the selected `visible` or `whole` variant. Compare terms bytewise, including language texts and direction, and blank nodes up to consistent renaming across all graphs and nested terms. | Source selector, law, variant, audience and the P3 content digest of `IMPORT(Q, G0)`. Compute blank labels on this import. The snapshot identity additionally binds its physical layout. |
| RDF 1.2 dataset | The admitted projection under RDF 1.2 dataset equality. Language tags compare ASCII case-insensitively, directions remain distinct, repeated equivalent quads coalesce, and explicitly empty named graphs remain present. | The input projection binding and the outcome of conversion below. The input digest still identifies the bytewise GTS projection. |

A fold view retains every logical component for its selected state. It makes no claim about order of suppression events, transport encodings, or the availability of externally declared bytes. A caller needing event history reads the selected run through its commit. Baseline snapshots carry explicit statements only. An entailment materialization needs a separately named law and revision, rule or ontology identity, premises bound to a source and audience, and an output identity over its own resulting set. Readers MUST report an unsupported view when they lack that law. They MUST NOT present explicit rows as an exact answer for a requested entailment or reconstruct source distinctions from a projected row.

## Source loss record

A publisher or local certifier producing a loss record MUST compute it from the selected fold. It counts the following distinct source objects. A range reader with only a projected object reports this record as unavailable unless supplied with separately verified source evidence. Unknown counts must stay unknown. A public loss record MUST use only the admitted public state.

- Count the folded lines hidden by the selected variant. This count is zero for `whole`. Neither variant preserves the hidden flag in the projected quad. A graph whose only carrier is suppressed disappears from `visible`. Only a selected `empty_graph` line contributes a name to `G0`.
- Count selected reifier lines and annotation lines separately. Sum the counts on the selected annotation lines. Each line contributes one candidate quad. Count the candidate quads coalesced by set equality. The object of a reifier binding remains a triple term, even when nested. The conversion adds no assertion of that triple.
- Count the source VALUES pairs, bindings, suppression entries and distinct folded blob entries. These components are available through the named source fold. Source dictionary IDs, original blank labels and encoding choices are outside projected equality.

The counts describe the conversion. They are insufficient to invert it. For example, two states can differ in one annotation count and have equal projected datasets and different source selectors. If separate complete files contain just those respective states, their file-fold digests distinguish the counts.

## Strict RDF conversion

A complete conversion checks every used term, including components of quoted triples, datatype IRIs and names occurring only in `G0`. Unreferenced dictionary entries are outside the dataset. Validate absolute IRIs, language tags and reserved datatypes as required by P3 §10a.3. An ill-typed lexical form or an unknown datatype with a legal datatype IRI remains admissible. A rejected conversion returns a typed reason and the offending term reference and publishes no complete RDF dataset.

The deterministic strict conversion chooses ASCII lowercase for each well-formed language tag. Report each changed source term, its original language and normalized language. Substitute through nested terms, retain direction, and return the number of quads merged by this change. A consumer requiring byte-exact spellings uses the original projection. An exporter of quads alone MUST identify its scope when `G0` is nonempty.

## Conformance and implementation

The [fidelity cases](../../vectors/v2/proposals/snapshot-projection-fidelity/cases.json) use committed GTS inputs. Each case names the selected commit and records a separate file-fold digest and projected dataset digest. The historical case appends a second segment and selects the original commit. The shared-blank and nested-term cases also use the existing snapshot and P3 inputs. An implementation records the selected view with its outcome. Cross-engine verification checks the labelled import of the named state against the dataset digest. Compare the file-fold digest only with a whole read covering the recorded file's complete content. The strict conversion cases additionally check normalization, refusal and named graph inventory. Rebuilding an import uses the caller's P3 labelling capacity. A refusal produces no certified digest.

This proposal adds consumer rules and proposal cases. It leaves encoded snapshots, existing corpus expectations and package interfaces compatible. It changes neither the GTS wire grammar nor the P6 signature preimage. Promotion follows adoption of the corresponding snapshot claim. A second richer snapshot codec would duplicate the existing state fold and require independent proof that it preserves all five components.
