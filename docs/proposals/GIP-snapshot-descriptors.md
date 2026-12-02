<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Scoped snapshot descriptors and optional index descriptors

Decision status is `proposed`. A descriptor is an optional metadata body that may accelerate a query, bound a count, or
describe a snapshot for discovery. A descriptor never changes a core scan. It supplies an exact answer only through the
verification rules below. Its tokenizers and key orders follow the [Rete specification](https://github.com/caviri/rete/blob/46ab34edb346e7cf3f120d4a72cc2278b0557e6e/docs/SPEC.md)
where a kind names one, and they are restated here so that no reader needs that document.

The requirements take the label `QM-n`. On adoption they move into the part that holds snapshot metadata, with its own labels.

## 1. Terms

- A **core scan** is a pattern scan over families 0 to 5 of the native layout (`GIP-queryable-snapshots-native.md`, section 1).
- A **binding** is the tuple of the existing grammar: source state, variant (`1` visible, `2` whole, per P3 section 10a),
  audience, projected dataset digest and layout manifest pin. Two states that share a manifest pin are distinct bindings.
- A **descriptor** is a role-2 located body with a kind, a revision, a requirement, a coverage law and a served query class set.
- A **verified** descriptor is one whose payload the reader has checked against the descriptor's payload pin and whose
  coverage law the reader has checked against the source projection, or one that a scoped attestation covers (QM-4).

## 2. Carriage and grammar

**QM-8.** The catalog of a publication holds an optional entry keyed by the complete binding. The entry locates each descriptor
of that binding as a role-2 located body. A reader consults the catalog entry only for a query that a descriptor can serve. A
core-only query performs zero metadata reads, and the bounded default close of the publication is unchanged.

**QM-9.** A descriptor's fields are drawn from closed, versioned P10 code tables. The tables are: kind (`1` label and prefix,
`2` full-text, `3` planner statistics, `4` graph summary, `5` registered additional family), requirement (`1` required,
`2` advisory), coverage (`1` certified exclusion, `2` candidate only, `3` estimate only, `4` certified count bound), and served
query class (`1` pattern scan, `2` label lookup, `3` text search, `4` count, `5` graph summary, `6` existence). A table value that
a reader does not implement is unsupported under QM-3, and it is never malformed. A value that is not a non-negative integer, or
an array of the wrong length or shape, is malformed. P2 assigns no value of these tables, because none of them is consumed by the
frame, item or finding boundary.

**QM-9a (grammar).** The catalog entry and the descriptor payloads have the following grammar. Every array is definite-length.

```text
catalog body  = [4, binding, entries]                       ; role-2 body tag 4
binding       = [state: bytes32, variant: uint, audience: uint, dataset: bytes32, manifest: bytes32]
entries       = list(entry)                                   ; strictly ascending by (kind, revision)
entry         = [kind: uint, revision: uint, requirement: uint, coverage: uint, serves: list(uint), located]
located       = [payload_digest: bytes32, backward_distance: uint, encoded_length: uint, decoded_length: uint]
label payload = [1, 1, entries]                             ; kind 1, revision 1
  entries     = list([key: text, subject: uint, label: text]) ; sorted by (key, subject), one entry per (subject, key)
postings      = [2, 1, scope, postings]                     ; kind 2, revision 1
  scope       = []                                          ; only the default scope is defined in revision 1
  postings    = list([token: text, subjects: list(uint)])   ; tokens ascending; subjects ascending and distinct
```

A located reference addresses its payload by backward distance from the start of the catalog frame. The reader checks that the
distance is positive, that the encoded length fits before the catalog, and that the decoded length and payload digest match the
frame that the distance addresses. The catalog frame is a role-2 frame whose predecessor chain is the publication's own.

**QM-10.** A descriptor body is bounded: each nested located reference names a payload pin and the reference depth is at most
two. A reader admits the encoded and decoded length of every body before it fetches or allocates for it.

**QM-11.** An in-source card cannot contain the state that commits it or a later manifest pin, because the card is inside the
content hash. A release publication or a verified association outside the snapshot binds the card to its binding.

## 3. Acceptance

**QM-2.** A binding is checked field by field against the snapshot. A difference in any field is a true mismatch: the descriptor
is rejected with the finding `binding` and is never used. A descriptor whose kind, revision or code the reader does not know is
not a mismatch. It is an unsupported requirement, and it has the finding `unsupported`.

**QM-3.** An unsupported advisory descriptor is ignored with its finding. An unsupported required descriptor makes the result
`unsupported` only for the query classes it serves. The core scans of other classes remain available.

**QM-6.** A descriptor whose payload pin fails, or whose payload does not parse, is not used. It has the finding `payload`. The
result is the core result, and a required descriptor that serves the class makes the result `unsupported`.

**QM-7.** A descriptor that a release card or discovery supplies is advisory input. It is accepted only after QM-2 and QM-6. A
card for another binding contributes nothing, with the finding `binding`.

## 4. Coverage and exclusion

**QM-4.** A delegated certification of a descriptor, where one is used, names the descriptor's payload digest and its binding;
it covers only that payload and that binding. Certified exclusion removes a row, or proves an absence, only when the reader has verified the coverage and refinement
law of the descriptor independently, or holds an expressly granted scoped attestation that covers the law, the source, the
variant, the audience, the manifest and the kind and revision. An authentic signature on the descriptor is not sufficient. A
descriptor whose exclusion is not verified or attested is treated as a candidate-only descriptor, with the finding `unverified`.

**QM-4a.** Candidate-only candidates, and estimates of a coverage-3 descriptor, are verified against the core scan before they
contribute a row. They never remove a row that the core scan returns. A planner estimate never excludes.

**QM-5.** A certified count bound is reported as a lower bound and an upper bound beside the verified lower bound. A count
from a descriptor alone is never `exact`.

**QM-C2.** When the core scan is incomplete, a verified deciding descriptor still decides. A verified positive witness yields
`exact` for an existence query, even when the underlying scans are incomplete. A verified exclusion that covers the whole of
the queried extent yields `exact` absence. Any other incomplete query remains `incomplete`.

**QM-C1.** For every query and every set of verified descriptors, the result with those descriptors and the result with all
disabled are equal whenever both are `exact`.

## 5. Kinds: normalization, revision and refinement

Each kind's normalization is part of its payload revision. A reader implements a revision exactly or treats it as unsupported.

- **Kind 1, label and prefix (revision 1).** Unicode behaviour uses the Unicode 17.0.0 character database,
  whose White_Space, Alphabetic, General_Category N, Cased, Case_Ignorable, full lowercase, canonical combining class, canonical decomposition and Full_Composition_Exclusion data are extracted in the
  [UCD table](../../vectors/v2/proposals/snapshot-descriptors/ucd-17.0.0.json) (SHA-256 `28b84e27f408ea9335f9f61b16c73ca7231e619d5380cae2151c8d76260da7da`). The label is the
  lexical value of a labelling literal with escapes resolved. Each run of White_Space is replaced by one U+0020 and the
  value is trimmed. The collapsed value is normalized to Unicode Normalization Form C of UCD 17.0.0 once, and then cut to at most 512
  UTF-8 bytes at a scalar-value boundary. The cut is not normalized again, so the stored label is a prefix of its NFC
  form. The key is the Unicode NFC of the full lowercase mapping of the label, which applies Final_Sigma by its
  context and is locale independent; it is not a case fold. The payload holds one entry per (subject, key), keeping the
  smallest label, sorted by (key, subject). Refinement is the prefix range of the key order. The exclusion law is that
  every labelled subject of the scope has an entry.
- **Kind 2, full-text postings (revision 1).** The lexical value of a literal is split on the scalar values that are
  not Alphabetic or General_Category N in Unicode 17.0.0. Each run is lowercased by the full mapping of kind 1, and runs
  of fewer than two scalar values are dropped. A posting is the sorted distinct subject set of a token. The payload
  carries a scope block. A reader that does not know the scope block's version treats the index as covering nothing,
  and it never prunes a query with it.
- **Kind 3, planner statistics (revision 1).** Estimate only. It orders plans and never excludes a row or answers a query.
- **Kind 4, progressive graph summary (revision 1).** Count bounds per named graph and per predicate, with the bound's coverage
  law. A bound is reported under QM-5.
- **Kind 5, registered additional family.** A family is defined by its own revision of this part. No family is defined here.

## 6. Vectors

`vectors/v2/proposals/snapshot-descriptors/cases.json` holds logical cases. Each case gives a binding, descriptors with their
verification and attestation inputs, a card if any, the core scan result, the query, and the expected outcome, value, rows, used
descriptors, findings and bounds. `python/tests/test_snapshot_descriptors.py` evaluates each case against these requirements.
Physical byte vectors and cost qualification against the Rete features are not part of this revision.
