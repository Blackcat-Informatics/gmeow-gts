<!--
SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# `@blackcatinformatics/gmeow-gts` — TypeScript GTS Engine

The [GTS v2 specification](https://github.com/Blackcat-Informatics/gmeow-gts/blob/main/docs/GTS-SPEC.md) defines the current format.

## Installation

### As a command-line tool

```bash
npx @blackcatinformatics/gmeow-gts info example.gts
```

Or install globally:

```bash
npm install -g @blackcatinformatics/gmeow-gts
gts info example.gts
```

The installed binary is named `gts` for ergonomics, even though the package is
`@blackcatinformatics/gmeow-gts`.

### As a library

```bash
npm install @blackcatinformatics/gmeow-gts
```

Requires Node.js ≥ 22.16.0.

Use `readWire(bytes, capacity, heldKeys, readerVersion, options)` to check
ordinary v2 frame signatures in Node.js. Supply public verification keys in
`heldKeys` and the identifiers you trust in `options.trustedKeys`. Each frame
reports its signatures in wire order, with their verification status, half-open
range of covered ordinary positions and authentication decision. A valid
signature on a commit authenticates only when the commit also passes its prefix
checks and the signer is trusted.

Use `LabellingTerms` to intern RDF terms and `LabellingInput` to describe their
lines. Pass that input and a `LabellingMeter` to `labelBudgeted` to obtain the
canonical node map, sorted line encodings, digest, diagnostics and structural
statistics. The meter charges the labelling stage against a `WorkBudget`.
A failed debit throws `BudgetExhausted`. A caller cancellation throws
`ReadCancelled`. An optional third argument sets the hostile-mark walk limit.

Use `readWhole` or `readForward` with `data`, `capacity`, `input` and a
`WorkBudget` initialized with that capacity's credits. A failed debit or
cancellation returns `read_stopped`. An invalid sealing input returns
`sealing_input_refused` before the reader examines the file. Encode a
completed result with `encodeReadResult` or a stop with `encodeReadStopped`.

The result API reads every segment of a file, with damaged items, sealed frames
and the frame types of registry version 3. Forward reads return the final point
with both content digests absent and form no intermediate stream point.
A forward read checks the stream profile only and reports `profile_not_checked`
for any other. A whole read raises `RangeError` when `profiles` claims checks of
a profile that the engine does not implement.

---

## Format and conformance

`gts from-nq` writes a committed v2 RDF segment. `gts fold` reads supported v2 RDF
terms and emits N-Quads. `gts verify` checks v2 frame envelopes, identifiers, decoded
payload integrity, offsets and locator claims, and each commit's count and root.
It reports the ordinary frame counts of the committed prefix and uncommitted
tail for each segment, or indicates when there is no valid commit.

This verification covers wire and commit integrity. RDF and archive semantics,
index payload claims, parity claims and repair, cross-segment lineage, and
signature authentication require separate support. The command reports resync
openers as unsupported. The `--key` option is unavailable for v2 files.

A `V2SegmentWriter` writes a registry version 3 segment. For a structural
index, append the ordinary frames, call `commit()`, then
`appendStructuralIndex()` and `finishIndexed()`. Use `readWire` with reader
version `3n` to check the closing claims. An unavailable directory or member
comparison is `undefined`. The CLI verifier reads segments that declare
registry version 1 or 3.

`readWire` reads the registry version 3 `string_index` frame (P5 section 4.6) and the
`stored_reference` payload storage (P1 section 3.1a). Each segment reports its string
indexes with the verdict of their comparison against the named unit. Retain the read with
its bytes and inputs as a `StringIndexEvidence` and call `selectStringIndex` for the
substring probe of P7 section 3.9b. A read by range raises `RangeError` for a referenced payload.

Use `readAnswer` for sparse graph and unit queries. It returns the answer, the
ordered ranges read and their total charge. Unsupported typed terms and
suppression forms raise a `RangeError`. The API does not claim full P7 coverage.

`readWhole` runs the canonical check of P7 section 4.6 on each segment whose header claims the
canonical form. The storage level needs the reference encoder of P7 section 4.4, libzstd 1.5.7
at the compression level 12 and the window log 26 on x86-64. The package carries no encoder.
Build `reference/zstd_reference.c` against libzstd 1.5.7, set `GTS_ZSTD_REFERENCE` to the
program and pass `holdsReferenceEncoder: true` to hold it. A read without the encoder reports
the storage level `unchecked` with `encoder_not_held`; a read that claims the encoder without
the program is refused with a `RangeError`. The canonical construction does not yet form the
value region of a fold with typed values and raises a `RangeError` for it.

Use the [v2 reader requirements](https://github.com/Blackcat-Informatics/gmeow-gts/blob/main/docs/v2/P7.md) and the [v2 conformance corpus](https://github.com/Blackcat-Informatics/gmeow-gts/tree/main/vectors/v2) when implementing the current format.
