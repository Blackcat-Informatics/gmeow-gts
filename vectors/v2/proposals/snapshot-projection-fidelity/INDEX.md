<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Snapshot projection fidelity vectors

The ten cases in `cases.json` accompany the proposed [fidelity rules](../../../../docs/proposals/GIP-snapshot-projection-fidelity.md). Resolve each input path relative to this directory. The read uses the recorded capacity, public access with empty sealing input and the named commit. Use the same labelling limits on each projected import.

| Entry | Status | Inputs and expected results |
|---|---|---|
| `snapshot/projection-fidelity` | derived from the text | The P3 projection cases supply annotations, suppression, VALUES, language case and nested terms. The public snapshot source supplies shared blanks. Each case records both bytewise variants, their loss counts and their import digests. Cases with `strict_visible` also check RDF admission. |

The Python reference reader `gts.v2.content.read_content` provided the file-fold digests. The projection values were calculated by applying P3 §10a to the selected rows and labelling the resulting quad and empty-graph lines under P3 §8. The strict outcomes follow from the input terms and RDF 1.2 term equality.

The two new single-segment files were encoded with the ordinary Python `SegmentWriter`. The three quads in `directed.bin` share subject `urn:s`, predicate `urn:p` and lexical form `x`. Their language and direction pairs are `(EN, ltr)`, `(en, ltr)` and `(en, rtl)`. The only row of `relative-empty.bin` declares an empty graph with IRI text `g`. Each segment ends with a commit. The bytes of `appended.bin` are those two files concatenated in that order. Its selected commit still names the first state. Its file-fold digest covers both segments.
