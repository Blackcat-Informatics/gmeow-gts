<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

<!-- raf:generated:catalogue -->
## Delivered

| Capability | Description | Gaps |
| --- | --- | --- |
| [gts-command-line](./gts-command-line.md) | Selects a gts command by name, answers help and unknown commands in the language of the caller, and reports and repairs version 2 files with the info and repair commands. |  |
| [rust-import](./rust-import.md) | Imports N-Quads and TriG text into a GTS file with the Rust engine, and states the literal forms of the version 2 N-Quads import. |  |
| [v2-checkpoint-handoff](./v2-checkpoint-handoff.md) | Verifies a checkpoint and handoff between two working files from facts the caller admits, writing no working byte and invoking no guest. |  |
| [v2-composite-signature](./v2-composite-signature.md) | Verifies the composite signature of a version 2 frame by both of its halves, the classical half first. |  |
| [v2-conversion](./v2-conversion.md) | Reads a first-generation source and stops at the first item that its conversion refuses, with the stop that the conversion contract records. |  |
| [v2-labelling](./v2-labelling.md) | Computes the canonical blank-node map, line sequence, digest and structural statistics under the L1 work schedule. |  |
| [v2-parity-recovery](./v2-parity-recovery.md) | Judges the parity frames of a version 2 file, resumes a read after damaged bytes at a parity frame, and offers the repaired copy that the accepted repairs write. |  |
| [v2-read-result-parity-findings](./v2-read-result-parity-findings.md) | Encodes the parity findings of a segment as the seven-field records of the read result, in the order the read-result contract fixes. |  |
| [v2-read-work-budget](./v2-read-work-budget.md) | Reads a version 2 file with every key input of the reader under the work budget, labels its folds, and encodes its read result. |  |
| [v2-sealed-frames](./v2-sealed-frames.md) | Derives the sealing keys of a segment, wraps and unwraps them to a recipient with X-Wing, seals and opens frames, and pads their plaintext. |  |
| [v2-sparse-read](./v2-sparse-read.md) | Answers a query about one segment by reading only the ranges that its index places, each charged before it is read. |  |
| [v2-string-index](./v2-string-index.md) | Admits the string index frames of a segment against the units they name and decides a substring literal against a verified index without reading the target body. |  |
| [v2-wire-reader](./v2-wire-reader.md) | Reads the wire observations of a version 2 file: generation dispatch and the framing of its tails. |  |
<!-- raf:generated:end -->
