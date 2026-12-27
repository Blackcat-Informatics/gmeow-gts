<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

<!-- raf:generated:catalogue -->
## Delivered

| Capability | Description | Gaps |
| --- | --- | --- |
| [c-abi-files](./c-abi-files.md) | Packs paths into files-profile GTS bytes, unpacks a clean archive into a directory and reports the differences between an archive and a directory, through the C ABI library. |  |
| [c-abi-formats](./c-abi-formats.md) | Converts GTS bytes to and from every format in the registry through the C ABI library, selecting a format by its identifier, media type or extension. |  |
| [c-abi-handles](./c-abi-handles.md) | Reports the C ABI version and the package version, and releases the buffers and error handles that the C ABI library returns. |  |
| [c-abi-introspection](./c-abi-introspection.md) | Writes the build metadata, the capabilities and the format registry of the C ABI library as JSON reports. |  |
| [c-abi-read-verify](./c-abi-read-verify.md) | Reads and verifies GTS bytes as JSON reports, and converts between GTS bytes and N-Quads text through the C ABI library. |  |
| [gts-command-line](./gts-command-line.md) | Selects a gts command by name, answers help and unknown commands in the language of the caller, and reports and repairs version 2 files with the info and repair commands. |  |
| [rust-import](./rust-import.md) | Imports N-Quads and TriG text into a GTS file with the Rust engine, and states the literal forms of the version 2 N-Quads import. |  |
| [v2-checkpoint-handoff](./v2-checkpoint-handoff.md) | Verifies a checkpoint and handoff between two working files from facts the caller admits, writing no working byte and invoking no guest. |  |
| [v2-composite-signature](./v2-composite-signature.md) | Verifies the composite signature of a version 2 frame by both of its halves, the classical half first. |  |
| [v2-conversion](./v2-conversion.md) | Converts a first-generation source to the canonical file of its image with a conversion proof, or stops with the reason and offset that the conversion contract records. |  |
| [v2-labelling](./v2-labelling.md) | Computes the canonical blank-node map, line sequence, digest and structural statistics under the L1 work schedule. |  |
| [v2-parity-recovery](./v2-parity-recovery.md) | Judges the parity frames of a version 2 file, resumes a read after damaged bytes at a parity frame, and offers the repaired copy that the accepted repairs write. |  |
| [v2-read-result-parity-findings](./v2-read-result-parity-findings.md) | Encodes the parity findings of a segment as the seven-field records of the read result, in the order the read-result contract fixes. |  |
| [v2-read-work-budget](./v2-read-work-budget.md) | Reads a version 2 file with every key input of the reader under the work budget, labels its folds, and encodes its read result. |  |
| [v2-sealed-frames](./v2-sealed-frames.md) | Derives the sealing keys of a segment, wraps and unwraps them to a recipient with X-Wing, seals and opens frames, and pads their plaintext. |  |
| [v2-source-index](./v2-source-index.md) | Admits the source index of a segment and compares each of its claims with the records that it covers, and reports each claim as verified, unverified or contradicted. |  |
| [v2-sparse-read](./v2-sparse-read.md) | Answers a query about one segment by reading only the ranges that its index places, each charged before it is read. |  |
| [v2-string-index](./v2-string-index.md) | Admits the string index frames of a segment against the units they name and decides a substring literal against a verified index without reading the target body. |  |
| [v2-summary](./v2-summary.md) | Admits the segment summary of a segment and compares its value-range and membership claims with the frames that it covers, and reports each claim as verified, unverified or contradicted. |  |
| [v2-wire-reader](./v2-wire-reader.md) | Reads the wire observations of a version 2 file: generation dispatch and the framing of its tails. |  |

## Implementing

| Capability | Description | Gaps |
| --- | --- | --- |
| [c-abi-v2-read](./c-abi-v2-read.md) | Reads whole-input version 2 bytes through the C ABI and returns a gts-capi-read-v2 report of each segment's opener, scan state, frames, head and framing failure, and the stop reason. |  |
| [rust-conformance-observer](./rust-conformance-observer.md) | Reads the shared v2 read work list through the C ABI library and writes one JSON observation per job, with the profile report of each read that asks for one. | bindings.code is empty; bindings.tests is empty |
| [v2-canonical-compaction](./v2-canonical-compaction.md) | Writes the canonical segment of a whole version 2 read: the value and blob regions, the canonical dictionary, rows, bindings, suppression entries, the index with its content digest, and the stored bytes. | bindings.examples is empty |
<!-- raf:generated:end -->
