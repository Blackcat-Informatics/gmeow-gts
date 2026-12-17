<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# GTS Kotlin/JVM Engine

The [GTS v2 specification](https://github.com/Blackcat-Informatics/gmeow-gts/blob/main/docs/GTS-SPEC.md) defines the current format.

## Build and test

Run `gradle test` from the `kotlin/` directory with JDK 21 and Gradle. On x86-64 the profile corpus task uses the P7 reference encoder, libzstd 1.5.7. Production keeps its own Zstandard dependency. Extract the external inputs and set `GTS_V2_ABSENT_INPUTS` to the directory containing their `vectors/v2/` tree. The profile test checks each external input against the published digest. [External corpus inputs](../vectors/v2/ABSENT.md)

## Format and conformance

The `gts info` command detects GTS v2 from the first complete item and reports the
observed item boundaries. Its v2 report checks opener and frame grammar,
frame links, stored checks, decoded payload integrity for plain and Zstd
storage, and offsets and locator claims.

The `gts verify` command also checks commit counts and roots for registry
version 1 and reports each segment's committed prefix and uncommitted tail.
Index payload claims, signature verification, and resync recovery require
separate v2 support.

`gts fold` projects whole RDF rows from v2 dictionaries, including nested
triple terms, inline typed values, and lexical and octet forms backed by
verified values. It validates the
N-Quads terms before writing output. Empty graph names are kept in the
projection without a corresponding N-Quads statement.

`gts from-nq` imports RDF N-Quads into a committed v2 segment. It uses
value packs for large lexical forms.

In `ca.blackcatinformatics.gts.v2.read`, `readResult` takes the file bytes, a `ContentCapacity`, a `ReadDeclaration` and optional runtime inputs. The declaration defaults to registry version 2. Select version 3 to check structural indexes, `string_index` frames and same-segment `stored_reference` payloads on whole and forward reads. The other version 3 frame types (summary, state page and executable) throw `UnsupportedOperationException`. `selectStringIndex` probes a literal against a verified string index of a `ContentRead` produced from the same bytes, capacity and inputs (P7 section 3.9b). Its `profiles` field holds ascending pairs of profile code and last check. Codes 1 through 6 implement distribution, evidence, streaming, nested files, filesystem archives and container archives. A completed result carries the encoded P7 record and the ordered PF-bundle `nestedResults`. A budget refusal or cancellation returns its encoded `read_stopped`.

Use `convert` in the same package with a repeatable source of first-generation bytes and a `ConversionCapacity`. The source fold, compaction and independent candidate read share the labelling credit. A successful `Converted` carries the v2 bytes and detached P9 proof. `ConversionRefused` and `ConversionCancelled` return no bytes or proof. `ConversionStop` reports a conversion reason and source offset.

Use `V2SegmentWriter` to write header-led segments with plain frames and
generate commits. Every segment opens at registry version 3; call `structuralIndex()` to append a closing index derived from the ordinary frames. A snapshot from `toBytes()` is a prefix until that call. A canonical segment closes with the full index, not `structuralIndex()`. The caller supplies the encoded payload and values for
the frame type. Use `head` when starting a subsequent segment with lineage.

Use the [v2 reader requirements](https://github.com/Blackcat-Informatics/gmeow-gts/blob/main/docs/v2/P7.md) and the [v2 conformance corpus](https://github.com/Blackcat-Informatics/gmeow-gts/tree/main/vectors/v2) when implementing the current format.
