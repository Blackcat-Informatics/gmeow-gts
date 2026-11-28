---
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: CC-BY-4.0
type: Capability
id: cap:rust-import
title: "Rust RDF text import"
description: "Imports N-Quads and TriG text into a GTS file with the Rust engine, and states the literal forms of the version 2 N-Quads import."
state: delivered
bindings:
  code:
    - gmeow_gts::from_nquads::from_nquads
    - gmeow_gts::from_trig::from_trig
    - gmeow_gts::v2::from_nquads
    - gmeow_gts::v2::ImportError
  tests:
    - gmeow_gts::test_crate::from_nquads::literals_lang_and_datatype_roundtrip
    - gmeow_gts::test_crate::from_nquads::quoted_triple_adjacent_delimiters_roundtrip
    - gmeow_gts::test_crate::from_trig::parses_prefixes_graph_blocks_reifiers_and_literals
    - gmeow_gts::v2::import::tests::imported_literal_forms_share_a_value_and_charge_pack_frames
  examples: []
depends: []
---

# Rust RDF text import

## Purpose

A caller that holds RDF text needs a GTS file whose fold gives the same statements back. The Rust engine imports N-Quads(-star) and TriG text into a GTS file, and imports N-Quads into one committed version 2 segment. Each import refuses text whose terms it cannot represent with an error. The version 1 N-Quads reader is lenient about the end of a line, as stated below.

## Contract

**N-Quads statements.** `gmeow_gts::from_nquads::from_nquads` reads text line by line and skips blank lines and lines that start with `#`. Each remaining line holds three or four terms, a subject, a predicate, an object and an optional graph name; any other count is an error. A subject is an IRI, a blank node or a quoted triple, a predicate is an IRI, an object is an IRI, a blank node, a literal or a quoted triple, and a graph name is an IRI or a blank node. An IRI must be absolute and free of control characters, whitespace and the characters `<>"{}|\^` and backtick. The reader treats the first `.` that is not inside a term as the end of the line and ignores everything after it, and the final `.` is optional. An IRI with no scheme is an error. The function returns the bytes of a GTS file, and returns `NQuadsParseError` for text that is not valid.

**Literal forms.** A literal is a plain string, a string with a language tag, a string with a language tag and a base direction written `@tag--ltr` or `@tag--rtl`, or a string with a datatype written `^^<iri>`. An empty language tag, a base direction other than `ltr` and `rtl`, and an explicit `rdf:langString` or `rdf:dirLangString` datatype are errors. A language tag starts with one to eight ASCII letters and continues with non-empty alphanumeric subtags of at most eight characters, except that after a subtag `x`, or a primary tag `x`, a subtag may be any length. The string accepts the escapes `\\`, `\"`, `\b`, `\f`, `\n`, `\r`, `\t`, `\uXXXX` and `\UXXXXXXXX`; any other escape is an error. The import stores a plain literal without a datatype, and a fold of the result writes the language tag, the datatype and the blank node label that the input carried.
<!-- raf:tested-by gmeow_gts::test_crate::from_nquads::literals_lang_and_datatype_roundtrip -->

**Quoted triples and reifiers.** A quoted triple is written `<<( s p o )>>` and may nest. The whitespace before the closing `)>>` is optional, so a term may touch it. A statement whose predicate is `rdf:reifies`, whose subject is an IRI or blank node and whose object is a quoted triple becomes a reifier row, carrying the graph name when the line has one, and not a quad. A reifier is not functional: one reifier may name several triples and one triple may have several reifiers, and only a repeat of the same reifier, triple and graph collapses. A statement whose subject is a reifier identifier becomes an annotation row and not a quad.
<!-- raf:tested-by gmeow_gts::test_crate::from_nquads::quoted_triple_adjacent_delimiters_roundtrip -->

**TriG.** `gmeow_gts::from_trig::from_trig` reads TriG text, lowers it to N-Quads and passes the lines to `from_nquads`, so an N-Quads error reaches the caller as `TriGParseError` and the term rules above apply to the result. The reader accepts `@prefix` and `PREFIX` directives, `@base` and `BASE` directives that resolve relative IRIs, and `@version` and `VERSION` directives, which it skips. The prefix `rdf` is declared before the first directive. A prefixed name with an undeclared prefix is an error. A statement outside a block belongs to the default graph, and a statement inside `iri { ... }`, `_:label { ... }` or `GRAPH name { ... }` belongs to that graph. The reader accepts the predicate `a`, predicate lists, object lists, blank node property lists, collections and quoted triples written `<<( s p o )>>`. A statement whose subject is a reifying triple or a blank node property list may omit its predicate list, and the last statement in a graph block may omit its `.`. A relative IRI with no `@base` in effect is passed on unresolved and `from_nquads` rejects it as not absolute. A non-empty `[ ]` or `( )` inside a quoted triple is an error; the empty `[]` and `()` are allowed.
<!-- raf:tested-by gmeow_gts::test_crate::from_trig::parses_prefixes_graph_blocks_reifiers_and_literals -->

**TriG literals and reifiers.** A literal takes a language tag, which may carry a base direction, or a datatype written as an IRI or a prefixed name, in short or long single or double quotes. A bare number is an `xsd:integer`, an `xsd:decimal` when it has a fraction and an `xsd:double` when it has an exponent, and `true` and `false` are `xsd:boolean`; the lexical form is kept as written. A statement `r rdf:reifies <<( s p o )>>` gives a reifier row, and a statement about `r` gives an annotation row. The RDF 1.2 reifying form `<< s p o >>` or `<< s p o ~ r >>` stands for its reifier, the identifier after `~` or else a fresh blank node, and emits `r rdf:reifies <<( s p o )>>` in the current graph. The suffix `~ id` after an object names a reifier of that statement, and a `{| ... |}` block after an object states annotations on a reifier of it, a new blank node when none is named. Each such reifier gets its `rdf:reifies` statement in the graph of the statement.

**Version 2 import.** `gmeow_gts::v2::from_nquads` reads N-Quads as RDF 1.2 text and returns one committed version 2 segment, or an `ImportError`. It splits the text at carriage returns and line feeds, skips blank and comment lines, and accepts and ignores a `VERSION "text"` line. Each statement must end with `.`, and a `#` comment may follow it. The v2 reader differs from the first-generation term rules: it validates an IRI with `oxiri` and a language tag with `oxilangtag` instead of the checks above, and it accepts the string escape `\'` and the `\u` and `\U` escapes inside an IRI. A subject and a graph name are an IRI or a blank node, a predicate is an IRI, and only an object may be a quoted triple. It stores a plain literal with the datatype `xsd:string` and stores a statement with the predicate `rdf:reifies` as an ordinary quad. It writes the quads sorted by the arrival index of the graph, predicate, object and subject terms, not by their text, with exact repeats removed, at most 16384 rows to a frame, and its terms in arrival order, at most 4096 to a frame, splitting a frame whose payload exceeds the limit.

**Version 2 literal forms.** A literal is stored with one of four forms: a datatype, a language tag, a language tag with direction `ltr`, or a language tag with direction `rtl`. A non-empty lexical text whose inline record would exceed the payload limit of a frame, which is the smaller of the stored and decoded limits of the read capacity, is stored once as a value in a pack frame at the start of the segment, and each literal with that text refers to the value. One value serves every form of the same text, so a datatype literal and a language literal of one text share it. A reference to a value does not change the datatype, language or direction of the literal. The pack frame counts toward the item and decoded-byte limits of the import and adds nothing to the formed-byte count. A projection of the result gives back each input statement once. It does not keep line order, repeated statements, `VERSION` lines or comments, because the import sorts and deduplicates the quads and drops those lines.
<!-- raf:tested-by gmeow_gts::v2::import::tests::imported_literal_forms_share_a_value_and_charge_pack_frames -->

## Usage

Pass the whole text to `gmeow_gts::from_nquads::from_nquads` or `gmeow_gts::from_trig::from_trig` and keep the returned bytes as the GTS file. Pass N-Quads to `gmeow_gts::v2::from_nquads` for a version 2 segment, and match on `gmeow_gts::v2::ImportError` to tell bad text from a limit.

## Examples

The input `<https://ex/s> <https://ex/label> "Cat"@en .` gives a file whose fold prints the same line. The TriG text `ex:g { ex:s ex:n "42"^^xsd:integer . }` with `ex` and `xsd` declared gives the quad `<https://ex/s> <https://ex/n> "42"^^<http://www.w3.org/2001/XMLSchema#integer> <https://ex/g> .` in the graph `https://ex/g`.

## Constraints

- `from_nquads` and `from_trig` write a file of the first generation and carry no blobs, suppressions or opaque frames, which N-Quads cannot express.
- `from_nquads` refuses a literal subject, a non-IRI predicate and a literal graph name; the version 2 import refuses a quoted triple outside the object position.
- The version 2 import returns `ImportError::Capacity` when the text needs more items, decoded bytes, formed bytes, or content or payload bytes in one frame than the limits allow, or more than 256 MiB of distinct referenced literal text in total, and `ImportError::Syntax` for invalid text. `ImportError::Header` and `ImportError::Write` report a header or frame that cannot be written, and `ImportError::IncompleteTerm` and `ImportError::IndexOutOfRange` report a term that lacks a required component or whose index cannot be encoded.

## Explanation

Lowering TriG to N-Quads keeps one set of term and writer rules for both readers, so a statement means the same whichever text carried it. Storing an oversize literal once and referring to it keeps a large text that appears under several forms from being written once per form, and charging the pack frame to the limits keeps the import inside what a reader accepts.

## Verification

Four tests illustrate the contract. Two import N-Quads and read the fold back: one with language-tagged, datatyped and blank node statements, and one with quoted triples whose closing delimiter touches the last term. One imports TriG with prefixes, a graph block, a language and a datatype literal, a reifier and an annotation, and reads the quads back. One imports two one-mebibyte literals of one text in different forms with a tight frame limit, and checks one shared value, the projected lines and the item limit.

No bound test covers the TriG `~` suffix and `{| |}` block, the reifying form `<< s p o >>`, `@base`, collections, the quoted-triple errors, any error path, the line-end rules of the first-generation reader, the v2 syntax rules, or v2 sorting, deduplication, frame splitting and `VERSION` lines. The document states those from the code alone.

<!-- raf:generated:verification-matrix -->
| Item | Kind | Section |
| --- | --- | --- |
| `gmeow_gts::test_crate::from_nquads::literals_lang_and_datatype_roundtrip` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::from_nquads::quoted_triple_adjacent_delimiters_roundtrip` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::from_trig::parses_prefixes_graph_blocks_reifiers_and_literals` | test | [Contract](#contract) |
| `gmeow_gts::v2::import::tests::imported_literal_forms_share_a_value_and_charge_pack_frames` | test | [Contract](#contract) |
<!-- raf:generated:end -->
