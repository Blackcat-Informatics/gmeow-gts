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
    - gmeow_gts::test_crate::from_nquads::rejects_malformed_nquads
    - gmeow_gts::test_crate::from_nquads::rejects_invalid_rdf_term_positions
    - gmeow_gts::test_crate::from_nquads::rejects_forbidden_iri_characters
    - gmeow_gts::test_crate::from_nquads::rejects_iris_without_a_scheme_or_with_whitespace_or_quotes
    - gmeow_gts::test_crate::from_nquads::skips_comment_and_blank_lines_and_ends_a_statement_at_the_first_dot
    - gmeow_gts::test_crate::from_nquads::compact_blank_node_and_language_tag_delimiters_roundtrip
    - gmeow_gts::test_crate::from_nquads::literals_lang_and_datatype_roundtrip
    - gmeow_gts::v2::import::tests::singleton_storage_choice_matches_encoded_payload_at_the_limit
    - gmeow_gts::test_crate::from_nquads::directional_language_literals_roundtrip
    - gmeow_gts::test_crate::from_nquads::rejects_empty_blank_node_label_and_language_tag
    - gmeow_gts::test_crate::from_nquads::rejects_explicit_language_string_datatypes_and_unknown_base_directions
    - gmeow_gts::test_crate::from_nquads::rejects_unknown_literal_escape
    - gmeow_gts::test_crate::from_nquads::rejects_malformed_unicode_escape_without_panicking
    - gmeow_gts::test_crate::from_nquads::parses_backspace_and_formfeed_escapes
    - gmeow_gts::test_crate::from_nquads::quoted_triple_adjacent_delimiters_roundtrip
    - gmeow_gts::test_crate::from_nquads::named_graph_reifier_and_annotation_roundtrip
    - gmeow_gts::test_crate::from_nquads::nquads_import_preserves_multiple_reifiers_for_the_same_statement
    - gmeow_gts::test_crate::from_nquads::reifier_rows_carry_their_graph_and_collapse_only_exact_repeats
    - gmeow_gts::test_crate::from_nquads::reifier_and_annotation_statements_become_rows_and_not_quads
    - gmeow_gts::test_crate::from_trig::parses_prefixes_graph_blocks_reifiers_and_literals
    - gmeow_gts::test_crate::from_trig::parses_graph_keyword_and_a_predicate
    - gmeow_gts::test_crate::from_trig::parses_predicate_object_shorthand_and_lists
    - gmeow_gts::test_crate::from_trig::resolves_base_iri_relative_references
    - gmeow_gts::test_crate::from_trig::prefixed_names_stop_before_quoted_triple_close
    - gmeow_gts::test_crate::from_trig::rejects_malformed_or_unsupported_trig
    - gmeow_gts::test_crate::from_trig::rejects_forbidden_raw_iri_characters
    - gmeow_gts::test_crate::from_trig::pn_local_esc_keeps_escaped_delimiters_in_local_name
    - gmeow_gts::test_crate::from_trig::trig_import_writes_first_generation_quads_only
    - gmeow_gts::test_crate::from_trig::accepts_base_version_labelled_blocks_and_omitted_terminators
    - gmeow_gts::test_crate::from_trig::trig_preserves_directional_language_literals
    - gmeow_gts::test_crate::from_trig::lowers_numbers_booleans_quote_forms_reifying_triples_and_annotation_blocks
    - gmeow_gts::test_crate::v2_from_nquads::imports_rdf_projection_as_v2_quads_with_typed_terms
    - gmeow_gts::test_crate::v2_from_nquads::preserves_carriage_return_separated_statements_and_escaped_terms
    - gmeow_gts::test_crate::v2_from_nquads::orders_quads_by_term_arrival_index_and_drops_repeated_statements
    - gmeow_gts::test_crate::v2_from_nquads::splits_quad_rows_into_frames_of_at_most_16384
    - gmeow_gts::test_crate::v2_from_nquads::projects_a_language_literal_without_direction_back_to_its_statement
    - gmeow_gts::test_crate::v2_from_nquads::keeps_dictionary_ids_across_frames_and_resets_front_coding_at_restarts
    - gmeow_gts::v2::import::tests::imported_literal_forms_share_a_value_and_charge_pack_frames
    - gmeow_gts::test_crate::from_nquads::import_writes_quads_only_without_blobs_suppressions_or_opaque_frames
    - gmeow_gts::test_crate::v2_from_nquads::refuses_triple_subjects_outside_the_v2_position_rules
  examples:
    - gmeow_gts::from_nquads::from_nquads
depends: []
---

# Rust RDF text import

## Purpose

A caller that holds RDF text needs a GTS file whose fold gives the same statements back. The Rust engine imports N-Quads(-star) and TriG text into a GTS file, and imports N-Quads into one committed version 2 segment. Each import refuses text whose terms it cannot represent with an error. The first-generation N-Quads reader is lenient about the end of a line, as stated below.

## Contract

**N-Quads statements.** `gmeow_gts::from_nquads::from_nquads` reads text line by line and skips blank lines and lines that start with `#`. Each remaining line holds three or four terms, a subject, a predicate, an object and an optional graph name; any other count is an error. A subject is an IRI, a blank node or a quoted triple, a predicate is an IRI, an object is an IRI, a blank node, a literal or a quoted triple, and a graph name is an IRI or a blank node. An IRI must be absolute and free of control characters, whitespace and the characters `<>"{}|\^` and backtick. The reader treats the first `.` that is not inside a term as the end of the line and ignores everything after it, and the final `.` is optional. A blank node label or a language tag may touch the final `.`. An IRI with no scheme is an error. The function returns the bytes of a GTS file, and returns `NQuadsParseError` for text that is not valid.
<!-- raf:tested-by gmeow_gts::test_crate::from_nquads::rejects_malformed_nquads,gmeow_gts::test_crate::from_nquads::rejects_invalid_rdf_term_positions,gmeow_gts::test_crate::from_nquads::rejects_forbidden_iri_characters,gmeow_gts::test_crate::from_nquads::rejects_iris_without_a_scheme_or_with_whitespace_or_quotes,gmeow_gts::test_crate::from_nquads::skips_comment_and_blank_lines_and_ends_a_statement_at_the_first_dot,gmeow_gts::test_crate::from_nquads::compact_blank_node_and_language_tag_delimiters_roundtrip -->

**Literal forms.** A literal is a plain string, a string with a language tag, a string with a language tag and a base direction written `@tag--ltr` or `@tag--rtl`, or a string with a datatype written `^^<iri>`. An empty language tag, a base direction other than `ltr` and `rtl`, and an explicit `rdf:langString` or `rdf:dirLangString` datatype are errors. A language tag starts with one to eight ASCII letters and continues with non-empty alphanumeric subtags of at most eight characters, except that after a subtag `x`, or a primary tag `x`, a subtag may be any length. The string accepts the escapes `\\`, `\"`, `\b`, `\f`, `\n`, `\r`, `\t`, `\uXXXX` and `\UXXXXXXXX`; any other escape is an error. The import stores a plain literal without a datatype, and a fold of the result writes the language tag, the datatype and the blank node label that the input carried.
<!-- raf:tested-by gmeow_gts::test_crate::from_nquads::literals_lang_and_datatype_roundtrip,gmeow_gts::test_crate::from_nquads::directional_language_literals_roundtrip,gmeow_gts::test_crate::from_nquads::rejects_empty_blank_node_label_and_language_tag,gmeow_gts::test_crate::from_nquads::rejects_explicit_language_string_datatypes_and_unknown_base_directions,gmeow_gts::test_crate::from_nquads::rejects_unknown_literal_escape,gmeow_gts::test_crate::from_nquads::rejects_malformed_unicode_escape_without_panicking,gmeow_gts::test_crate::from_nquads::parses_backspace_and_formfeed_escapes -->

**Quoted triples and reifiers.** A quoted triple is written `<<( s p o )>>` and may nest. The whitespace before the closing `)>>` is optional, so a term may touch it. A statement whose predicate is `rdf:reifies`, whose subject is an IRI or blank node and whose object is a quoted triple becomes a reifier row, carrying the graph name when the line has one, and not a quad. A reifier is not functional: one reifier may name several triples and one triple may have several reifiers, and only a repeat of the same reifier, triple and graph collapses. A statement whose subject is a reifier identifier becomes an annotation row and not a quad.
<!-- raf:tested-by gmeow_gts::test_crate::from_nquads::quoted_triple_adjacent_delimiters_roundtrip,gmeow_gts::test_crate::from_nquads::named_graph_reifier_and_annotation_roundtrip,gmeow_gts::test_crate::from_nquads::nquads_import_preserves_multiple_reifiers_for_the_same_statement,gmeow_gts::test_crate::from_nquads::reifier_rows_carry_their_graph_and_collapse_only_exact_repeats,gmeow_gts::test_crate::from_nquads::reifier_and_annotation_statements_become_rows_and_not_quads -->

**TriG.** `gmeow_gts::from_trig::from_trig` reads TriG text, lowers it to N-Quads and passes the lines to `from_nquads`, so an N-Quads error reaches the caller as `TriGParseError` and the term rules above apply to the result. The reader accepts `@prefix` and `PREFIX` directives, `@base` and `BASE` directives that resolve relative IRIs by RFC 3986, removing dot segments, replacing only the query for a reference such as `?q`, dropping the fragment for the empty reference `<>` and replacing the path for an absolute-path reference, and `@version` and `VERSION` directives, which it skips. The prefix `rdf` is declared before the first directive. A prefixed name with an undeclared prefix is an error. A backslash in the local part of a prefixed name, as in `\(`, `\)`, `\,` and `\.`, keeps the escaped character in the name, so an escaped delimiter ends neither the name, the object list nor the statement. A statement outside a block belongs to the default graph, and a statement inside `iri { ... }`, `_:label { ... }` or `GRAPH name { ... }` belongs to that graph. The reader accepts the predicate `a`, predicate lists, object lists, blank node property lists, collections and quoted triples written `<<( s p o )>>`. A statement whose subject is a reifying triple or a blank node property list may omit its predicate list, and the last statement in a graph block may omit its `.`. A relative IRI with no `@base` in effect is passed on unresolved and `from_nquads` rejects it as not absolute. A non-empty `[ ]` or `( )` inside a quoted triple is an error; the empty `[]` and `()` are allowed.
<!-- raf:tested-by gmeow_gts::test_crate::from_trig::parses_prefixes_graph_blocks_reifiers_and_literals,gmeow_gts::test_crate::from_trig::parses_graph_keyword_and_a_predicate,gmeow_gts::test_crate::from_trig::parses_predicate_object_shorthand_and_lists,gmeow_gts::test_crate::from_trig::resolves_base_iri_relative_references,gmeow_gts::test_crate::from_trig::prefixed_names_stop_before_quoted_triple_close,gmeow_gts::test_crate::from_trig::rejects_malformed_or_unsupported_trig,gmeow_gts::test_crate::from_trig::rejects_forbidden_raw_iri_characters,gmeow_gts::test_crate::from_trig::pn_local_esc_keeps_escaped_delimiters_in_local_name,gmeow_gts::test_crate::from_trig::accepts_base_version_labelled_blocks_and_omitted_terminators -->

**TriG literals and reifiers.** A literal takes a language tag, which may carry a base direction, or a datatype written as an IRI or a prefixed name, in short or long single or double quotes. A bare number is an `xsd:integer`, an `xsd:decimal` when it has a fraction and an `xsd:double` when it has an exponent, and `true` and `false` are `xsd:boolean`; the lexical form is kept as written. A statement `r rdf:reifies <<( s p o )>>` gives a reifier row, and a statement about `r` gives an annotation row. The RDF 1.2 reifying form `<< s p o >>` or `<< s p o ~ r >>` stands for its reifier, the identifier after `~` or else a fresh blank node, and emits `r rdf:reifies <<( s p o )>>` in the current graph. The suffix `~ id` after an object names a reifier of that statement, and a `{| ... |}` block after an object states annotations on a reifier of it, a new blank node when none is named. Each such reifier gets its `rdf:reifies` statement in the graph of the statement.
<!-- raf:tested-by gmeow_gts::test_crate::from_trig::trig_preserves_directional_language_literals,gmeow_gts::test_crate::from_trig::parses_prefixes_graph_blocks_reifiers_and_literals,gmeow_gts::test_crate::from_trig::lowers_numbers_booleans_quote_forms_reifying_triples_and_annotation_blocks -->

**Version 2 import.** `gmeow_gts::v2::from_nquads` reads N-Quads as RDF 1.2 text and returns one committed version 2 segment, or an `ImportError`. It splits the text at carriage returns and line feeds, skips blank and comment lines, and accepts and ignores a `VERSION "text"` line. Each statement must end with `.`, and a `#` comment may follow it. The v2 reader differs from the first-generation term rules: it validates an IRI with `oxiri` and a language tag with `oxilangtag` instead of the checks above, and it accepts the string escape `\'` and the `\u` and `\U` escapes inside an IRI. A subject and a graph name are an IRI or a blank node, a predicate is an IRI, and only an object may be a quoted triple. It stores a plain literal with the datatype `xsd:string` and stores a statement with the predicate `rdf:reifies` as an ordinary quad. It writes the quads sorted by the arrival index of the graph, predicate, object and subject terms, not by their text, with exact repeats removed, at most 16384 rows to a frame, and its terms in arrival order, at most 4096 to a frame, splitting a frame whose payload exceeds the limit. The segment holds the pack frame when a value is stored, then the terms frames, the quads frames and a closing commit frame that records the number of ordinary frames it covers, and each frame is linked to the one before it. Equal terms share one id, including a literal that also stands inside a quoted triple, and quads are grouped by graph. A blank node label may hold non-ASCII characters and may touch the final `.`. Terms keep one numbering across frames, so a terms frame starts at the id after the last term of the frame before it. Within a run of IRI or literal terms, front coding of the text shares no prefix at every 64th term; a shared prefix is counted in bytes and may end inside a UTF-8 sequence. A frame keeps one table of language tags in which tags that differ only in case, such as `FR` and `fr`, are separate entries.
<!-- raf:tested-by gmeow_gts::test_crate::v2_from_nquads::imports_rdf_projection_as_v2_quads_with_typed_terms,gmeow_gts::test_crate::v2_from_nquads::preserves_carriage_return_separated_statements_and_escaped_terms,gmeow_gts::test_crate::v2_from_nquads::orders_quads_by_term_arrival_index_and_drops_repeated_statements,gmeow_gts::test_crate::v2_from_nquads::splits_quad_rows_into_frames_of_at_most_16384,gmeow_gts::test_crate::v2_from_nquads::keeps_dictionary_ids_across_frames_and_resets_front_coding_at_restarts,gmeow_gts::test_crate::v2_from_nquads::projects_a_language_literal_without_direction_back_to_its_statement -->

**Version 2 literal forms.** A literal is stored with one of four forms: a datatype, a language tag, a language tag with direction `ltr`, or a language tag with direction `rtl`. A non-empty lexical text whose inline record would exceed the payload limit of a frame, which is the smaller of the stored and decoded limits of the read capacity, is stored once as a value in a pack frame at the start of the segment, and each literal with that text refers to the value. One value serves every form of the same text, so a datatype literal and a language literal of one text share it. A reference to a value does not change the datatype, language or direction of the literal. The pack frame counts toward the item and decoded-byte limits of the import and adds nothing to the formed-byte count. A projection of the result gives back each input statement once. It does not keep line order, repeated statements, `VERSION` lines or comments, because the import sorts and deduplicates the quads and drops those lines.
<!-- raf:tested-by gmeow_gts::v2::import::tests::imported_literal_forms_share_a_value_and_charge_pack_frames,gmeow_gts::test_crate::v2_from_nquads::projects_a_language_literal_without_direction_back_to_its_statement -->

## Usage

Pass the whole text to `gmeow_gts::from_nquads::from_nquads`, whose rustdoc holds a runnable example that folds the result back to the input, or `gmeow_gts::from_trig::from_trig` and keep the returned bytes as the GTS file. Pass N-Quads to `gmeow_gts::v2::from_nquads` for a version 2 segment, and match on `gmeow_gts::v2::ImportError` to tell bad text from a limit.

## Examples

The input `<https://ex/s> <https://ex/label> "Cat"@en .` gives a file whose fold prints the same line. The TriG text `ex:g { ex:s ex:n "42"^^xsd:integer . }` with `ex` and `xsd` declared gives the quad `<https://ex/s> <https://ex/n> "42"^^<http://www.w3.org/2001/XMLSchema#integer> <https://ex/g> .` in the graph `https://ex/g`.

## Constraints

- `from_nquads` and `from_trig` write a file of the first generation and carry no blobs, suppressions or opaque frames, which N-Quads cannot express.
<!-- raf:tested-by gmeow_gts::test_crate::from_nquads::import_writes_quads_only_without_blobs_suppressions_or_opaque_frames,gmeow_gts::test_crate::from_trig::trig_import_writes_first_generation_quads_only -->
- `from_nquads` refuses a literal subject, a non-IRI predicate and a literal graph name; the version 2 import refuses a quoted triple outside the object position.
<!-- raf:tested-by gmeow_gts::test_crate::from_nquads::rejects_invalid_rdf_term_positions,gmeow_gts::test_crate::v2_from_nquads::refuses_triple_subjects_outside_the_v2_position_rules -->
- The version 2 import returns `ImportError::Capacity` when the text needs more items, decoded bytes, formed bytes, or content or payload bytes in one frame than the limits allow, or more than 256 MiB of distinct referenced literal text in total, and `ImportError::Syntax` for invalid text.
<!-- raf:tested-by gmeow_gts::v2::import::tests::imported_literal_forms_share_a_value_and_charge_pack_frames,gmeow_gts::test_crate::v2_from_nquads::preserves_carriage_return_separated_statements_and_escaped_terms -->

## Explanation

Lowering TriG to N-Quads keeps one set of term and writer rules for both readers, so a statement means the same whichever text carried it. `ImportError::IncompleteTerm` reports a term that lacks a required component or carries an inconsistent literal form and `ImportError::IndexOutOfRange` a term index that the signed delta encoding cannot hold; text input never produces either, so they are defensive. `ImportError::Header` and `ImportError::Write` carry the failure of the header writer and the frame writer, so a caller sees a write fault as itself and not as bad text. Storing an oversize literal once and referring to it keeps a large text that appears under several forms from being written once per form, and charging the pack frame to the limits keeps the import inside what a reader accepts.

## Verification

The tests bound above illustrate the contract. The first-generation tests import N-Quads and read the fold back, or read the error text. They cover language-tagged, directional, datatyped and blank node statements, quoted triples whose closing delimiter touches the last term, several reifiers of one statement, a quad in a named graph with a reifier and an annotation, reifier rows that keep their graph, one reifier naming two triples, a nested quoted triple and the collapse of an exact repeat, a plain literal stored without a datatype, comment and blank lines, a line that ends at its first `.`, and the refusals of a malformed line, a literal in the subject, predicate or graph position, an IRI that is relative, has a forbidden character, has whitespace or has a quote, an empty blank node label or language tag, an explicit language-string datatype, an unknown base direction and an unknown or malformed escape, and the acceptance of every listed escape, a quoted triple subject and a blank node graph name. Another test shows that reifier and annotation statements become rows and not quads, including for blank node reifiers. One test reads the import and finds the first generation with no blob, suppression or opaque frame, and a TriG test does the same.

The TriG tests cover prefixes and graph blocks, the `GRAPH` keyword and the predicate `a`, predicate and object lists, blank node property lists and collections, `@base` resolution, a prefixed name that touches the closing delimiter of a quoted triple, reifiers and annotations, directional literals, numbers and booleans, long and single quotes, the `~` suffix, the `{| |}` block with and without a named reifier, the reifying form `<< s p o >>`, reifiers inside a graph block that take the graph of their statement, backslash escapes in a prefixed name, `BASE`, `@version`, `VERSION`, a predeclared `rdf` prefix, a `^^<iri>` datatype, labelled graph blocks, omitted predicate lists and omitted final `.`, and the refusals of a missing statement end, a forbidden IRI character, an undeclared prefix, a relative IRI with no base and a non-empty list inside a quoted triple, with the empty forms accepted.

The version 2 tests cover typed terms and the plain literal datatype, `rdf:reifies` stored as a quad, case-distinct language tags, carriage return separators, the `VERSION` line, blank and comment-only lines, comments, the 4096-term first frame, a language literal without direction, the literal escape `\'` and the escape `\u` in an IRI, five refused inputs (a missing `.`, text after the `.`, an invalid percent escape, an invalid host and a one-letter language tag), and the refusal of a quoted triple outside the object position, of a literal subject, of a blank node predicate and of a literal graph name. They also cover the sort by graph, predicate, object and subject over every combination of two values, removal of repeats, the 16384-row frame limit, the 4096-term limit with ids that continue across frames and front coding that restarts every 64 terms, one shared value for one-mebibyte literals of two forms under a tight frame limit, the item limit and the decoded-byte limit.

No bound test covers the language-tag subtag rules, the IRI characters `<` and `>` and control characters, the splitting of a version 2 terms frame by payload size, the version 2 `oxiri` and `oxilangtag` rules beyond the five refused inputs, the payload limit being the smaller of the stored and decoded limits, an empty literal staying inline, the pack frame's charge to the decoded-byte limit and its zero formed-byte charge, the `Capacity` resources other than items and decoded bytes (formed bytes, content or payload bytes in one frame, and 256 MiB of referenced literal text), a blank node predicate refused by the first-generation reader, the first-generation refusal of `\'` and of an escape inside an IRI, the `\U` escape inside a version 2 IRI, the TriG literal `false`, a projection of an input with `VERSION` lines, comments or lines out of order, the result holding exactly one segment, and `ImportError::IncompleteTerm`, `ImportError::IndexOutOfRange`, `ImportError::Header` and `ImportError::Write`. The document states those from the code alone.

<!-- raf:generated:verification-matrix -->
| Item | Kind | Section |
| --- | --- | --- |
| `gmeow_gts::from_nquads::from_nquads` | doctest | [Contract](#contract), [Usage](#usage) |
| `gmeow_gts::test_crate::from_nquads::compact_blank_node_and_language_tag_delimiters_roundtrip` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::from_nquads::directional_language_literals_roundtrip` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::from_nquads::import_writes_quads_only_without_blobs_suppressions_or_opaque_frames` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::from_nquads::literals_lang_and_datatype_roundtrip` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::from_nquads::named_graph_reifier_and_annotation_roundtrip` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::from_nquads::nquads_import_preserves_multiple_reifiers_for_the_same_statement` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::from_nquads::parses_backspace_and_formfeed_escapes` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::from_nquads::quoted_triple_adjacent_delimiters_roundtrip` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::from_nquads::reifier_and_annotation_statements_become_rows_and_not_quads` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::from_nquads::reifier_rows_carry_their_graph_and_collapse_only_exact_repeats` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::from_nquads::rejects_empty_blank_node_label_and_language_tag` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::from_nquads::rejects_explicit_language_string_datatypes_and_unknown_base_directions` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::from_nquads::rejects_forbidden_iri_characters` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::from_nquads::rejects_invalid_rdf_term_positions` | test | [Contract](#contract), [Constraints](#constraints) |
| `gmeow_gts::test_crate::from_nquads::rejects_iris_without_a_scheme_or_with_whitespace_or_quotes` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::from_nquads::rejects_malformed_nquads` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::from_nquads::rejects_malformed_unicode_escape_without_panicking` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::from_nquads::rejects_unknown_literal_escape` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::from_nquads::skips_comment_and_blank_lines_and_ends_a_statement_at_the_first_dot` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::from_trig::accepts_base_version_labelled_blocks_and_omitted_terminators` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::from_trig::lowers_numbers_booleans_quote_forms_reifying_triples_and_annotation_blocks` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::from_trig::parses_graph_keyword_and_a_predicate` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::from_trig::parses_predicate_object_shorthand_and_lists` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::from_trig::parses_prefixes_graph_blocks_reifiers_and_literals` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::from_trig::pn_local_esc_keeps_escaped_delimiters_in_local_name` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::from_trig::prefixed_names_stop_before_quoted_triple_close` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::from_trig::rejects_forbidden_raw_iri_characters` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::from_trig::rejects_malformed_or_unsupported_trig` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::from_trig::resolves_base_iri_relative_references` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::from_trig::trig_import_writes_first_generation_quads_only` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::from_trig::trig_preserves_directional_language_literals` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_from_nquads::imports_rdf_projection_as_v2_quads_with_typed_terms` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_from_nquads::keeps_dictionary_ids_across_frames_and_resets_front_coding_at_restarts` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_from_nquads::orders_quads_by_term_arrival_index_and_drops_repeated_statements` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_from_nquads::preserves_carriage_return_separated_statements_and_escaped_terms` | test | [Contract](#contract), [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_from_nquads::projects_a_language_literal_without_direction_back_to_its_statement` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::v2_from_nquads::refuses_triple_subjects_outside_the_v2_position_rules` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::v2_from_nquads::splits_quad_rows_into_frames_of_at_most_16384` | test | [Contract](#contract) |
| `gmeow_gts::v2::import::tests::imported_literal_forms_share_a_value_and_charge_pack_frames` | test | [Contract](#contract), [Constraints](#constraints) |
| `gmeow_gts::v2::import::tests::singleton_storage_choice_matches_encoded_payload_at_the_limit` | test | [Verification](#verification) |
<!-- raf:generated:end -->
