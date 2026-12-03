// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! `nquads -> gts` inverse-of-fold tests.

use std::path::PathBuf;
use std::process::Command;

use gmeow_gts::from_nquads::from_nquads;
use gmeow_gts::model::{Term, TermKind, RDF_DIR_LANG_STRING};
use gmeow_gts::nquads::to_nquads;
use gmeow_gts::reader::read;
use gmeow_gts::v2::reader::{read_wire, Dispatch, ReadCapacity};
use gmeow_gts::writer::Writer;

const RDF_REIFIES: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#reifies";

fn vectors() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../vectors")
}

fn sorted_lines(text: &str) -> Vec<String> {
    let mut lines: Vec<String> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(str::to_string)
        .collect();
    lines.sort();
    lines
}

fn roundtrip(data: &[u8]) -> bool {
    let nq1 = to_nquads(&read(data, true, None));
    let imported = from_nquads(&nq1).expect("fold output parses");
    let nq2 = to_nquads(&read(&imported, true, None));
    sorted_lines(&nq1) == sorted_lines(&nq2)
}

#[test]
fn fold_roundtrips_through_from_nquads_for_graph_vectors() {
    for entry in std::fs::read_dir(vectors()).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|s| s.to_str()) != Some("gts") {
            continue;
        }
        let data = std::fs::read(&path).unwrap();
        let folded = read(&data, true, None);
        let nq = to_nquads(&folded);
        if nq.trim().is_empty() {
            continue;
        }
        assert!(roundtrip(&data), "round-trip failed for {}", path.display());
    }
}

#[test]
fn named_graph_reifier_and_annotation_roundtrip() {
    let mut w = Writer::new("dist");
    w.add_terms(&[
        Term {
            kind: TermKind::Iri,
            value: Some("https://ex/s".to_string()),
            datatype: None,
            lang: None,
            direction: None,
            reifier: None,
            triple: None,
        },
        Term {
            kind: TermKind::Iri,
            value: Some("https://ex/p".to_string()),
            datatype: None,
            lang: None,
            direction: None,
            reifier: None,
            triple: None,
        },
        Term {
            kind: TermKind::Iri,
            value: Some("https://ex/o".to_string()),
            datatype: None,
            lang: None,
            direction: None,
            reifier: None,
            triple: None,
        },
        Term {
            kind: TermKind::Iri,
            value: Some("https://ex/g".to_string()),
            datatype: None,
            lang: None,
            direction: None,
            reifier: None,
            triple: None,
        },
        Term {
            kind: TermKind::Iri,
            value: Some("https://ex/conf".to_string()),
            datatype: None,
            lang: None,
            direction: None,
            reifier: None,
            triple: None,
        },
        Term {
            kind: TermKind::Literal,
            value: Some("0.9".to_string()),
            datatype: None,
            lang: None,
            direction: None,
            reifier: None,
            triple: None,
        },
    ]);
    w.add_quads(&[(0, 1, 2, Some(3))]);
    w.add_reifies(&[(0, (0, 1, 2), None)]);
    w.add_annot(&[(0, 4, 5, None)]);
    assert!(roundtrip(&w.to_bytes()));
}

#[test]
fn literals_lang_and_datatype_roundtrip() {
    let xsd_int = "http://www.w3.org/2001/XMLSchema#integer";
    let nq = "<https://ex/s> <https://ex/label> \"Cat\"@en .\n\
         <https://ex/s> <https://ex/n> \"42\"^^<{xsd_int}> .\n\
         <https://ex/s> <https://ex/q> \"plain\" .\n\
         _:b0 <https://ex/p> <https://ex/s> .\n"
        .replace("{xsd_int}", xsd_int);
    let imported = from_nquads(&nq).expect("N-Quads parses");
    let graph = read(&imported, true, None);
    let plain = graph
        .terms
        .iter()
        .find(|term| term.kind == TermKind::Literal && term.value.as_deref() == Some("plain"))
        .expect("plain literal term");
    assert_eq!(plain.datatype, None, "a plain literal stores no datatype");
    assert_eq!(plain.lang, None);
    let out = to_nquads(&graph);
    assert_eq!(sorted_lines(&out), sorted_lines(&nq));
}

#[test]
fn directional_language_literals_roundtrip() {
    let nq = "<https://ex/s> <https://ex/label> \"Cat\"@en--ltr .\n";
    let imported = from_nquads(nq).expect("N-Quads parses");
    let graph = read(&imported, true, None);
    let literal = graph
        .terms
        .iter()
        .find(|term| term.kind == TermKind::Literal && term.value.as_deref() == Some("Cat"))
        .expect("directional literal term");
    assert_eq!(literal.lang.as_deref(), Some("en"));
    assert_eq!(literal.direction.as_deref(), Some("ltr"));
    assert_eq!(graph.datatype_iri(literal), RDF_DIR_LANG_STRING);

    let out = to_nquads(&graph);
    assert_eq!(sorted_lines(&out), sorted_lines(nq));
}

#[test]
fn compact_blank_node_and_language_tag_delimiters_roundtrip() {
    let nq = "<https://ex/s> <https://ex/p> _:b0.\n\
              <https://ex/s> <https://ex/label> \"Cat\"@en.\n";
    let expected = "<https://ex/s> <https://ex/p> _:b0 .\n\
                    <https://ex/s> <https://ex/label> \"Cat\"@en .\n";
    let imported = from_nquads(nq).expect("N-Quads parses");
    let out = to_nquads(&read(&imported, true, None));
    assert_eq!(sorted_lines(&out), sorted_lines(expected));
}

#[test]
fn quoted_triple_adjacent_delimiters_roundtrip() {
    let nq = "<https://ex/r1> <{RDF_REIFIES}> <<( _:b0 <https://ex/p> _:b1)>> .\n\
         <https://ex/r2> <{RDF_REIFIES}> <<( <https://ex/s> <https://ex/p> \"Cat\"@en)>> .\n"
        .replace("{RDF_REIFIES}", RDF_REIFIES);
    let expected = "<https://ex/r1> <{RDF_REIFIES}> <<( _:b0 <https://ex/p> _:b1 )>> .\n\
         <https://ex/r2> <{RDF_REIFIES}> <<( <https://ex/s> <https://ex/p> \"Cat\"@en )>> .\n"
        .replace("{RDF_REIFIES}", RDF_REIFIES);
    let imported = from_nquads(&nq).expect("N-Quads parses");
    let out = to_nquads(&read(&imported, true, None));
    assert_eq!(sorted_lines(&out), sorted_lines(&expected));
}

#[test]
fn writer_allows_multiple_reifiers_for_the_same_statement() {
    let mut writer = Writer::new("dist");
    writer.add_terms(&[
        Term {
            kind: TermKind::Iri,
            value: Some("https://ex/r1".to_string()),
            datatype: None,
            lang: None,
            direction: None,
            reifier: None,
            triple: None,
        },
        Term {
            kind: TermKind::Iri,
            value: Some("https://ex/r2".to_string()),
            datatype: None,
            lang: None,
            direction: None,
            reifier: None,
            triple: None,
        },
        Term {
            kind: TermKind::Iri,
            value: Some("https://ex/s".to_string()),
            datatype: None,
            lang: None,
            direction: None,
            reifier: None,
            triple: None,
        },
        Term {
            kind: TermKind::Iri,
            value: Some("https://ex/p".to_string()),
            datatype: None,
            lang: None,
            direction: None,
            reifier: None,
            triple: None,
        },
        Term {
            kind: TermKind::Iri,
            value: Some("https://ex/o".to_string()),
            datatype: None,
            lang: None,
            direction: None,
            reifier: None,
            triple: None,
        },
    ]);
    writer.add_quads(&[(2, 3, 4, None)]);
    writer.add_reifies(&[(0, (2, 3, 4), None), (1, (2, 3, 4), None)]);

    let graph = read(&writer.to_bytes(), true, None);
    assert_eq!(graph.reifiers.len(), 2);
    assert_eq!(graph.reifier(0), Some((2, 3, 4)));
    assert_eq!(graph.reifier(1), Some((2, 3, 4)));
    let out = to_nquads(&graph);
    assert!(out.contains("<https://ex/r1>"));
    assert!(out.contains("<https://ex/r2>"));
    assert_eq!(
        out.lines()
            .filter(|line| line.contains(RDF_REIFIES))
            .count(),
        2
    );
}

#[test]
fn nquads_import_preserves_multiple_reifiers_for_the_same_statement() {
    let nq =
        "<https://ex/r1> <{RDF_REIFIES}> <<( <https://ex/s> <https://ex/p> <https://ex/o> )>> .\n\
         <https://ex/r2> <{RDF_REIFIES}> <<( <https://ex/s> <https://ex/p> <https://ex/o> )>> .\n"
            .replace("{RDF_REIFIES}", RDF_REIFIES);
    let graph = read(&from_nquads(&nq).expect("N-Quads parses"), true, None);
    assert_eq!(graph.reifiers.len(), 2);
    assert_eq!(graph.reifiers[0].1, graph.reifiers[1].1);
    assert_eq!(sorted_lines(&to_nquads(&graph)), sorted_lines(&nq));
}

#[test]
fn reifier_rows_carry_their_graph_and_collapse_only_exact_repeats() {
    let first_triple = "<<( <https://ex/s> <https://ex/p> <https://ex/o> )>>";
    let second_predicate_triple = "<<( <https://ex/s> <https://ex/p2> <https://ex/o> )>>";
    let nested = "<<( <https://ex/s> <https://ex/p> <<( <https://ex/a> <https://ex/b> <https://ex/c> )>> )>>";
    let nq = "<https://ex/r1> <{RDF_REIFIES}> {first_triple} <https://ex/g> .\n\
         <https://ex/r1> <{RDF_REIFIES}> {first_triple} <https://ex/g> .\n\
         <https://ex/r1> <{RDF_REIFIES}> {second_predicate_triple} <https://ex/g> .\n\
         <https://ex/r1> <{RDF_REIFIES}> {first_triple} .\n\
         <https://ex/r3> <{RDF_REIFIES}> {nested} .\n"
        .replace("{RDF_REIFIES}", RDF_REIFIES)
        .replace("{first_triple}", first_triple)
        .replace("{second_predicate_triple}", second_predicate_triple)
        .replace("{nested}", nested);
    let graph = read(&from_nquads(&nq).expect("N-Quads parses"), true, None);
    assert_eq!(
        graph.reifiers.len(),
        4,
        "the exact repeat collapses; one reifier names two triples and a graph tells rows apart"
    );
    let named: Vec<_> = graph
        .reifiers
        .iter()
        .filter_map(|row| row.2)
        .map(|id| graph.terms[id].value.as_deref())
        .collect();
    assert_eq!(named, [Some("https://ex/g"), Some("https://ex/g")]);
    let nested_row = graph
        .reifiers
        .iter()
        .find(|row| graph.terms[row.0].value.as_deref() == Some("https://ex/r3"))
        .expect("nested reifier row");
    assert_eq!(graph.terms[nested_row.1 .2].kind, TermKind::Triple);
    let mut expected: Vec<String> = sorted_lines(&nq);
    expected.dedup();
    assert_eq!(sorted_lines(&to_nquads(&graph)), expected);
}

#[test]
fn reifier_and_annotation_statements_become_rows_and_not_quads() {
    let nq =
        "<https://ex/r> <{RDF_REIFIES}> <<( <https://ex/s> <https://ex/p> <https://ex/o> )>> .\n\
         _:r2 <{RDF_REIFIES}> <<( <https://ex/s> <https://ex/p> <https://ex/o> )>> .\n\
         <https://ex/r> <https://ex/conf> \"0.9\" .\n\
         _:r2 <https://ex/conf> \"0.1\" .\n\
         <<( <https://ex/s> <https://ex/p> <https://ex/o> )>> <https://ex/q> <https://ex/o2> .\n\
         <https://ex/s> <https://ex/p> <https://ex/o> _:g .\n"
            .replace("{RDF_REIFIES}", RDF_REIFIES);
    let graph = read(&from_nquads(&nq).expect("N-Quads parses"), true, None);
    assert_eq!(graph.reifiers.len(), 2);
    assert_eq!(graph.annotations.len(), 2);
    assert_eq!(
        graph.quads.len(),
        2,
        "only the quoted-triple subject statement and the blank-node-graph statement are quads"
    );
    assert_eq!(sorted_lines(&to_nquads(&graph)), sorted_lines(&nq));
}

#[test]
fn rejects_malformed_nquads() {
    let err =
        from_nquads("<https://ex/s> <https://ex/p> .\n").expect_err("only two terms is malformed");
    assert!(err.to_string().contains("expected 3 or 4 terms"));
    let err = from_nquads(
        "<https://ex/s> <https://ex/p> <https://ex/o> <https://ex/g> <https://ex/x> .\n",
    )
    .expect_err("five terms is malformed");
    assert!(err.to_string().contains("expected 3 or 4 terms"));
}

#[test]
fn rejects_empty_blank_node_label_and_language_tag() {
    let err = from_nquads("<https://ex/s> <https://ex/p> _: .\n")
        .expect_err("empty blank node labels are invalid");
    assert!(err.to_string().contains("blank node"));

    let err = from_nquads("<https://ex/s> <https://ex/p> \"Cat\"@ .\n")
        .expect_err("empty language tags are invalid");
    assert!(err.to_string().contains("language tag"));
}

#[test]
fn rejects_malformed_unicode_escape_without_panicking() {
    let err = from_nquads("<https://ex/s> <https://ex/p> \"\\u000é\" .\n")
        .expect_err("escape ends inside a multibyte UTF-8 scalar");
    assert!(err.to_string().contains("unicode escape"));
}

#[test]
fn parses_backspace_and_formfeed_escapes() {
    let imported = from_nquads(
        "<https://ex/s> <https://ex/p> \"\\b\\f\" .\n\
         <https://ex/s> <https://ex/q> \"\\\\ \\\" \\n \\r \\t \\u0041 \\U0001F600\" .\n",
    )
    .expect("N-Quads parses");
    let graph = read(&imported, true, None);
    let literals: Vec<_> = graph
        .terms
        .iter()
        .filter(|term| term.kind == TermKind::Literal)
        .filter_map(|term| term.value.as_deref())
        .collect();
    assert!(literals.contains(&"\u{0008}\u{000c}"));
    assert!(literals.contains(&"\\ \" \n \r \t A \u{1F600}"));
}

#[test]
fn rejects_unknown_literal_escape() {
    let err = from_nquads("<https://ex/s> <https://ex/p> \"\\x\" .\n")
        .expect_err("unknown escapes are invalid N-Quads");
    assert!(err.to_string().contains("unsupported escape"));
}

#[test]
fn rejects_invalid_rdf_term_positions() {
    let err = from_nquads("\"subject\" <https://ex/p> <https://ex/o> .\n")
        .expect_err("literal subjects are invalid");
    assert!(err.to_string().contains("invalid subject"));

    let err = from_nquads("<https://ex/s> \"predicate\" <https://ex/o> .\n")
        .expect_err("literal predicates are invalid");
    assert!(err.to_string().contains("predicate must be IRI"));

    let err = from_nquads("<https://ex/s> <https://ex/p> <https://ex/o> \"graph\" .\n")
        .expect_err("literal graph names are invalid");
    assert!(err.to_string().contains("invalid graph name"));
}

#[test]
fn rejects_forbidden_iri_characters() {
    for ch in ['{', '}', '|', '\\', '^', '`'] {
        let nq =
            "<https://ex/{ch}> <https://ex/p> <https://ex/o> .\n".replace("{ch}", &ch.to_string());
        let Err(err) = from_nquads(&nq) else {
            panic!("forbidden IRI character {ch:?} should be rejected");
        };
        assert!(
            err.to_string().contains("invalid character in IRI"),
            "unexpected error for {ch:?}: {err}"
        );
    }
}

#[test]
fn skips_comment_and_blank_lines_and_ends_a_statement_at_the_first_dot() {
    let nq = "# a comment\n\n\
              <https://ex/s> <https://ex/p> <https://ex/o>\n\
              <https://ex/s> <https://ex/q> \"a . b\" . ignored text\n\
              <https://ex/s> <https://ex/r> <https://ex/o> . # trailing comment\n";
    let expected = "<https://ex/s> <https://ex/p> <https://ex/o> .\n\
                    <https://ex/s> <https://ex/q> \"a . b\" .\n\
                    <https://ex/s> <https://ex/r> <https://ex/o> .\n";
    let imported = from_nquads(nq).expect("N-Quads parses");
    let graph = read(&imported, true, None);
    assert_eq!(graph.quads.len(), 3, "comments and blank lines add no row");
    assert_eq!(sorted_lines(&to_nquads(&graph)), sorted_lines(expected));
}

#[test]
fn rejects_iris_without_a_scheme_or_with_whitespace_or_quotes() {
    for iri in [
        "relative/path",
        "//host/path",
        "1http://ex",
        "https://ex/a b",
        "https://ex/a\"b",
    ] {
        let nq = "<https://ex/s> <https://ex/p> <{iri}> .\n".replace("{iri}", iri);
        assert!(from_nquads(&nq).is_err(), "IRI {iri:?} should be rejected");
    }
}

#[test]
fn import_writes_quads_only_without_blobs_suppressions_or_opaque_frames() {
    let nq = "<https://ex/s> <https://ex/p> <https://ex/o> <https://ex/g> .\n";
    let imported = from_nquads(nq).expect("N-Quads parses");
    let wire = read_wire(&imported, ReadCapacity::default());
    assert_eq!(wire.dispatch, Some(Dispatch::FirstGeneration));
    let graph = read(&imported, true, None);
    assert_eq!(graph.quads.len(), 1);
    assert_eq!(graph.blobs.len(), 0);
    assert_eq!(graph.suppressions.len(), 0);
    assert_eq!(graph.opaque.len(), 0);
}

#[test]
fn rejects_explicit_language_string_datatypes_and_unknown_base_directions() {
    for literal in [
        "\"Cat\"^^<http://www.w3.org/1999/02/22-rdf-syntax-ns#langString>",
        "\"Cat\"^^<http://www.w3.org/1999/02/22-rdf-syntax-ns#dirLangString>",
        "\"Cat\"@en--up",
    ] {
        let nq = format!("<https://ex/s> <https://ex/p> {literal} .\n");
        assert!(
            from_nquads(&nq).is_err(),
            "literal {literal} should be rejected"
        );
    }
}

fn tmpdir() -> PathBuf {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("gts-from-nq-test-{}-{n}", std::process::id()))
}

fn gts(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_gts"))
        .args(args)
        .output()
        .expect("gts binary runs")
}

#[test]
fn cli_from_nq_inverts_fold() {
    let tmp = tmpdir();
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let src = vectors().join("11-datatype-defaulting.gts");
    let folded_src = gts(&["fold", src.to_str().unwrap()]);
    assert!(
        folded_src.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&folded_src.stderr)
    );
    let nq = String::from_utf8(folded_src.stdout).unwrap();
    let nq_path = tmp.join("in.nq");
    std::fs::write(&nq_path, &nq).unwrap();
    let out_path = tmp.join("out.gts");

    let out = gts(&[
        "from-nq",
        nq_path.to_str().unwrap(),
        "-o",
        out_path.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let folded_out = gts(&["fold", out_path.to_str().unwrap()]);
    assert!(
        folded_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&folded_out.stderr)
    );
    let folded = String::from_utf8(folded_out.stdout).unwrap();
    assert_eq!(sorted_lines(&folded), sorted_lines(&nq));
}

#[test]
fn cli_from_nq_writes_stdout_when_no_out_path() {
    let tmp = tmpdir();
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let nq_path = tmp.join("in.nq");
    std::fs::write(&nq_path, "<https://ex/s> <https://ex/p> \"value\" .\n").unwrap();
    let out = gts(&["from-nq", nq_path.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let wire = read_wire(&out.stdout, ReadCapacity::default());
    assert_eq!(wire.dispatch, Some(Dispatch::SecondGeneration));
    let rdf = wire.whole_rdf_projection().unwrap();
    assert_eq!(
        sorted_lines(&rdf.to_nquads().unwrap()),
        vec!["<https://ex/s> <https://ex/p> \"value\" .".to_string()]
    );
}
