// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! `trig -> gts` inverse-of-fold tests.

use std::path::PathBuf;
use std::process::Command;

use gmeow_gts::from_trig::from_trig;
use gmeow_gts::model::{Term, TermKind};
use gmeow_gts::nquads::to_nquads;
use gmeow_gts::reader::read;
use gmeow_gts::trig::to_trig;
use gmeow_gts::v2::reader::{read_wire, Dispatch, ReadCapacity};
use gmeow_gts::writer::Writer;

const RDF_REIFIES: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#reifies";

fn vectors() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../vectors")
}

fn sorted_lines(text: &str) -> Vec<String> {
    let mut lines: Vec<String> = text
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.trim_start().starts_with("@prefix"))
        .map(str::to_string)
        .collect();
    lines.sort();
    lines
}

fn trig_roundtrip_nquads(data: &[u8]) -> bool {
    let folded = read(data, true, None);
    let nq1 = to_nquads(&folded);
    let trig = to_trig(&folded);
    let imported = from_trig(&trig).expect("TriG output parses");
    let nq2 = to_nquads(&read(&imported, true, None));
    sorted_lines(&nq1) == sorted_lines(&nq2)
}

#[test]
fn fold_roundtrips_through_trig_for_graph_vectors() {
    for entry in std::fs::read_dir(vectors()).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|s| s.to_str()) != Some("gts") {
            continue;
        }
        let data = std::fs::read(&path).unwrap();
        let folded = read(&data, true, None);
        if to_trig(&folded).trim().is_empty() {
            continue;
        }
        assert!(
            trig_roundtrip_nquads(&data),
            "round-trip failed for {}",
            path.display()
        );
    }
}

#[test]
fn to_trig_groups_named_graphs_and_keeps_reifiers() {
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

    let folded = read(&w.to_bytes(), true, None);
    let trig = to_trig(&folded);
    assert!(trig.contains("@prefix rdf:"));
    assert!(trig.contains("<https://ex/g> {\n  <https://ex/s> <https://ex/p> <https://ex/o> .\n}"));
    assert!(trig.contains("rdf:reifies <<( <https://ex/s> <https://ex/p> <https://ex/o> )>> ."));
    assert!(trig_roundtrip_nquads(&w.to_bytes()));
}

#[test]
fn parses_prefixes_graph_blocks_reifiers_and_literals() {
    let trig = r#"@prefix ex: <https://ex/> .
@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .

ex:g {
  ex:s ex:label "Cat"@en .
  ex:s ex:n "42"^^xsd:integer .
}
ex:r rdf:reifies <<( ex:s ex:p ex:o )>> .
ex:r ex:confidence "0.9" .
"#;
    let imported = from_trig(trig).expect("TriG parses");
    let out = to_nquads(&read(&imported, true, None));
    let expected = "<https://ex/s> <https://ex/label> \"Cat\"@en <https://ex/g> .\n\
         <https://ex/s> <https://ex/n> \"42\"^^<http://www.w3.org/2001/XMLSchema#integer> <https://ex/g> .\n\
         <https://ex/r> <{RDF_REIFIES}> <<( <https://ex/s> <https://ex/p> <https://ex/o> )>> .\n\
         <https://ex/r> <https://ex/confidence> \"0.9\" .\n"
        .replace("{RDF_REIFIES}", RDF_REIFIES);
    assert_eq!(sorted_lines(&out), sorted_lines(&expected));
}

#[test]
fn trig_preserves_directional_language_literals() {
    let trig = r#"@prefix ex: <https://ex/> .

ex:s ex:label "Cat"@en--rtl .
"#;
    let imported = from_trig(trig).expect("TriG parses");
    let graph = read(&imported, true, None);
    let nq = to_nquads(&graph);
    assert!(nq.contains("\"Cat\"@en--rtl"));

    let rendered = to_trig(&graph);
    assert!(rendered.contains("\"Cat\"@en--rtl"));
    assert!(trig_roundtrip_nquads(&imported));
}

#[test]
fn parses_graph_keyword_and_a_predicate() {
    let trig = r"PREFIX ex: <https://ex/>
GRAPH ex:g {
  ex:s a ex:Thing .
}
";
    let imported = from_trig(trig).expect("TriG parses");
    let out = to_nquads(&read(&imported, true, None));
    assert_eq!(
        sorted_lines(&out),
        vec![
            "<https://ex/s> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <https://ex/Thing> <https://ex/g> .".to_string()
        ]
    );
}

#[test]
fn prefixed_names_stop_before_quoted_triple_close() {
    let trig = r"@prefix ex: <https://ex/> .
@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .
ex:r rdf:reifies <<( ex:s ex:p ex:o)>> .
";
    let imported = from_trig(trig).expect("adjacent quoted triple close parses");
    let out = to_nquads(&read(&imported, true, None));
    let expected =
        "<https://ex/r> <{RDF_REIFIES}> <<( <https://ex/s> <https://ex/p> <https://ex/o> )>> ."
            .replace("{RDF_REIFIES}", RDF_REIFIES);
    assert_eq!(sorted_lines(&out), vec![expected]);
}

#[test]
fn pn_local_esc_keeps_escaped_delimiters_in_local_name() {
    // Turtle PN_LOCAL_ESC: backslash-escaped delimiters (`\(`, `\)`, `\,`, `\.`) are
    // part of the prefixed name's local part, not statement/object delimiters. This
    // is the exact shape that appears in real DBpedia IRIs
    // (`dbr:Semantic_analysis_\(linguistics\)`), so an escaped `(` must NOT terminate
    // the scan.
    let trig = r"@prefix ex: <https://ex/> .
@prefix dbr: <http://dbpedia.org/resource/> .
ex:s ex:p dbr:Semantic_analysis_\(linguistics\) , ex:o .
ex:s ex:q dbr:a\,b\.c .
";
    let imported = from_trig(trig).expect("PN_LOCAL_ESC escapes parse");
    let out = to_nquads(&read(&imported, true, None));
    let lines = sorted_lines(&out);
    assert!(
        lines
            .iter()
            .any(|l| l.contains("<http://dbpedia.org/resource/Semantic_analysis_(linguistics)>")),
        "escaped parens resolve to literal `(`/`)` in the IRI: {lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.contains("<http://dbpedia.org/resource/a,b.c>")),
        "escaped comma + dot resolve literally: {lines:?}"
    );
    assert!(
        lines.iter().any(|l| l.contains("<https://ex/o>")),
        "the object list continues past the escaped name: {lines:?}"
    );
}

#[test]
fn rejects_malformed_or_unsupported_trig() {
    let err = from_trig("@prefix ex: <https://ex/> .\nex:s ex:p ex:o\n")
        .expect_err("missing dot is malformed");
    assert!(err.to_string().contains("terminate statement"));
    from_trig("ex:s ex:p ex:o .\n").expect_err("an undeclared prefix is an error");
    let err = from_trig("<a> <b> <c> .\n").expect_err("no base leaves the IRI relative");
    assert!(err.to_string().contains("absolute"));
    for quoted in [
        "<<( ex:s ex:p [ ex:q ex:r ] )>>",
        "<<( ex:s ex:p ( ex:a ) )>>",
    ] {
        let trig = format!("@prefix ex: <https://ex/> .\nex:r <{RDF_REIFIES}> {quoted} .\n");
        from_trig(&trig).expect_err("a non-empty list inside a quoted triple is an error");
    }
    from_trig(&format!(
        "@prefix ex: <https://ex/> .\nex:r <{RDF_REIFIES}> <<( ex:s ex:p [] )>> .\nex:r2 <{RDF_REIFIES}> <<( ex:s ex:p () )>> .\n"
    ))
    .expect("the empty forms are allowed in a quoted triple");
}

#[test]
fn parses_predicate_object_shorthand_and_lists() {
    let trig = r#"@base <https://ex/> .
@prefix ex: <https://ex/ns#> .

ex:s a ex:Thing ;
    ex:p ex:o, ex:o2 ;
    ex:nested [ ex:name "Kit" ] ;
    ex:list ( ex:a ex:b ) .
"#;
    let imported = from_trig(trig).expect("TriG shorthand parses");
    let out = to_nquads(&read(&imported, true, None));
    assert!(out.contains("<https://ex/ns#p> <https://ex/ns#o>"));
    assert!(out.contains("<https://ex/ns#p> <https://ex/ns#o2>"));
    assert!(out.contains("<https://ex/ns#name> \"Kit\""));
    assert!(out.contains("<http://www.w3.org/1999/02/22-rdf-syntax-ns#first>"));
    assert!(out.contains("<http://www.w3.org/1999/02/22-rdf-syntax-ns#rest>"));
}

#[test]
fn resolves_base_iri_relative_references() {
    let trig = r"@base <https://ex/dir/file?old#frag> .

<child> <#frag> <../up> .
</root> <?q> <> .
<./same> <https://ex/p> <a/./b/../c#frag> .
";
    let imported = from_trig(trig).expect("relative IRIs parse");
    let out = to_nquads(&read(&imported, true, None));
    let expected = "\
<https://ex/dir/child> <https://ex/dir/file?old#frag> <https://ex/up> .\n\
<https://ex/root> <https://ex/dir/file?q> <https://ex/dir/file?old> .\n\
<https://ex/dir/same> <https://ex/p> <https://ex/dir/a/c#frag> .\n";
    assert_eq!(sorted_lines(&out), sorted_lines(expected));
}

#[test]
fn rejects_forbidden_raw_iri_characters() {
    for ch in ['{', '}', '|', '\\', '^', '`'] {
        let trig =
            "<https://ex/{ch}> <https://ex/p> <https://ex/o> .\n".replace("{ch}", &ch.to_string());
        let Err(err) = from_trig(&trig) else {
            panic!("forbidden IRI character {ch:?} should be rejected");
        };
        assert!(
            err.to_string().contains("invalid character in IRI"),
            "unexpected error for {ch:?}: {err}"
        );
    }
}

#[test]
fn lowers_numbers_booleans_quote_forms_reifying_triples_and_annotation_blocks() {
    let trig = r#"@prefix ex: <https://ex/> .
ex:s ex:int 42 ; ex:dec 4.5 ; ex:dbl 1e3 ; ex:flag true ;
    ex:long """a
b""" ; ex:single 'x' ; ex:longsingle '''y''' .
ex:s ex:p ex:o ~ ex:r1 {| ex:conf "0.9" |} .
<< ex:a ex:b ex:c ~ ex:r2 >> ex:note "n" .
<< ex:d ex:e ex:f >> ex:note "m" .
ex:s ex:p2 ex:o2 {| ex:c "x" |} .
ex:g { ex:s ex:p ex:o ~ ex:r3 {| ex:conf "1" |} . << ex:h ex:i ex:j >> ex:note "k" . }
"#;
    let imported = from_trig(trig).expect("TriG parses");
    let graph = read(&imported, true, None);
    let out = to_nquads(&graph);
    let lines = sorted_lines(&out);
    let xsd = "http://www.w3.org/2001/XMLSchema#";
    let reifies = |reifier: &str, s: &str, p: &str, o: &str| {
        "<https://ex/{reifier}> <{RDF_REIFIES}> <<( <https://ex/{s}> <https://ex/{p}> <https://ex/{o}> )>> .".replace("{reifier}", reifier).replace("{RDF_REIFIES}", RDF_REIFIES).replace("{s}", s).replace("{p}", p).replace("{o}", o)
    };
    for expected in [
        "<https://ex/s> <https://ex/int> \"42\"^^<{xsd}integer> .".replace("{xsd}", xsd),
        "<https://ex/s> <https://ex/dec> \"4.5\"^^<{xsd}decimal> .".replace("{xsd}", xsd),
        "<https://ex/s> <https://ex/dbl> \"1e3\"^^<{xsd}double> .".replace("{xsd}", xsd),
        "<https://ex/s> <https://ex/flag> \"true\"^^<{xsd}boolean> .".replace("{xsd}", xsd),
        "<https://ex/s> <https://ex/long> \"a\\nb\" .".to_string(),
        "<https://ex/s> <https://ex/single> \"x\" .".to_string(),
        "<https://ex/s> <https://ex/longsingle> \"y\" .".to_string(),
        "<https://ex/s> <https://ex/p> <https://ex/o> .".to_string(),
        reifies("r1", "s", "p", "o"),
        "<https://ex/r1> <https://ex/conf> \"0.9\" .".to_string(),
        reifies("r2", "a", "b", "c"),
        "<https://ex/r2> <https://ex/note> \"n\" .".to_string(),
    ] {
        assert!(lines.contains(&expected), "missing {expected}: {lines:?}");
    }
    let fresh: Vec<&String> = lines
        .iter()
        .filter(|line| line.contains("<https://ex/d> <https://ex/e> <https://ex/f>"))
        .collect();
    assert_eq!(
        fresh.len(),
        1,
        "one reifies row for the unnamed reifying triple"
    );
    let fresh_reifier = fresh[0].split(' ').next().unwrap();
    assert!(
        fresh_reifier.starts_with("_:"),
        "fresh reifier is a blank node: {fresh_reifier}"
    );
    assert!(lines.contains(&format!("{fresh_reifier} <https://ex/note> \"m\" .")));
    assert_eq!(graph.reifiers.len(), 6);
    assert_eq!(graph.annotations.len(), 6);
    assert!(
        graph
            .quads
            .iter()
            .all(|quad| graph.terms[quad.1].value.as_deref() != Some(RDF_REIFIES)),
        "reifier and annotation statements are rows, not quads"
    );

    let unnamed: Vec<&String> = lines
        .iter()
        .filter(|line| line.contains("<https://ex/c> \"x\""))
        .collect();
    assert_eq!(unnamed.len(), 1);
    let block_reifier = unnamed[0].split(' ').next().unwrap();
    assert!(block_reifier.starts_with("_:"), "{block_reifier}");
    assert!(lines.contains(&format!(
        "{block_reifier} <{RDF_REIFIES}> <<( <https://ex/s> <https://ex/p2> <https://ex/o2> )>> ."
    )));

    let in_graph = |reifier: &str, rest: &str| format!("{reifier} {rest} <https://ex/g> .");
    assert!(lines.contains(&in_graph(
        "<https://ex/r3>",
        &format!("<{RDF_REIFIES}> <<( <https://ex/s> <https://ex/p> <https://ex/o> )>>")
    )));
    assert!(lines.contains(&in_graph("<https://ex/r3>", "<https://ex/conf> \"1\"")));
    assert!(lines
        .iter()
        .any(|line| line == "<https://ex/s> <https://ex/p> <https://ex/o> <https://ex/g> ."));
    let graph_reifying: Vec<&String> = lines
        .iter()
        .filter(|line| line.contains("<https://ex/h> <https://ex/i> <https://ex/j>"))
        .collect();
    assert_eq!(graph_reifying.len(), 1);
    assert!(
        graph_reifying[0].ends_with(" <https://ex/g> ."),
        "{graph_reifying:?}"
    );
}

#[test]
fn trig_import_writes_first_generation_quads_only() {
    let trig = "@prefix ex: <https://ex/> .\nex:g { ex:s ex:p ex:o . }\n";
    let imported = from_trig(trig).expect("TriG parses");
    let wire = read_wire(&imported, ReadCapacity::default());
    assert_eq!(wire.dispatch, Some(Dispatch::FirstGeneration));
    let graph = read(&imported, true, None);
    assert_eq!(graph.quads.len(), 1);
    assert_eq!(graph.blobs.len(), 0);
    assert_eq!(graph.suppressions.len(), 0);
    assert_eq!(graph.opaque.len(), 0);
}

#[test]
fn accepts_base_version_labelled_blocks_and_omitted_terminators() {
    let trig = r#"BASE <https://ex/dir/>
@version "1.2" .
VERSION "1.2"
PREFIX ex: <https://ex/>
ex:s rdf:type ex:T .
<rel> ex:dt "5"^^<https://ex/dt> .
_:g1 { ex:s ex:p ex:o }
ex:g2 { ex:a ex:b ex:c . << ex:d ex:e ex:f ~ ex:r >> }
<< ex:h ex:i ex:j ~ ex:r2 >> .
[ ex:k ex:l ] .
"#;
    let imported = from_trig(trig).expect("TriG parses");
    let graph = read(&imported, true, None);
    let lines = sorted_lines(&to_nquads(&graph));
    let has = |wanted: &str| lines.iter().any(|line| line == wanted);
    assert!(has(
        "<https://ex/s> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <https://ex/T> ."
    ));
    assert!(has(
        "<https://ex/dir/rel> <https://ex/dt> \"5\"^^<https://ex/dt> ."
    ));
    let in_blank_graph = lines
        .iter()
        .find(|line| line.starts_with("<https://ex/s> <https://ex/p> <https://ex/o> _:"))
        .expect("a statement in a labelled graph block");
    assert!(in_blank_graph.ends_with(" ."));
    assert!(has(
        "<https://ex/a> <https://ex/b> <https://ex/c> <https://ex/g2> ."
    ));
    let reifying_in_g2 = "<https://ex/r> <{RDF_REIFIES}> <<( <https://ex/d> <https://ex/e> <https://ex/f> )>> <https://ex/g2> .".replace("{RDF_REIFIES}", RDF_REIFIES);
    assert!(has(&reifying_in_g2));
    let reifying_default =
        "<https://ex/r2> <{RDF_REIFIES}> <<( <https://ex/h> <https://ex/i> <https://ex/j> )>> ."
            .replace("{RDF_REIFIES}", RDF_REIFIES);
    assert!(has(&reifying_default));
    assert!(lines
        .iter()
        .any(|line| line.starts_with("_:") && line.ends_with(" <https://ex/k> <https://ex/l> .")));
}

fn tmpdir() -> PathBuf {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("gts-from-trig-test-{}-{n}", std::process::id()))
}

fn gts(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_gts"))
        .args(args)
        .output()
        .expect("gts binary runs")
}

#[test]
fn cli_from_trig_inverts_to_trig() {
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

    let trig_src = gts(&["to-trig", src.to_str().unwrap()]);
    assert!(
        trig_src.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&trig_src.stderr)
    );
    let trig_path = tmp.join("in.trig");
    std::fs::write(&trig_path, trig_src.stdout).unwrap();
    let out_path = tmp.join("out.gts");

    let out = gts(&[
        "from-trig",
        trig_path.to_str().unwrap(),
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
