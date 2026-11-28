// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Importing N-Quads into the v2 wire format: dictionary identifiers, typed terms and triple-subject position rules.

use ciborium::Value;
use gmeow_gts::v2::{
    from_nquads,
    reader::{read_wire, Dispatch, LinkState, PayloadState, ReadCapacity, WireFrame},
    ImportError,
};

fn parse(encoded: &[u8]) -> Value {
    ciborium::from_reader(encoded).expect("deterministic CBOR")
}

fn decode(frame: &WireFrame<'_>) -> Value {
    let PayloadState::Verified(bytes) = &frame.payload.state else {
        panic!("payload did not verify");
    };
    parse(bytes)
}

fn uint(value: &Value) -> usize {
    usize::try_from(i128::from(value.as_integer().unwrap())).unwrap()
}

fn array(value: &Value) -> &[Value] {
    value.as_array().unwrap()
}

#[test]
fn imports_rdf_projection_as_v2_quads_with_typed_terms() {
    let source = concat!(
        "<https://e/s> <https://e/p> \"v\" .\n",
        "<https://e/s> <https://e/p> \"v\"^^<http://www.w3.org/2001/XMLSchema#string> .\n",
        "<https://e/r> <http://www.w3.org/1999/02/22-rdf-syntax-ns#reifies> ",
        "<<( <https://e/s> <https://e/p> \"v\" )>> _:g .\n",
        "_:s <https://e/p> \"abé\"@FR--ltr _:g .\n",
        "_:s <https://e/p> \"abè\"@fr--rtl _:g .\n",
    );
    let bytes = from_nquads(source).expect("import N-Quads");
    let read = read_wire(&bytes, ReadCapacity::default());
    assert_eq!(read.dispatch, Some(Dispatch::SecondGeneration));
    assert!(read.stop.is_none());
    let [terms, quads, commit] = read.segments[0].frames.as_slice() else {
        panic!("expected terms, quads and a commit");
    };
    for (frame, kind) in [(terms, 1), (quads, 2), (commit, 14)] {
        assert_eq!(frame.frame_type, Some(kind));
        assert_eq!(frame.link.state, LinkState::Linked);
    }
    let dictionary = decode(terms);
    let blocks = array(&array(&dictionary)[0]);
    let typed = array(&blocks[1]);
    assert_eq!(
        uint(&array(&typed[5])[0]),
        2,
        "plain string uses its datatype IRI"
    );
    let triple = array(&blocks[3]);
    assert_eq!(
        uint(&array(&triple[3])[0]),
        3,
        "quoted literal uses the same term ID"
    );
    let language_block = array(&blocks[5]);
    assert_eq!(
        uint(&array(&language_block[1])[1]),
        3,
        "common prefix includes a UTF-8 lead byte"
    );
    assert_eq!(array(&language_block[4]), [Value::from(3), Value::from(4)]);
    assert_eq!(
        array(&array(&dictionary)[1]),
        [Value::Text("FR".into()), Value::Text("fr".into())]
    );

    let quad_content = parse(quads.envelope.as_ref().unwrap().content);
    assert_eq!(array(&quad_content), [Value::from(2), Value::from(4)]);
    let quad_payload = decode(quads);
    let graph_groups = array(&array(&quad_payload)[0]);
    assert_eq!(uint(&array(&graph_groups[0])[1]), 1);
    assert_eq!(uint(&array(&graph_groups[1])[1]), 3);
    let commit_content = parse(commit.envelope.as_ref().unwrap().content);
    assert_eq!(uint(&array(&commit_content)[0]), 2);
}

#[test]
fn keeps_dictionary_ids_across_frames_and_resets_front_coding_at_restarts() {
    let mut input = String::new();
    for index in 0..4_100 {
        input.push_str(
            &"<https://e/s{index}> <https://e/p> <https://e/o> .\n"
                .replace("{index}", &index.to_string()),
        );
    }
    let bytes = from_nquads(&input).unwrap();
    let read = read_wire(&bytes, ReadCapacity::default());
    let frames = &read.segments[0].frames;
    let [first, later, quads, commit] = frames.as_slice() else {
        panic!("expected two dictionary frames, quads and a commit");
    };
    assert!(frames
        .iter()
        .all(|frame| frame.link.state == LinkState::Linked));
    let first_payload = decode(first);
    let iri_block = array(&array(&array(&first_payload)[0])[0]);
    let prefixes = array(&iri_block[1]);
    assert_eq!(uint(&prefixes[0]), 0);
    assert_eq!(
        prefixes.len(),
        4096,
        "the first terms frame holds 4096 terms"
    );
    assert!(uint(&prefixes[63]) > 0);
    assert_eq!(uint(&prefixes[64]), 0);
    assert!(uint(&prefixes[65]) > 0);
    let later_content = parse(later.envelope.as_ref().unwrap().content);
    assert_eq!(uint(&array(&later_content)[0]), prefixes.len());
    assert_eq!(quads.frame_type, Some(2));
    assert_eq!(commit.frame_type, Some(14));
}

#[test]
fn refuses_triple_subjects_outside_the_v2_position_rules() {
    let triple = "<<( <https://e/s> <https://e/p> <https://e/o> )>>";
    for source in [
        "{triple} <https://e/p> <https://e/o> .".replace("{triple}", triple),
        "<https://e/s> {triple} <https://e/o> .".replace("{triple}", triple),
        "<https://e/s> <https://e/p> <https://e/o> {triple} .".replace("{triple}", triple),
        "\"s\" <https://e/p> <https://e/o> .".to_string(),
        "<https://e/s> _:p <https://e/o> .".to_string(),
        "<https://e/s> <https://e/p> <https://e/o> \"g\" .".to_string(),
    ] {
        assert!(
            matches!(from_nquads(&source), Err(ImportError::Syntax(_))),
            "{source}"
        );
    }
}

#[test]
fn preserves_carriage_return_separated_statements_and_escaped_terms() {
    let source = concat!(
        "VERSION \"1.2\"\r",
        "\r",
        "# only a comment\r",
        "_:猫 <https://e/\\u0070\\u00a0> \"it\\'s\" . # comment\r",
        "_:猫 <https://e/p\u{a0}> \"other\" _:猫.\r\n",
    );
    let bytes = from_nquads(source).unwrap();
    let read = read_wire(&bytes, ReadCapacity::default());
    let frames = &read.segments[0].frames;
    let dictionary = decode(&frames[0]);
    let blocks = array(&array(&dictionary)[0]);
    assert_eq!(
        array(&array(&blocks[0])[1])[0].as_bytes().unwrap(),
        "猫".as_bytes()
    );
    assert!(array(&blocks[1])[3]
        .as_bytes()
        .unwrap()
        .starts_with("https://e/p\u{a0}".as_bytes()));
    assert_eq!(array(&blocks[2])[3].as_bytes().unwrap(), b"it'sother");

    let quad_content = parse(frames[1].envelope.as_ref().unwrap().content);
    assert_eq!(uint(&array(&quad_content)[1]), 2);
    for bad in [
        "<https://e/s> <https://e/p> <https://e/o>",
        "<https://e/s> <https://e/p> <https://e/o> . undiscarded",
        "<https://e/%ZZ> <https://e/p> <https://e/o> .",
        "<https://[]> <https://e/p> <https://e/o> .",
        "<https://e/s> <https://e/p> \"value\"@x .",
    ] {
        assert!(matches!(from_nquads(bad), Err(ImportError::Syntax(_))));
    }
}

#[test]
fn deep_triple_objects_use_earlier_ids_without_recursive_parsing() {
    const DEPTH: usize = 16_384;
    let mut source = String::from("<https://e/s> <https://e/p> ");
    source.push_str(&"<<( <https://e/s> <https://e/p> ".repeat(DEPTH));
    source.push_str("<https://e/o>");
    source.push_str(&" )>>".repeat(DEPTH));
    source.push_str(" .");
    let bytes = from_nquads(&source).unwrap();
    let read = read_wire(&bytes, ReadCapacity::default());
    let mut terms = 0;
    for frame in &read.segments[0].frames {
        if frame.frame_type != Some(1) {
            continue;
        }
        let dictionary = decode(frame);
        for block in array(&array(&dictionary)[0]) {
            let fields = array(block);
            if uint(&fields[0]) == 4 {
                for object in array(&fields[3]) {
                    assert_eq!(uint(object), terms + 2);
                    terms += 1;
                }
            }
        }
    }
    assert_eq!(terms, DEPTH);
    let rdf = read.whole_rdf_projection().unwrap();
    assert_eq!(rdf.to_nquads().unwrap().trim_end(), source);
}

#[test]
fn orders_quads_by_term_arrival_index_and_drops_repeated_statements() {
    // Every combination of two values per position, written in descending
    // text order, so arrival order disagrees with text order, and the whole
    // set repeated once.
    let mut source = String::new();
    for _ in 0..2 {
        for graph in ["z", "a"] {
            for predicate in ["z", "a"] {
                for object in ["z", "a"] {
                    for subject in ["z", "a"] {
                        source.push_str(
                            &"<https://e/{subject}> <https://e/{predicate}> <https://e/{object}> <https://e/{graph}> .\n"
                                .replace("{subject}", subject)
                                .replace("{predicate}", predicate)
                                .replace("{object}", object)
                                .replace("{graph}", graph),
                        );
                    }
                }
            }
        }
    }
    let bytes = from_nquads(&source).unwrap();
    let read = read_wire(&bytes, ReadCapacity::default());
    let quads = read.segments[0]
        .frames
        .iter()
        .find(|frame| frame.frame_type == Some(2))
        .expect("a quads frame");
    let content = parse(quads.envelope.as_ref().unwrap().content);
    assert_eq!(uint(&array(&content)[1]), 16, "the repeats are dropped");

    let payload = decode(quads);
    let columns = array(&payload);
    let expand = |runs: &Value, name: fn(&Value) -> usize| -> Vec<usize> {
        array(runs)
            .iter()
            .flat_map(|run| {
                let run = array(run);
                vec![name(&run[0]); uint(&run[1])]
            })
            .collect()
    };
    let graphs = expand(&columns[0], |name| uint(&array(name)[1]));
    let predicates = expand(&columns[1], uint);
    let running = |deltas: &Value| -> Vec<usize> {
        let mut at = 0_i64;
        array(deltas)
            .iter()
            .map(|delta| {
                at += i64::try_from(delta.as_integer().unwrap()).unwrap();
                usize::try_from(at).unwrap()
            })
            .collect()
    };
    let objects = running(&columns[2]);
    let subjects = running(&columns[3]);
    let rows: Vec<[usize; 4]> = (0..16)
        .map(|row| [graphs[row], predicates[row], objects[row], subjects[row]])
        .collect();

    // The statements arrive with z before a in every position, so the
    // arrival indexes sort the opposite way from the text. The strict
    // ascending order over the full product fixes the priority: a change in
    // graph outranks predicate, object and subject in turn.
    assert!(rows.windows(2).all(|pair| pair[0] < pair[1]));
}

#[test]
fn projects_a_language_literal_without_direction_back_to_its_statement() {
    let source = "<https://e/s> <https://e/p> \"chat\"@fr .\n";
    let bytes = from_nquads(source).unwrap();
    let read = read_wire(&bytes, ReadCapacity::default());
    let projected = read.whole_rdf_projection().unwrap().to_nquads().unwrap();
    assert_eq!(projected, source);
}

#[test]
fn splits_quad_rows_into_frames_of_at_most_16384() {
    let mut input = String::new();
    for index in 0..16_385 {
        input.push_str(
            &"<https://e/s> <https://e/p> <https://e/o{index}> .\n"
                .replace("{index}", &index.to_string()),
        );
    }
    let bytes = from_nquads(&input).unwrap();
    let read = read_wire(&bytes, ReadCapacity::default());
    let rows: Vec<usize> = read.segments[0]
        .frames
        .iter()
        .filter(|frame| frame.frame_type == Some(2))
        .map(|frame| uint(&array(&parse(frame.envelope.as_ref().unwrap().content))[1]))
        .collect();
    assert_eq!(rows, [16_384, 1]);
}
