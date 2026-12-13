// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Compare the portable L1 schedule and canonical results with the shared reference cases.

use std::{fs, path::Path};

use serde_json::{json, Value};

use super::{run_labelling, Input, LabellingError, Meter};
use crate::v2::labelling::{
    ComponentStatistics, Factor, FactorKind, Failure, Labelling, Line, TermPool,
};

fn bytes(value: &Value) -> Vec<u8> {
    let hex = value.as_str().expect("fixture hex string");
    let (pairs, remainder) = hex.as_bytes().as_chunks::<2>();
    assert_eq!(remainder, b"", "fixture hex has an incomplete byte");
    pairs
        .iter()
        .map(|pair| {
            u8::from_str_radix(std::str::from_utf8(pair).expect("hex digits"), 16)
                .expect("hex byte")
        })
        .collect()
}

fn index(value: &Value) -> usize {
    usize::try_from(value.as_u64().expect("term index")).expect("index fits in usize")
}

fn input(case: &Value) -> Input {
    let mut pool = TermPool::new();
    let mut ids = Vec::new();
    for term in case["terms"].as_array().expect("term list") {
        let id = match term["k"].as_str().expect("term kind") {
            "blank" => pool.blank(&bytes(&term["v"])),
            "iri" => pool.iri(&bytes(&term["v"])),
            "literal" => pool.literal(&bytes(&term["lex"]), &bytes(&term["dt"]), None, None),
            "triple" => pool
                .triple(
                    ids[index(&term["s"])],
                    ids[index(&term["p"])],
                    ids[index(&term["o"])],
                )
                .expect("triple of earlier terms"),
            other => panic!("unknown term {other}"),
        };
        ids.push(id);
    }
    let mut lines = Vec::new();
    for item in case["lines"].as_array().expect("line list") {
        let terms: Vec<_> = item["t"]
            .as_array()
            .expect("term slots")
            .iter()
            .map(|id| ids[index(id)])
            .collect();
        let graph = (!item["g"].is_null()).then(|| ids[index(&item["g"])]);
        let line = match item["k"].as_str().expect("line kind") {
            "quad" => Line::Quad {
                subject: terms[0],
                predicate: terms[1],
                object: terms[2],
                graph,
            },
            "reifier" => Line::ReifierBinding {
                reifier: terms[0],
                triple: terms[1],
                graph,
            },
            "empty" => Line::EmptyGraph { graph: terms[0] },
            "annotation" => Line::Annotation {
                count: item["n"].as_u64().expect("annotation count"),
                reifier: terms[0],
                predicate: terms[1],
                object: terms[2],
                graph,
            },
            "record" => Line::Record {
                payload: bytes(&item["payload"]),
                terms,
            },
            other => panic!("unknown line {other}"),
        };
        lines.push(line);
    }
    Input::new(pool, &lines).expect("valid reference input")
}

struct Trace(Vec<u128>);

impl Meter for Trace {
    fn debit(&mut self, units: u128) -> Result<(), LabellingError> {
        self.0.push(units);
        Ok(())
    }
}

fn factors(records: &[Factor]) -> Vec<[u64; 3]> {
    records
        .iter()
        .map(|f| {
            [
                match f.kind {
                    FactorKind::Attain => 0,
                    FactorKind::Sym => 1,
                },
                f.value,
                f.exponent,
            ]
        })
        .collect()
}

fn failure(f: Failure) -> [u64; 4] {
    [
        f.path_position,
        f.tied_cell,
        f.component_nodes,
        f.component_lines,
    ]
}

fn component_record(component: &ComponentStatistics) -> Value {
    let d = component.dimensions;
    json!({
        "dimensions": {"blank_nodes": d.blank_nodes, "lines": d.lines, "label_elements": d.label_elements,
            "incidences": d.incidences, "line_bytes": d.line_bytes, "singled_out": d.singled_out,
            "largest_cell": d.largest_cell, "allowance": d.allowance},
        "calls": component.calls, "chosen_children": component.chosen_children,
        "target_sizes": component.target_sizes, "attaining": component.attaining,
        "nestings": component.nestings, "nesting_depth": component.nesting_depth,
        "branching_depth": component.branching_depth, "units": component.units,
        "group_order": factors(&component.group_order),
    })
}

fn check_statistics(labelled: &Labelling, expected: &Value, name: &Value) {
    let s = &labelled.statistics;
    assert_eq!(
        json!(s
            .components
            .iter()
            .map(component_record)
            .collect::<Vec<_>>()),
        expected["components"],
        "{name} components"
    );
    let broken: Vec<_> = s.broken_by.iter().copied().map(failure).collect();
    assert_eq!(
        json!({
            "top_components": s.top_components, "size_histogram": s.size_histogram,
            "single_node_components": s.single_node_components, "blank_nodes": s.blank_nodes,
            "label_elements": s.label_elements, "incidences": s.incidences, "singled_out": s.singled_out,
            "unsettled": s.unsettled, "blank_bearing_lines": s.blank_bearing_lines,
            "blank_bearing_bytes": s.blank_bearing_bytes, "calls": s.calls, "chosen_children": s.chosen_children,
            "units": s.units, "allowance": s.allowance, "top_multiplicities": s.top_multiplicities,
            "group_order": factors(&s.group_order), "broken_by": broken,
        }),
        expected["statistics"],
        "{name} input statistics"
    );
    let diagnostic: Vec<_> = labelled
        .diagnostic
        .iter()
        .map(|d| {
            json!([
                failure(d.failure),
                crate::wire::hex(&d.component_source),
                crate::wire::hex(&d.cell_source),
            ])
        })
        .collect();
    assert_eq!(
        json!(diagnostic),
        expected["diagnostic"],
        "{name} failed twin tests"
    );
    assert_eq!(
        labelled.guaranteed,
        diagnostic.is_empty(),
        "{name} guaranteed"
    );
}

/// A width failure in the input record can first appear when two valid component parts are added.
#[test]
fn two_representable_component_charges_can_exceed_the_input_units_width() {
    use crate::v2::labelling::{LabellingRefusal, WidthQuantity};
    let mut pool = TermPool::new();
    let lines = [b"a", b"b"].map(|name| Line::Record {
        terms: vec![pool.blank(name)],
        payload: Vec::new(),
    });
    let input = Input::new(pool, &lines).expect("disjoint one-node components");
    let mut meter = super::NoMeter;
    let analysis = super::analyse(&input, &mut meter).expect("valid component analyses");
    let (mut components, diagnostic) =
        super::walk(&input, analysis, u64::MAX, &mut meter).expect("completed walk");
    // Substitute the endpoint of the representable range without allocating an enormous input.
    components[0].start_units = u128::from(u64::MAX);
    let stats = super::statistics::statistics(&components, &diagnostic, 0, u64::MAX);
    assert!(matches!(
        stats,
        Err(LabellingError::Refused(LabellingRefusal::Width(
            WidthQuantity::Units
        )))
    ));
}

/// Every debit, including zero and repeated map checks, occurs in reference order.
/// Canonical bytes and identifiers must agree across the two engines.
#[test]
fn matching_reference_charges_preserves_the_canonical_result() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../go/v2/labelling/testdata/reference.json");
    let data: Value = serde_json::from_slice(&fs::read(path).expect("L1 reference file"))
        .expect("reference JSON");
    for case in data["cases"].as_array().expect("reference cases") {
        let name = &case["name"];
        let mut trace = Trace(Vec::new());
        let labelled = run_labelling(&input(&case["input"]), u64::MAX, &mut trace)
            .expect("completed labelling");
        let expected = &case["result"];
        check_statistics(&labelled, expected, name);
        assert_eq!(
            labelled.digest.as_slice(),
            bytes(&expected["digest"]),
            "{name} digest"
        );
        let lines: Vec<_> = expected["encodings"]
            .as_array()
            .expect("canonical lines")
            .iter()
            .map(bytes)
            .collect();
        assert_eq!(labelled.encodings, lines, "{name} canonical encodings");
        let nodes = expected["labels"].as_array().expect("blank positions");
        assert_eq!(labelled.nodes.len(), nodes.len(), "{name} blank nodes");
        for entry in nodes {
            let node = &labelled.nodes[&bytes(&entry[0])];
            assert_eq!(
                json!([node.position, node.local_position, node.copy_index]),
                json!([entry[1], entry[3], entry[4]]),
                "{name} map"
            );
            assert_eq!(
                node.component.as_slice(),
                bytes(&entry[2]),
                "{name} component"
            );
        }
        let debits: Vec<_> = case["debits"]
            .as_array()
            .expect("L1 debits")
            .iter()
            .map(|debit| u128::from(debit[1].as_u64().expect("charge")))
            .collect();
        for (i, (observed, expected)) in trace.0.iter().zip(&debits).enumerate() {
            assert_eq!(observed, expected, "{name} debit {i}");
        }
        assert_eq!(trace.0.len(), debits.len(), "{name} observation count");
    }
    for limit in data["limits"].as_array().expect("walk limits") {
        let case = data["cases"]
            .as_array()
            .expect("reference cases")
            .iter()
            .find(|case| case["name"] == limit["name"])
            .expect("named limit input");
        check_walk_limit(&input(&case["input"]), limit);
    }
}

fn check_walk_limit(source: &Input, expected: &Value) {
    use crate::v2::budget::{LabellingStage, WorkBudget};
    use crate::v2::labelling::{label, label_metered, LabellingRefusal};
    let limit = expected["limit"].as_u64().expect("walk limit");
    let mut credit = WorkBudget::new(u64::MAX, 0, None);
    let metered = label_metered(source, &mut credit, LabellingStage::OwnFold, limit);
    let unmetered = label(source, limit);
    if expected["refused"].as_bool().expect("refusal flag") {
        for result in [metered, unmetered] {
            let Err(LabellingError::Refused(LabellingRefusal::Limit(refusal))) = result else {
                panic!("expected limit refusal for {expected}");
            };
            let broken: Vec<_> = refusal.broken_by.into_iter().map(failure).collect();
            assert_eq!(json!(broken), expected["broken_by"]);
            assert_eq!(refusal.source, bytes(&expected["source"]));
            assert_eq!(json!(refusal.nodes), expected["nodes"]);
            assert_eq!(json!(refusal.units), expected["units"]);
        }
    } else {
        assert_eq!(
            metered.expect("completed metered run"),
            unmetered.expect("completed unmetered run")
        );
    }
}
