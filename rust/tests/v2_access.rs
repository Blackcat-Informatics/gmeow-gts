// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The access `sparse` of a read (P7 section 3.9) against the shared vectors: the answer, the ranges
//! read in order and the total decoded length charged of every case that records an answer.

mod common;

use std::{
    fmt::Write as _,
    fs,
    path::{Path, PathBuf},
};

use gmeow_gts::v2::{
    file_result::ResultCapacity,
    reader::{ReadAccess, ReadCapacity},
    sparse::{read_by_range, ItemValue, Query, QueryTarget, RecordedBytes},
};
use serde_json::Value;

fn vector_path(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../vectors/v2")
        .join(relative)
}

fn corpus(name: &str) -> Value {
    let path = vector_path(&format!("{name}.json"));
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    serde_json::from_str(&text).expect("the vector is JSON")
}

fn bytes(hex: &str) -> Vec<u8> {
    hex.as_bytes()
        .chunks(2)
        .map(|pair| {
            let digits = std::str::from_utf8(pair).expect("hex digits are ASCII");
            u8::from_str_radix(digits, 16).expect("a hex byte")
        })
        .collect()
}

fn has_json_extension(file: &str) -> bool {
    Path::new(file)
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("json"))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").expect("a String accepts text");
        text
    })
}

fn declared(case: &Value, key: &str) -> u64 {
    case["capacity"][key]
        .as_u64()
        .unwrap_or_else(|| panic!("the case declares {key}"))
}

fn capacity(case: &Value) -> ResultCapacity {
    ResultCapacity {
        read: ReadCapacity {
            stored_bytes_per_frame: declared(case, "stored_bytes_per_frame"),
            decoded_bytes_per_frame: declared(case, "decoded_bytes_per_frame"),
            decoded_bytes_per_read: declared(case, "decoded_bytes_per_read"),
            items_per_read: declared(case, "items_per_read"),
            registry_version: 2,
            access: ReadAccess::Whole,
            labelling_units: declared(case, "labelling_units"),
            labelled_lines: declared(case, "labelled_lines"),
            labelled_bytes_per_read: declared(case, "labelled_bytes_per_read"),
        },
        cryptographic_units: declared(case, "cryptographic_units"),
        rebuilt_bytes_per_read: declared(case, "rebuilt_bytes_per_read"),
        formed_bytes_per_read: declared(case, "formed_bytes_per_read"),
    }
}

fn query(case: &Value) -> Query {
    let wire = &case["query"];
    let target = &wire["target"];
    Query {
        segment_end: wire["segment_end"].as_u64().expect("a segment end"),
        target: match target[0].as_str() {
            Some("graph") => QueryTarget::Graph(target[1].as_str().map(str::to_owned)),
            Some("unit") => QueryTarget::Unit(bytes(target[1].as_str().expect("a digest"))),
            other => panic!("a query target {other:?}"),
        },
        suppression: wire["suppression"].as_bool().expect("a suppression flag"),
    }
}

/// The ranges of a recording as `(offset, length)` pairs.
fn recorded_ranges(case: &Value) -> Vec<(u64, u64)> {
    case["ranges"]
        .as_array()
        .expect("the ranges")
        .iter()
        .map(|range| {
            (
                range[0].as_u64().expect("an offset"),
                range[1].as_u64().expect("a length"),
            )
        })
        .collect()
}

/// The outcome of the cases of one vector file.
#[derive(Debug, Default)]
struct Tally {
    total: usize,
    matched: usize,
    failures: Vec<String>,
    /// The label of each failed case and the names of the parts of the answer that differ.
    differing: Vec<(String, String)>,
}

/// The plain form of a row item, as the `items_plain` of a recording states it.
fn plain(value: &ItemValue) -> Option<Value> {
    let ItemValue::Row { terms, .. } = value else {
        return None;
    };
    let term = |index: usize| -> Value {
        serde_json::from_str(&terms[index]).expect("a plain term is JSON")
    };
    Some(serde_json::json!({
        "subject": term(0),
        "predicate": term(1),
        "object": term(2),
        "graph": term(3),
    }))
}

fn tally_vector(name: &str) -> Tally {
    let document = corpus(name);
    let (directory, _) = name.split_once('/').expect("a vector name has a directory");
    let cases = document["cases"].as_array().expect("the cases");
    let mut tally = Tally::default();
    for case in cases
        .iter()
        .filter(|case| case["capacity"]["access"] == "sparse")
    {
        tally.total += 1;
        let label = case["label"].as_str().unwrap_or_default();
        let input = vector_path(&format!(
            "{directory}/{}",
            case["input_file"].as_str().expect("an input file")
        ));
        let Some(data) = common::input_bytes(&input) else {
            tally
                .failures
                .push(format!("{label:?}: the input is absent (ABSENT.md)"));
            tally
                .differing
                .push((label.to_owned(), "the input is absent".to_owned()));
            continue;
        };
        let failed = case["read"]["read_failure"].as_object().map(|failure| {
            (
                failure["offset"].as_u64().expect("an offset"),
                failure["length"].as_u64().expect("a length"),
            )
        });
        let registry = case["read"]["registry_version"].as_u64().unwrap_or(1);
        let mut source = RecordedBytes::new(&data, failed);
        let (answer, charged) = read_by_range(&mut source, &capacity(case), registry, &query(case));
        let expected = bytes(case["answer"].as_str().expect("an answer"));
        let computed = answer.encode();
        let mut problems = Vec::new();
        if computed != expected {
            problems.push(format!(
                "answer: expected {}, computed {}",
                hex(&expected),
                hex(&computed)
            ));
        }
        if source.ranges() != recorded_ranges(case) {
            let expected = recorded_ranges(case);
            let at = source
                .ranges()
                .iter()
                .zip(&expected)
                .take_while(|(read, want)| read == want)
                .count();
            problems.push(format!(
                "ranges: {} read, {} recorded, first difference at {at}: read {:?}, recorded {:?}",
                source.ranges().len(),
                expected.len(),
                source.ranges().get(at),
                expected.get(at)
            ));
        }
        if Some(charged) != case["charged"].as_u64() {
            problems.push(format!("charged {charged}, recorded {}", case["charged"]));
        }
        if let Some(items) = case["items_plain"].as_array() {
            let computed: Vec<Option<Value>> =
                answer.items.iter().map(|item| plain(&item.value)).collect();
            let recorded: Vec<Option<Value>> = items.iter().cloned().map(Some).collect();
            if computed != recorded {
                problems.push("items_plain differs".to_owned());
            }
        }
        if problems.is_empty() {
            tally.matched += 1;
        } else {
            tally
                .failures
                .push(format!("{label:?}: {}", problems.join("; ")));
            let parts: Vec<&str> = problems
                .iter()
                .map(|problem| problem.split([':', ' ']).next().unwrap_or_default())
                .collect();
            tally
                .differing
                .push((label.to_owned(), format!("differs in {}", parts.join(", "))));
        }
    }
    tally
}

/// The names, as `P7/<file>`, of the P7 vectors with a case that reads by range, in name order.
fn sparse_vectors() -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(vector_path("P7"))
        .expect("the P7 vectors")
        .map(|entry| {
            entry
                .expect("a directory entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|file| has_json_extension(file))
        .map(|file| format!("P7/{}", file.trim_end_matches(".json")))
        .filter(|name| {
            corpus(name)["cases"].as_array().is_some_and(|cases| {
                cases
                    .iter()
                    .any(|case| case["capacity"]["access"] == "sparse")
            })
        })
        .collect();
    names.sort();
    names
}

/// The cases whose answers the read by range does not give as recorded, by `<vector>#<label>`,
/// grouped by the parts of the answer that differ. The registry version 3 structural closing index
/// belongs to the sparse read of the structural index, which judges it in its own delivery; this
/// read answers those cases differently from the recording. The check fails on a case that is not
/// listed, on a listed case whose difference changes and on a listed case that now matches.
const DIVERGING: &[(&str, &[&str])] = &[
    (
        "differs in answer, ranges, charged",
        &[
            "P7/idx-structural-index#structural-absent",
            "P7/idx-structural-index#structural-default",
            "P7/idx-structural-index#structural-named",
            "P7/idx-structural-index#structural-unit",
            "P7/idx-structural-index#structural-unit-absent",
        ],
    ),
    (
        "differs in ranges, charged",
        &["P7/idx-structural-index#structural-v1-header"],
    ),
];

/// INVARIANT: a read by range gives the recorded answer, reads exactly the recorded ranges in
/// order and charges the recorded total decoded length (P7 3.9), for every case that records them.
#[test]
fn every_sparse_vector_reads_as_recorded() {
    let mut report = String::new();
    let mut actual: Vec<String> = Vec::new();
    let (mut total, mut matched, mut failed) = (0, 0, 0);
    for name in sparse_vectors() {
        let tally = tally_vector(&name);
        writeln!(
            report,
            "{name}: total {}, matched {}, failed {}",
            tally.total,
            tally.matched,
            tally.failures.len()
        )
        .expect("a String accepts text");
        for failure in &tally.failures {
            writeln!(report, "  {failure}").expect("a String accepts text");
        }
        for (label, wording) in &tally.differing {
            actual.push(format!("{name}#{label} => {wording}"));
        }
        total += tally.total;
        matched += tally.matched;
        failed += tally.failures.len();
    }
    writeln!(
        report,
        "TOTAL: total {total}, matched {matched}, failed {failed}"
    )
    .expect("a String accepts text");
    let mut expected: Vec<String> = DIVERGING
        .iter()
        .flat_map(|(wording, keys)| keys.iter().map(move |key| format!("{key} => {wording}")))
        .collect();
    expected.sort();
    actual.sort();
    let mut failing = false;
    for line in actual.iter().filter(|line| !expected.contains(line)) {
        failing = true;
        writeln!(report, "differs and is not asserted: {line}").expect("a String accepts text");
    }
    for line in expected.iter().filter(|line| !actual.contains(line)) {
        failing = true;
        writeln!(
            report,
            "asserted as differing but matches or differs otherwise: {line}"
        )
        .expect("a String accepts text");
    }
    assert!(!failing, "{report}");
}
