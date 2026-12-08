// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The converter of the first generation (P9) against the conversion vectors of `vectors/v2/P9`.
//!
//! A conversion that a vector records as a stop (`conversion_stopped`) is compared with the stop
//! that the converter gives. A conversion that a vector records as a result and a proof, or as a
//! `read_stopped`, needs the mapping `M`, its content digest and the canonical compaction, which
//! this engine does not hold: the converter ends in `ConvertError::NotPorted`, and the conversion is
//! counted as not checked. A conversion that records a result and is stopped by the converter is a
//! failure.

mod common;

use std::{collections::BTreeMap, fmt::Write as _, fs, path::Path};

use gmeow_gts::v2::convert::{convert, Conversion, ConvertCapacity, ConvertError};
use serde_json::Value;

fn vector_dir() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../vectors/v2/P9")
}

fn bytes(hex: &str) -> Vec<u8> {
    hex.as_bytes()
        .chunks(2)
        .map(|pair| {
            u8::from_str_radix(std::str::from_utf8(pair).expect("hex digits are ASCII"), 16)
                .expect("a hex byte")
        })
        .collect()
}

fn declared(case: &Value, key: &str) -> u64 {
    case["capacity"][key]
        .as_u64()
        .unwrap_or_else(|| panic!("the case declares {key}"))
}

fn case_capacity(case: &Value) -> ConvertCapacity {
    ConvertCapacity {
        stored_bytes_per_frame: declared(case, "stored_bytes_per_frame"),
        decoded_bytes_per_frame: declared(case, "decoded_bytes_per_frame"),
        labelling_units: declared(case, "labelling_units"),
        cryptographic_units: declared(case, "cryptographic_units"),
        labelled_lines: declared(case, "labelled_lines"),
        decoded_bytes_per_read: declared(case, "decoded_bytes_per_read"),
        items_per_read: declared(case, "items_per_read"),
        rebuilt_bytes_per_read: declared(case, "rebuilt_bytes_per_read"),
        formed_bytes_per_read: declared(case, "formed_bytes_per_read"),
        labelled_bytes_per_read: declared(case, "labelled_bytes_per_read"),
    }
}

/// The sub-minimum capacities of the cases that test the converter's limits, which the corpus does
/// not record (the notes of their entries); every other conversion reads with the case's capacity.
fn device_capacity(vector: &str, at: usize, mut capacity: ConvertCapacity) -> ConvertCapacity {
    match vector {
        "convert__capacity-items" => capacity.items_per_read = [4, 3][at],
        "convert__capacity-total" => capacity.decoded_bytes_per_read = [300, 200][at],
        "convert__order-earlier-item-wins" => capacity.decoded_bytes_per_frame = 199,
        "convert__capacity-rebuilt" if at == 0 => capacity.rebuilt_bytes_per_read = 0,
        "convert__capacity-size" => capacity.labelled_lines = [9, 10][at],
        "convert__result-frame-above-capacity" if at == 1 => {
            capacity.decoded_bytes_per_frame = 3000;
        }
        _ => {}
    }
    capacity
}

#[derive(Debug, Default)]
struct Tally {
    conversions: usize,
    matched: usize,
    not_checked: usize,
    failed: Vec<String>,
}

/// The conversions whose recorded stop is decided after step 1 of P9 section 6, by the labelling of
/// `M(SF)` (step 2) or by the read of the canonical result (step 4), which this engine does not
/// hold. A conversion that is listed must still fail, so that a repaired gap is removed from the
/// list.
const KNOWN_FAILING: &[&str] = &[
    // The recorded rebuilt-length refusal of the result read (P9-42, step 4).
    "convert__capacity-rebuilt:#0",
    // The size of the fold of M(SF) above `labelled_lines` (P9 8.3 item 2(b), step 2).
    "convert__capacity-size:#0",
    // A canonical frame above the converter's capacity (P9 2.1 fifth case, step 3).
    "convert__result-frame-above-capacity:#1",
];

/// The result of one conversion of a case against its recording.
fn judge(vector: &str, case: &Value, at: usize, recorded: &Value) -> Result<&'static str, String> {
    let source = match recorded["source"]["hex"].as_str() {
        Some(hex) => bytes(hex),
        None => {
            let file = case["input_file"].as_str().expect("an input file");
            common::input_bytes(&vector_dir().join(file)).expect("the input file of the case")
        }
    };
    let capacity = device_capacity(vector, at, case_capacity(case));
    let outcome = convert(|| source.clone(), &capacity);
    if let Some(stopped) = recorded.get("stopped") {
        let want = (
            stopped["reason"].as_str().expect("a reason"),
            stopped["offset"].as_u64().expect("an offset"),
        );
        return match outcome {
            Ok(Conversion::Stopped(stop)) if (stop.reason.label(), stop.offset as u64) == want => {
                Ok("matched")
            }
            Ok(Conversion::Stopped(stop)) => Err(format!(
                "stopped {} at {}, want {} at {}",
                stop.reason.label(),
                stop.offset,
                want.0,
                want.1
            )),
            Err(error) => Err(format!("ended in {error}, want {} at {}", want.0, want.1)),
        };
    }
    match outcome {
        Ok(Conversion::Stopped(stop)) => Err(format!(
            "stopped {} at {}, the case records a result or a read_stopped",
            stop.reason.label(),
            stop.offset
        )),
        Err(ConvertError::NotPorted(_) | ConvertError::UnsupportedZstdDictionary) => {
            Ok("not checked")
        }
        Err(error) => Err(format!("ended in {error}")),
    }
}

fn tally_group(prefix: &str) -> BTreeMap<String, Tally> {
    let mut files: Vec<String> = fs::read_dir(vector_dir())
        .expect("the P9 vector directory")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| name.starts_with(prefix) && name.ends_with(".json"))
        .collect();
    files.sort();
    let mut tallies = BTreeMap::new();
    for file in files {
        let vector = file.trim_end_matches(".json").to_owned();
        let text = fs::read_to_string(vector_dir().join(&file)).expect("a vector file");
        let document: Value = serde_json::from_str(&text).expect("a vector is JSON");
        let mut tally = Tally::default();
        for case in document["cases"].as_array().expect("the cases") {
            let Some(conversions) = case["result"]["conversions"].as_array() else {
                continue;
            };
            let label = case["label"].as_str().unwrap_or_default();
            for (at, recorded) in conversions.iter().enumerate() {
                tally.conversions += 1;
                match judge(&vector, case, at, recorded) {
                    Ok("matched") => tally.matched += 1,
                    Ok(_) => tally.not_checked += 1,
                    Err(reason) => tally
                        .failed
                        .push(format!("{vector}:{label}#{at}: {reason}")),
                }
            }
        }
        tallies.insert(vector, tally);
    }
    tallies
}

/// INVARIANT: every conversion that a vector records as a stop gets that stop, with the reason and
/// the offset of the item that the rules of P9 8.2 and 8.3 item 2(a) name, or is a listed gap;
/// a conversion that records a result is never stopped by the converter (P9-34, P9-35, P9-36).
#[test]
fn recorded_stops_are_reproduced_or_are_named_gaps() {
    let mut report = String::new();
    let mut failing: Vec<String> = Vec::new();
    for prefix in ["convert__", "proof__"] {
        let mut totals = Tally::default();
        let mut failed = 0;
        for (vector, tally) in tally_group(prefix) {
            totals.conversions += tally.conversions;
            totals.matched += tally.matched;
            totals.not_checked += tally.not_checked;
            let _ = vector;
            failed += tally.failed.len();
            for failure in tally.failed {
                writeln!(report, "  {failure}").expect("a String accepts text");
                failing.push(failure);
            }
        }
        writeln!(
            report,
            "{prefix}: conversions {}, matched {}, failed {}, not checked {}",
            totals.conversions, totals.matched, failed, totals.not_checked
        )
        .expect("a String accepts text");
    }
    let listed: Vec<&str> = KNOWN_FAILING.to_vec();
    let unexpected: Vec<&String> = failing
        .iter()
        .filter(|failure| !listed.iter().any(|known| failure.starts_with(known)))
        .collect();
    let closed: Vec<&&str> = listed
        .iter()
        .filter(|known| !failing.iter().any(|failure| failure.starts_with(**known)))
        .collect();
    assert!(
        unexpected.is_empty() && closed.is_empty(),
        "{report}\nclosed gaps: {closed:?}"
    );
}
