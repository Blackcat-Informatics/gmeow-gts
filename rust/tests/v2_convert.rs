// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The converter of the first generation (P9) against the conversion vectors of `vectors/v2/P9`.
//!
//! A conversion that a vector records as a stop (`conversion_stopped`) is compared with the stop
//! that the converter gives, one that records a `read_stopped` with the `read_stopped` it ends in,
//! and one that records a result and a proof with the bytes of the result and of the encoded proof.
//! A conversion that the converter does not decide, for a codec it does not implement, is counted
//! as not checked.

#[path = "common/capacity.rs"]
mod capacity;
#[path = "common/digits.rs"]
mod digits;
#[path = "common/hex_text.rs"]
mod hex_text;
#[path = "common/vectors.rs"]
mod vectors;

use capacity::{declared, has_json_extension};
use digits::bytes;
use hex_text::hex;
use vectors::{corpus, input_bytes, vector_path};

use std::{collections::BTreeMap, fmt::Write as _, fs};

use gmeow_gts::v2::convert::{convert, Conversion, ConvertCapacity, ConvertError};
use serde_json::Value;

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
    /// The conversions that the converter does not decide, as `<vector>:<label>#<index> => <wording>`.
    undecided: Vec<String>,
}

/// The conversions whose recording this engine does not reproduce. The check names the conversion
/// only: a listed conversion must still fail, but the check does not compare how it fails, so that a
/// repaired gap is removed from the list.
const KNOWN_FAILING: &[&str] = &[
    // The labelling credit that the reference gives to step 2 alone, which records the stop at the
    // stage tag 8: the debit of this engine's run over the typed lines of `M(SF)` is 84079 units
    // against a credit of 84015, and 16886 against 16874, so it stops at the stage tag 7. The debit
    // depends on the length of the source identifier of each blank node (L1 8.6, the source-id
    // rank), which P9 does not fix.
    "convert__capacity:credit-step-2-total#0",
    "convert__compaction-stop-labelling:credit-step-2-total#0",
];

/// The conversions that the converter does not decide, by `<vector>:<label>#<index>`, grouped by the
/// wording of its not-decided outcome. The check fails on a conversion that is not listed, on a
/// listed one whose wording differs and on a listed one that the converter now decides.
const NOT_DECIDED: &[(&str, &[&str])] = &[(
    "a frame is under zstd with an in-band dictionary, which is not ported",
    &["convert__zstd-dictionary:#0"],
)];

/// The result of one conversion of a case against its recording.
fn judge(vector: &str, case: &Value, at: usize, recorded: &Value) -> Result<String, String> {
    let source = if let Some(digits) = recorded["source"]["hex"].as_str() {
        bytes(digits)
    } else {
        let file = case["input_file"].as_str().expect("an input file");
        input_bytes(&vector_path(&format!("P9/{file}"))).expect("the input file of the case")
    };
    let capacity = device_capacity(vector, at, case_capacity(case));
    let outcome = convert(|| source.clone(), &capacity);
    if let Some(want) = recorded.get("read_stopped").and_then(Value::as_str) {
        return match outcome {
            Err(ConvertError::Stopped(stopped)) if hex(&stopped.encode()) == want => {
                Ok("matched".to_owned())
            }
            other => Err(format!("ended {other:?}, want the read_stopped {want}")),
        };
    }
    if let Some(stopped) = recorded.get("stopped") {
        let want = (
            stopped["reason"].as_str().expect("a reason"),
            stopped["offset"].as_u64().expect("an offset"),
        );
        return match outcome {
            Ok(Conversion::Stopped(stop)) if (stop.reason.label(), stop.offset as u64) == want => {
                Ok("matched".to_owned())
            }
            Ok(Conversion::Stopped(stop)) => Err(format!(
                "stopped {} at {}, want {} at {}",
                stop.reason.label(),
                stop.offset,
                want.0,
                want.1
            )),
            Ok(Conversion::Converted { result, .. }) => Err(format!(
                "converted to {} bytes, want {} at {}",
                result.len(),
                want.0,
                want.1
            )),
            Err(error) => Err(format!("ended in {error}, want {} at {}", want.0, want.1)),
        };
    }
    match outcome {
        Ok(Conversion::Converted { result, proof }) => {
            // A large result is recorded by its length and its BLAKE3 hash, a small one whole.
            let recorded_result = &recorded["result"];
            let (got, want) = match recorded_result["hex"].as_str() {
                Some(digits) => (hex(&result), digits.to_owned()),
                None => (
                    format!("{} {}", result.len(), blake3::hash(&result).to_hex()),
                    format!(
                        "{} {}",
                        recorded_result["length"].as_u64().expect("a result length"),
                        recorded_result["blake3"].as_str().expect("a result hash")
                    ),
                ),
            };
            let want_proof = recorded["proof"].as_str().expect("a proof");
            let got_proof = hex(&proof.encode());
            if got == want && got_proof == want_proof {
                Ok("matched".to_owned())
            } else {
                Err(format!(
                    "converted to {} bytes with the proof {got_proof}, the result differs: {}, want the proof {want_proof}",
                    result.len(),
                    got != want
                ))
            }
        }
        Ok(Conversion::Stopped(stop)) => Err(format!(
            "stopped {} at {}, the case records a result or a read_stopped",
            stop.reason.label(),
            stop.offset
        )),
        Err(error @ ConvertError::UnsupportedZstdDictionary) => Ok(error.to_string()),
        Err(error) => Err(format!(
            "ended in {error}, the source begins {}",
            hex(&source[..source.len().min(16)])
        )),
    }
}

fn tally_group(prefix: &str) -> BTreeMap<String, Tally> {
    let mut files: Vec<String> = fs::read_dir(vector_path("P9"))
        .expect("the P9 vector directory")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| name.starts_with(prefix) && has_json_extension(name))
        .collect();
    files.sort();
    let mut tallies = BTreeMap::new();
    for file in files {
        let vector = file.trim_end_matches(".json").to_owned();
        let document = corpus(&format!("P9/{vector}"));
        let mut tally = Tally::default();
        for case in document["cases"].as_array().expect("the cases") {
            let Some(conversions) = case["result"]["conversions"].as_array() else {
                continue;
            };
            let label = case["label"].as_str().unwrap_or_default();
            for (at, recorded) in conversions.iter().enumerate() {
                tally.conversions += 1;
                match judge(&vector, case, at, recorded) {
                    Ok(outcome) if outcome == "matched" => tally.matched += 1,
                    Ok(wording) => {
                        tally.not_checked += 1;
                        tally
                            .undecided
                            .push(format!("{vector}:{label}#{at} => {wording}"));
                    }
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

/// INVARIANT: every conversion that a vector records gets its recording, or is a listed gap: a stop
/// with the reason and the offset that P9 sections 2.1 and 8 name (P9-34, P9-35, P9-36), a
/// `read_stopped` with its stage tag (P9-61), or the canonical file and the proof (P9-10, P9-30).
#[test]
fn recorded_conversions_are_reproduced_or_are_named_gaps() {
    let mut report = String::new();
    let mut failing: Vec<String> = Vec::new();
    let mut undecided: Vec<String> = Vec::new();
    for prefix in ["convert__", "proof__"] {
        let mut totals = Tally::default();
        let mut failed = 0;
        for (vector, tally) in tally_group(prefix) {
            totals.conversions += tally.conversions;
            totals.matched += tally.matched;
            totals.not_checked += tally.not_checked;
            undecided.extend(tally.undecided);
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
    let mut asserted: Vec<String> = NOT_DECIDED
        .iter()
        .flat_map(|(wording, keys)| keys.iter().map(move |key| format!("{key} => {wording}")))
        .collect();
    asserted.sort();
    undecided.sort();
    let unlisted: Vec<&String> = undecided
        .iter()
        .filter(|line| !asserted.contains(line))
        .collect();
    let decided: Vec<&String> = asserted
        .iter()
        .filter(|line| !undecided.contains(line))
        .collect();
    assert!(
        unexpected.is_empty()
            && closed.is_empty()
            && unlisted.is_empty()
            && decided.is_empty(),
        "{report}\nclosed gaps: {closed:?}\nnot decided and not asserted: {unlisted:?}\nasserted but decided or different: {decided:?}"
    );
}
