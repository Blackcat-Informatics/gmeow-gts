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

/// The conversions whose recorded stop is decided after step 1 of P9 section 6, by the labelling of
/// `M(SF)` (step 2) or by the read of the canonical result (step 4), which this engine does not
/// hold. The check names the conversion only: a listed conversion must still fail, but the check
/// does not compare how it fails, so that a repaired gap is removed from the list.
const KNOWN_FAILING: &[&str] = &[
    // The recorded rebuilt-length refusal of the result read (P9-42, step 4).
    "convert__capacity-rebuilt:#0",
    // The size of the fold of M(SF) above `labelled_lines` (P9 8.3 item 2(b), step 2).
    "convert__capacity-size:#0",
    // The labelling credit that the reference gives to step 2 alone: the debit of the run over the
    // typed lines of `M(SF)` is 84079 units against a credit of 84015, and 16886 against 16874.
    // The debit depends on the length of the source identifier of each blank node (L1 8.6, the
    // source-id rank), which P9 does not fix, and step 3 does not exist yet to reach stage 8.
    "convert__capacity:credit-step-2-total#0",
    "convert__compaction-stop-labelling:credit-step-2-total#0",
    // A canonical frame above the converter's capacity (P9 2.1 fifth case, step 3).
    "convert__result-frame-above-capacity:#1",
];

/// The conversions that the converter does not decide, by `<vector>:<label>#<index>`, grouped by the
/// wording of its not-decided outcome. The check fails on a conversion that is not listed, on a
/// listed one whose wording differs and on a listed one that the converter now decides.
const NOT_DECIDED: &[(&str, &[&str])] = &[
    (
        "the conversion step is not ported: the mapping M, its content digest, the canonical compaction and the read of the result",
        &[
            "convert__annotation-count:#0",
            "convert__anonymous-blank-snapshots:#0",
            "convert__anonymous-blank:#0",
            "convert__blank-label-not-utf8:#0",
            "convert__blank-same-label-twice:#0",
            "convert__blob-digest-forms:#0",
            "convert__blob-digest-text-external:#0",
            "convert__blob-external:#0",
            "convert__blob-inline-multi-unit:#0",
            "convert__blob-merged-pub:#0",
            "convert__capacity-rebuilt:#1",
            "convert__capacity-size:#1",
            "convert__compaction-equal:#0",
            "convert__datatype-default:#0",
            "convert__deep-value:#0",
            "convert__digest-literal:#0",
            "convert__dt-beside-language-text:#0",
            "convert__example-9-1:#0",
            "convert__float-hash-finite:#0",
            "convert__float-hash-shortest:#0",
            "convert__float-hash-shortest:#1",
            "convert__float-hash-special:#0",
            "convert__float-nan-two-images:#0",
            "convert__float-nan-two-images:#1",
            "convert__header-extension:#0",
            "convert__index-frame:#0",
            "convert__key-extension:#0",
            "convert__key-structure:#0",
            "convert__language-case-suppressed-two:#0",
            "convert__language-case-suppressed:#0",
            "convert__language-case:#0",
            "convert__language-datatype-generated:#0",
            "convert__language-not-a-tag:#0",
            "convert__map-key-order:#0",
            "convert__map-key-order:#1",
            "convert__meta-order-snapshot:#0",
            "convert__meta-replace-whole:#0",
            "convert__meta-value-types:#0",
            "convert__minimal:#0",
            "convert__prof-absent:#0",
            "convert__prof-empty:#0",
            "convert__profile-declared:#0",
            "convert__pub-frames:#0",
            "convert__reifies-multi:#0",
            "convert__result-frame-above-capacity:#0",
            "convert__signatures:#0",
            "convert__snapshot-blank-same-label-twice:#0",
            "convert__snapshot-ids-after:#0",
            "convert__snapshot-label-one-scope:#0",
            "convert__snapshot-label-two-snapshots:different#0",
            "convert__snapshot-label-two-snapshots:identical#0",
            "convert__snapshot-triple-over-blank:#0",
            "convert__snapshot:#0",
            "convert__storage-differs:#0",
            "convert__suppress-blob-external:#0",
            "convert__suppress-frame-earlier:#0",
            "convert__suppress-frame-later:#0",
            "convert__suppress-frame-twin-segments:#0",
            "convert__suppress-frame-unresolved:#0",
            "convert__suppress-reason-by:#0",
            "convert__suppress-term-of-segment-node:#0",
            "convert__suppress-term-quad-reifier:#0",
            "convert__term-ignored-keys:#0",
            "convert__term-target-datatype:#0",
            "convert__text-empty-iri:#0",
            "convert__text-empty-language:#0",
            "convert__text-literal-meets-value:#0",
            "convert__text-literal-no-value:#0",
            "convert__to-recipients:#0",
            "convert__total-no-option:#0",
            "convert__total-no-option:#1",
            "convert__triple-term-with-rf:#0",
            "convert__two-segments-blank:#0",
            "convert__typed-fields-values:#0",
            "convert__typed-literal-langstring-iri:#0",
            "proof__check-holds:#0",
            "proof__check-tampered-result:#0",
            "proof__check-tampered-result:#1",
            "proof__check-tampered-source:#0",
        ],
    ),
    (
        "a frame is under zstd with an in-band dictionary, which is not ported",
        &[
            "convert__zstd-dictionary:#0",
        ],
    ),
];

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
            Err(error) => Err(format!("ended in {error}, want {} at {}", want.0, want.1)),
        };
    }
    match outcome {
        Ok(Conversion::Stopped(stop)) => Err(format!(
            "stopped {} at {}, the case records a result or a read_stopped",
            stop.reason.label(),
            stop.offset
        )),
        Err(error @ (ConvertError::NotPorted(_) | ConvertError::UnsupportedZstdDictionary)) => {
            Ok(error.to_string())
        }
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

/// INVARIANT: every conversion that a vector records as a stop gets that stop, with the reason and
/// the offset of the item that the rules of P9 8.2 and 8.3 item 2(a) name, or is a listed gap;
/// a conversion that records a result is never stopped by the converter (P9-34, P9-35, P9-36).
#[test]
fn recorded_stops_are_reproduced_or_are_named_gaps() {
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
