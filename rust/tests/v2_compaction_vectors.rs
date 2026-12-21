// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Compaction (P7 4.5) against the shared vectors: for each case that records an `output_file`,
//! the canonical file that `compact` writes from the input has the SHA-256 digest that
//! `vectors/v2/SHA256SUMS` lists for that output.

#[path = "common/digits.rs"]
mod digits;
#[path = "common/hex_text.rs"]
mod hex_text;
#[path = "common/vectors.rs"]
mod vectors;

use digits::bytes;
use hex_text::hex;
use vectors::{corpus, input_bytes, vector_path};

use std::fs;

use gmeow_gts::v2::{
    compaction::{compact, CompactionResult},
    file_result::ReadAccess,
    reader::{read_wire_with_inputs, ReadCapacity},
    sealing::{RecipientKey, SealingInput, SegmentKey},
    signature::{HeldKey, KeyInputs},
};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// A credit or limit that a case declares in its `capacity` object.
/// The registry version that a case reads at: its `read` object, else the claim of its recorded
/// `read_result`.
fn registry_version(case: &Value) -> u64 {
    if let Some(version) = case["read"]["registry_version"].as_u64() {
        return version;
    }
    let recorded = bytes(
        case["read_result"]
            .as_str()
            .expect("a recorded read result"),
    );
    let record: ciborium::value::Value =
        ciborium::from_reader(recorded.as_slice()).expect("the recorded read result is CBOR");
    let fields = record.as_array().expect("a read result is an array");
    u64::try_from(fields[1].as_integer().expect("a registry version")).expect("unsigned")
}

fn digest_of_listed(path: &str) -> String {
    let sums = fs::read_to_string(vector_path("SHA256SUMS")).expect("read SHA256SUMS");
    sums.lines()
        .filter_map(|line| line.split_once("  "))
        .find(|(_, listed)| *listed == path)
        .map_or_else(
            || panic!("{path} is listed in SHA256SUMS"),
            |(digest, _)| digest.to_owned(),
        )
}

/// The trusted key identifiers of a read declaration.
fn trusted_keys(read: &Value) -> Vec<[u8; 32]> {
    read["trusted_keys"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|hex| {
            <[u8; 32]>::try_from(bytes(hex.as_str().expect("a hex key identifier")))
                .expect("a 32-byte key identifier")
        })
        .collect()
}

/// The held keys of a read declaration.
fn held_keys(read: &Value) -> Vec<HeldKey> {
    read["held_keys"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|entry| HeldKey {
            key_id: <[u8; 32]>::try_from(bytes(
                entry["key_id"].as_str().expect("a hex key identifier"),
            ))
            .expect("a 32-byte key identifier"),
            algorithm: entry["algorithm"].as_u64().expect("a signature algorithm"),
            public_key: bytes(entry["public_key"].as_str().expect("a hex public key")),
        })
        .collect()
}

/// Compact the input of `case` and return the outcome of compaction (P7 4.5).
fn compacted(directory: &str, case: &Value) -> CompactionResult {
    let input = input_bytes(&vector_path(&format!(
        "{directory}/{}",
        case["input_file"].as_str().expect("an input file")
    )))
    .expect("the input is present or packed");
    let read = &case["read"];
    let trusted = trusted_keys(read);
    let held = held_keys(read);
    let input_keys = &read["sealing_input"];
    let segment_keys: Vec<SegmentKey> = input_keys["segment_keys"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|entry| SegmentKey {
            key_id: <[u8; 32]>::try_from(bytes(
                entry["key_id"].as_str().expect("a hex key identifier"),
            ))
            .expect("a 32-byte key identifier"),
            segment_key: <[u8; 32]>::try_from(bytes(
                entry["segment_key"].as_str().expect("a hex key identifier"),
            ))
            .expect("a 32-byte key identifier"),
        })
        .collect();
    let recipient_keys: Vec<RecipientKey> = input_keys["recipient_keys"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|entry| RecipientKey {
            suite: entry["suite"].as_u64().expect("a key-wrap suite"),
            recipient_key_id: <[u8; 32]>::try_from(bytes(
                entry["recipient_key_id"]
                    .as_str()
                    .expect("a hex key identifier"),
            ))
            .expect("a 32-byte key identifier"),
            seed: <[u8; 32]>::try_from(bytes(
                entry["seed"].as_str().expect("a hex key identifier"),
            ))
            .expect("a 32-byte key identifier"),
        })
        .collect();
    let inputs = KeyInputs {
        trusted_keys: &trusted,
        held_keys: &held,
        sealing: SealingInput {
            segment_keys: &segment_keys,
            recipient_keys: &recipient_keys,
        },
    };
    let capacity = ReadCapacity {
        access: ReadAccess::Whole,
        stored_bytes_per_frame: case["capacity"]["stored_bytes_per_frame"]
            .as_u64()
            .unwrap_or_else(|| panic!("the case declares stored_bytes_per_frame")),
        decoded_bytes_per_frame: case["capacity"]["decoded_bytes_per_frame"]
            .as_u64()
            .unwrap_or_else(|| panic!("the case declares decoded_bytes_per_frame")),
        decoded_bytes_per_read: case["capacity"]["decoded_bytes_per_read"]
            .as_u64()
            .unwrap_or_else(|| panic!("the case declares decoded_bytes_per_read")),
        items_per_read: case["capacity"]["items_per_read"]
            .as_u64()
            .unwrap_or_else(|| panic!("the case declares items_per_read")),
        registry_version: registry_version(case),
        labelling_units: case["capacity"]["labelling_units"]
            .as_u64()
            .unwrap_or_else(|| panic!("the case declares labelling_units")),
        labelled_lines: case["capacity"]["labelled_lines"]
            .as_u64()
            .unwrap_or_else(|| panic!("the case declares labelled_lines")),
        labelled_bytes_per_read: case["capacity"]["labelled_bytes_per_read"]
            .as_u64()
            .unwrap_or_else(|| panic!("the case declares labelled_bytes_per_read")),
        formed_bytes_per_read: case["capacity"]["formed_bytes_per_read"]
            .as_u64()
            .unwrap_or_else(|| panic!("the case declares formed_bytes_per_read")),
        rebuilt_bytes_per_read: case["capacity"]["rebuilt_bytes_per_read"]
            .as_u64()
            .unwrap_or_else(|| panic!("the case declares rebuilt_bytes_per_read")),
    };
    let whole = read_wire_with_inputs(
        &input,
        capacity,
        &inputs,
        case["capacity"]["cryptographic_units"]
            .as_u64()
            .unwrap_or_else(|| panic!("the case declares cryptographic_units")),
        None,
    )
    .expect("the case reads");
    let profile = case["compaction"]["profile"].as_u64();
    compact(&whole, profile).expect("the fold compacts")
}

/// Compact every case of the vector `name` that records an output, and compare its digest.
fn check(name: &str) {
    let (directory, _) = name.split_once('/').expect("a vector name has a directory");
    let document = corpus(name);
    let mut compared = 0;
    for case in document["cases"].as_array().expect("cases") {
        if case["output_file"].is_null() {
            continue;
        }
        let CompactionResult::Written(file) = compacted(directory, case) else {
            panic!("{name} {}: the case writes a file", case["label"]);
        };
        let output = format!(
            "{directory}/{}",
            case["output_file"].as_str().expect("an output file")
        );
        assert_eq!(
            hex(&Sha256::digest(&file)),
            digest_of_listed(&output),
            "{name} {}: the canonical file differs from {output}",
            case["label"]
        );
        compared += 1;
    }
    assert!(compared > 0, "{name} records a compaction output");
}

/// Compact the case of `name` labelled `label`, which stops, and compare the encoded outcome with
/// the `compaction_result` that the vector records.
fn check_stop(name: &str, label: &str) {
    let (directory, _) = name.split_once('/').expect("a vector name has a directory");
    let document = corpus(name);
    let case = document["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .find(|case| case["label"] == label)
        .unwrap_or_else(|| panic!("{name} has the case {label}"));
    assert!(
        case["output_file"].is_null(),
        "{name} {label} stops and writes no file"
    );
    let expected = bytes(
        case["compaction_result"]
            .as_str()
            .expect("a recorded compaction result"),
    );
    assert_eq!(
        compacted(directory, case).encode(),
        expected,
        "{name} {label}: the compaction outcome"
    );
}

#[test]
fn blob_set_is_preserved() {
    check("P4/canon-blob-set-preserved");
}

#[test]
fn hidden_blob_is_written_once() {
    check("P4/canon-hidden");
}

#[test]
fn literal_at_the_threshold_is_a_value() {
    check("P4/canon-value-region-literals");
}

#[test]
fn typed_octets_share_one_value() {
    check("P4/canon-value-region-typed-octets");
}

#[test]
fn keyed_source_is_written_in_clear() {
    check("P7/canonical__compaction__keyed-source");
}

#[test]
fn state_referent_binding_is_kept() {
    check("P7/canonical__compaction__state-referent");
}

#[test]
fn blob_declared_twice_rebuilds_from_one() {
    check("P7/canonical__compaction__two-declarations");
}

#[test]
#[ignore = "one million rows: tens of seconds unoptimized, over the gate budget; run with --ignored"]
fn row_frames_hold_one_row_frame_size() {
    check("P7/canonical__constants__rows");
}

#[test]
fn terms_frames_are_cut_by_the_budget() {
    check("P7/canonical__constants__terms-budget");
}

#[test]
fn literal_and_value_thresholds() {
    check("P7/canonical__constants__threshold");
}

#[test]
fn storage_form_follows_values() {
    check("P7/canonical__constants__value-form");
}

#[test]
fn recipe_with_another_digest_stops_as_damaged() {
    check_stop("P7/canonical__compaction__damaged", "blob-digest");
}

#[test]
fn entry_with_another_length_stops_as_damaged() {
    check_stop("P7/canonical__compaction__damaged", "blob-length");
}

#[test]
fn held_row_stops_as_opaque_term() {
    check_stop("P7/canonical__compaction__held-and-refused", "held");
}

#[test]
fn blob_without_its_units_stops() {
    check_stop("P4/canon-claim-refused", "");
}

#[test]
fn labelling_refused_by_its_width_stops() {
    check_stop("P7/canonical__compaction__held-and-refused", "refused");
}

#[test]
fn hidden_content_is_kept() {
    check("P7/canonical__hidden-kept");
}

/// Compact the single case of `name` and encode its outcome.
fn encoded_outcome(name: &str) -> Vec<u8> {
    let (directory, _) = name.split_once('/').expect("a vector name has a directory");
    let document = corpus(name);
    let case = &document["cases"][0];
    assert!(
        case["output_file"].is_null(),
        "{name} stops and writes no file"
    );
    compacted(directory, case).encode()
}

#[test]
fn terms_frame_over_the_formed_total_stops() {
    // [2, exceeds_capacity (20), present(total_formed (90))]
    assert_eq!(
        encoded_outcome("P7/canonical__compaction__formed-refused"),
        [0x83, 0x02, 0x14, 0x82, 0x02, 0x18, 0x5a],
    );
}

#[test]
fn declaration_over_the_rebuilt_total_stops() {
    // [2, exceeds_capacity (20), present(total_rebuilt (89))]
    assert_eq!(
        encoded_outcome("P7/canonical__compaction__rebuild-refused"),
        [0x83, 0x02, 0x14, 0x82, 0x02, 0x18, 0x59],
    );
}
