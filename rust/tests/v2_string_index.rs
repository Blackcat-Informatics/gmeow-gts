// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The P5 4.6 string index, the P7 3.9b substring probe and the P1 3.1a stored reference against
//! the shared vectors, under each access that a case lists.

#[path = "common/digits.rs"]
mod digits;
#[path = "common/hex_text.rs"]
mod hex_text;
#[path = "common/vectors.rs"]
mod vectors;

use digits::bytes;
use hex_text::hex;
use vectors::{corpus, input_bytes, vector_path};

use gmeow_gts::v2::{
    reader::{
        read_wire_with_trust, ParityCode, PayloadDamage, PayloadRefusal, PayloadState, ReadAccess,
        ReadCapacity, WireFrame, WireRead,
    },
    signature::{HeldKey, SignatureStatus},
    string_index::{select_string_index, unit_keys, Decision, StringTarget, Verdict},
    MalformedReason,
};
use serde_json::Value;

/// The capacity that a case declares for `limits`, at the registry version of its read.
fn capacity(limits: &Value, registry_version: u64) -> ReadCapacity {
    let number = |key: &str| {
        limits[key]
            .as_u64()
            .unwrap_or_else(|| panic!("the capacity declares {key}"))
    };
    ReadCapacity {
        stored_bytes_per_frame: number("stored_bytes_per_frame"),
        decoded_bytes_per_frame: number("decoded_bytes_per_frame"),
        decoded_bytes_per_read: number("decoded_bytes_per_read"),
        items_per_read: number("items_per_read"),
        registry_version,
        access: match limits["access"].as_str() {
            Some("whole") => ReadAccess::Whole,
            Some("forward") => ReadAccess::Forward,
            other => panic!("unknown access {other:?}"),
        },
        labelling_units: number("labelling_units"),
        labelled_lines: number("labelled_lines"),
        labelled_bytes_per_read: number("labelled_bytes_per_read"),
        formed_bytes_per_read: number("formed_bytes_per_read"),
        rebuilt_bytes_per_read: number("rebuilt_bytes_per_read"),
    }
}

/// The capacities that a case lists: one per access, or its single capacity.
fn capacities(case: &Value) -> Vec<&Value> {
    match case["capacities_read"].as_array() {
        Some(limits) => limits.iter().collect(),
        None => vec![&case["capacity"]],
    }
}

/// The trusted keys and held keys that a case offers.
fn keys(case: &Value) -> (Vec<[u8; 32]>, Vec<HeldKey>) {
    let read = &case["read"];
    let identifier = |hex: &Value| -> [u8; 32] {
        bytes(hex.as_str().expect("a hex key identifier"))
            .try_into()
            .expect("a 32-byte key identifier")
    };
    let trusted = read["trusted_keys"]
        .as_array()
        .into_iter()
        .flatten()
        .map(identifier)
        .collect();
    let held = read["held_keys"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|key| HeldKey {
            key_id: identifier(&key[0]),
            algorithm: key[1].as_u64().expect("an algorithm code"),
            public_key: bytes(key[2].as_str().expect("a hex public key")),
        })
        .collect();
    (trusted, held)
}

fn read<'a>(data: &'a [u8], case: &Value, limits: &Value) -> WireRead<'a> {
    let (trusted, held) = keys(case);
    let registry = case["read"]["registry_version"]
        .as_u64()
        .expect("the case declares its registry version");
    read_wire_with_trust(
        data,
        capacity(limits, registry),
        &trusted,
        &held,
        limits["cryptographic_units"]
            .as_u64()
            .expect("the capacity declares the cryptographic credit"),
        None,
    )
    .expect("the case reads within its credit")
}

fn input(directory: &str, file: &str) -> Vec<u8> {
    let path = vector_path(&format!("{directory}/{file}"));
    input_bytes(&path).unwrap_or_else(|| panic!("the input {} is present", path.display()))
}

fn reason_name(reason: MalformedReason) -> &'static str {
    match reason {
        MalformedReason::NotDeterministic => "not_deterministic",
        MalformedReason::WrongType => "wrong_type",
        MalformedReason::WrongLength => "wrong_length",
        MalformedReason::OutOfRange => "out_of_range",
        MalformedReason::UnregisteredValue => "unregistered_value",
        MalformedReason::ForbiddenCombination => "forbidden_combination",
        MalformedReason::UnorderedOrRepeated => "unordered_or_repeated",
        MalformedReason::InconsistentCounts => "inconsistent_counts",
    }
}

fn frame_at<'r, 'a>(read: &'r WireRead<'a>, segment: usize, position: usize) -> &'r WireFrame<'a> {
    read.segments[segment]
        .frames
        .iter()
        .find(|frame| frame.position == position)
        .unwrap_or_else(|| panic!("the segment has a frame at item {position}"))
}

/// The decoded bytes of the ordinary frame `ordinal` of the first segment.
fn unit_of<'r>(read: &'r WireRead<'_>, ordinal: u64) -> &'r [u8] {
    let frame = read.segments[0]
        .frames
        .iter()
        .filter(|frame| !frame.transparent && frame.link.effective_identifier.is_some())
        .nth(usize::try_from(ordinal).expect("a small ordinal"))
        .expect("the target is an ordinary frame");
    match &frame.payload.state {
        PayloadState::Verified(decoded) => decoded,
        other => panic!("the target payload is not verified: {other:?}"),
    }
}

fn scan(data: &[u8], literal: &[u8]) -> Vec<u64> {
    (0..data.len())
        .filter(|&at| data[at..].starts_with(literal))
        .map(|at| at as u64)
        .collect()
}

fn target_of(plan: &Value) -> StringTarget {
    let target = &plan[1];
    StringTarget {
        position: target[0].as_u64().expect("a position"),
        member: (target[1].as_array().expect("an option").len() == 2)
            .then(|| target[1][1].as_u64().expect("a member")),
        name: (
            target[2][0].as_u64().expect("an algorithm"),
            bytes(target[2][1].as_str().expect("a digest")),
        ),
        length: target[3].as_u64().expect("a length"),
    }
}

fn option_name(option: Option<[u8; 32]>) -> Value {
    match option {
        None => serde_json::json!([1]),
        Some(value) => serde_json::json!([2, hex(&value)]),
    }
}

/// The claims of the string indexes of a read as `[position, code, reason]` rows (P7 R10).
fn claims(read: &WireRead<'_>) -> Vec<(u64, String, String)> {
    let segment = &read.segments[0];
    let found = segment.string_indexes(read.reader_registry);
    let mut rows: Vec<(u64, String, String)> = found
        .indexes
        .iter()
        .filter(|index| index.status == Verdict::Contradicted)
        .map(|index| {
            (
                index.position as u64,
                "index_claim_failed".to_owned(),
                "string_index".to_owned(),
            )
        })
        .chain(found.faults.iter().map(|fault| {
            (
                fault.position as u64,
                "malformed_value".to_owned(),
                reason_name(fault.error.reason).to_owned(),
            )
        }))
        .chain(segment.frames.iter().filter_map(|frame| {
            frame.envelope.as_ref().err().map(|error| {
                (
                    frame.position as u64,
                    "malformed_value".to_owned(),
                    reason_name(error.reason).to_owned(),
                )
            })
        }))
        .collect();
    rows.sort();
    rows
}

#[test]
fn unit_keys_are_the_distinct_grams_and_window_minima_in_ascending_order() {
    let corpus = corpus("P5/string-index");
    let mut checked = 0;
    for case in corpus["cases"].as_array().expect("cases") {
        let Some(data) = case["input"]["bytes_hex"].as_str() else {
            continue;
        };
        let keys: Vec<String> = unit_keys(&bytes(data))
            .iter()
            .map(|key| format!("{key:016x}"))
            .collect();
        let expected: Vec<String> = case["result"]["keys"]
            .as_array()
            .expect("keys")
            .iter()
            .map(|key| key.as_str().expect("a key").to_owned())
            .collect();
        assert_eq!(keys, expected, "{}", case["label"]);
        checked += 1;
    }
    assert_eq!(checked, 6, "the corpus lists six unit-key cases");
}

#[test]
fn string_index_cases_hold_under_every_listed_access() {
    let corpus = corpus("P5/string-index");
    let mut checked = 0;
    for case in corpus["cases"].as_array().expect("cases") {
        if case.get("read").is_none() {
            continue;
        }
        let label = case["label"].as_str().expect("a label");
        let data = input("P5", case["input_file"].as_str().expect("an input file"));
        let evidence_data = input(
            "P5",
            case["evidence_file"]
                .as_str()
                .or(case["input_file"].as_str())
                .expect("an input file"),
        );
        let expected = &case["result"];
        for limits in capacities(case) {
            let label = format!("{label}/{}", limits["access"]);
            let wire = read(&data, case, limits);
            let evidence = read(&evidence_data, case, limits);
            check_item(&wire, expected, &label);
            if expected["continue_fold"].as_bool() == Some(true) {
                assert!(
                    wire.segments[0]
                        .frames
                        .iter()
                        .all(|frame| !frame.unknown_type_stops_fold),
                    "{label}: the fold continues past the frame"
                );
            }
            if let Some(items) = expected["verified_items"].as_array() {
                let verified: Vec<u64> = wire.segments[0]
                    .string_indexes(wire.reader_registry)
                    .indexes
                    .iter()
                    .filter(|index| index.status == Verdict::Verified)
                    .map(|index| index.position as u64)
                    .collect();
                let items: Vec<u64> = items.iter().filter_map(Value::as_u64).collect();
                assert_eq!(verified, items, "{label}: verified items");
            }
            if let Some(rows) = expected["findings_by_item"].as_array() {
                let rows: Vec<(u64, String, String)> = rows
                    .iter()
                    .map(|row| {
                        (
                            row[0].as_u64().expect("a position"),
                            row[1].as_str().expect("a code").to_owned(),
                            row[2].as_str().expect("a reason").to_owned(),
                        )
                    })
                    .collect();
                assert_eq!(claims(&wire), rows, "{label}: claims by item");
            }
            check_plans(&data, &wire, &evidence, expected, limits, &label);
            checked += 1;
        }
    }
    assert_eq!(checked, 22, "eleven cases under two accesses each");
}

fn check_item(wire: &WireRead<'_>, expected: &Value, label: &str) {
    let Some(item) = expected["item"].as_u64() else {
        return;
    };
    let item = usize::try_from(item).expect("a small item");
    let frame = frame_at(wire, 0, item);
    let found = wire.segments[0].string_indexes(wire.reader_registry);
    let index = found.indexes.iter().find(|index| index.position == item);
    if let Some(claim) = expected["claim"].as_str() {
        let want = match claim {
            "verified" => Verdict::Verified,
            "unverified" => Verdict::Unverified,
            "contradicted" => Verdict::Contradicted,
            other => panic!("unknown claim {other}"),
        };
        assert_eq!(index.map(|index| index.status), Some(want), "{label}");
    }
    if expected["fold"].as_str() == Some("not_content") {
        assert!(index.is_some(), "{label}: an admitted index folds nothing");
    }
    if let Some(fold) = expected["fold"].as_array() {
        // An earlier reader leaves the frame to the unknown-type rule: no index is admitted.
        assert_eq!(fold[0], "opaque", "{label}");
        assert!(index.is_none(), "{label}: an opaque frame admits no index");
    }
    if expected["signature"].as_str() == Some("valid") {
        let first = frame.signatures.first().expect("the index is signed");
        assert_eq!(first.status, SignatureStatus::Valid, "{label}");
    }
    match expected["finding"][0].as_str() {
        Some("exceeds_capacity") => assert!(
            matches!(
                frame.payload.state,
                PayloadState::Unchecked(PayloadRefusal::DecodedSize(_))
            ),
            "{label}: the payload exceeds the capacity"
        ),
        Some("index_claim_failed") => assert_eq!(
            index.map(|index| index.status),
            Some(Verdict::Contradicted),
            "{label}"
        ),
        Some("unknown_enumeration_value") => {
            assert!(
                frame.envelope.is_ok() && index.is_none(),
                "{label}: the frame type is unknown to the reader"
            );
        }
        _ => assert!(
            !found.faults.iter().any(|fault| fault.position == item)
                && index.is_none_or(|index| index.status != Verdict::Contradicted),
            "{label}: the item has no finding"
        ),
    }
}

fn check_plans(
    data: &[u8],
    wire: &WireRead<'_>,
    evidence: &WireRead<'_>,
    expected: &Value,
    limits: &Value,
    label: &str,
) {
    let literal_limit = limits["decoded_bytes_per_frame"]
        .as_u64()
        .expect("the frame limit");
    let mut scans = Vec::new();
    for (number, row) in expected["plans"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
    {
        let literal = bytes(row["literal_hex"].as_str().expect("a literal"));
        let target = target_of(&row["plan"]);
        let plan = select_string_index(
            data,
            evidence,
            0,
            &target,
            &literal,
            row["probe_limit"].as_u64().expect("a probe limit"),
            literal_limit,
        );
        let decision = match plan.decision {
            Decision::Exclude => "exclude",
            Decision::Possible => "possible",
            Decision::Unknown => "unknown",
        };
        assert_eq!(row["plan"][0], decision, "{label} plan {number}");
        assert_eq!(
            row["plan"][2],
            option_name(plan.index),
            "{label} plan {number}: index"
        );
        assert_eq!(
            row["plan"][3],
            option_name(plan.signer),
            "{label} plan {number}: signer"
        );
        if expected.get("scan_offsets").is_some() {
            scans.push(scan(unit_of(wire, target.position), &literal));
        }
    }
    if let Some(offsets) = expected["scan_offsets"].as_array() {
        let offsets: Vec<Vec<u64>> = offsets
            .iter()
            .map(|row| {
                row.as_array()
                    .expect("offsets")
                    .iter()
                    .filter_map(Value::as_u64)
                    .collect()
            })
            .collect();
        assert_eq!(scans, offsets, "{label}: scan offsets");
    }
    if let Some(order) = expected["stream_order"].as_array() {
        let literal = bytes(
            expected["plans"][0]["literal_hex"]
                .as_str()
                .expect("a literal"),
        );
        let joined: Vec<u8> = order
            .iter()
            .flat_map(|at| {
                let at = usize::try_from(at.as_u64().expect("a plan")).expect("small");
                unit_of(wire, target_of(&expected["plans"][at]["plan"]).position).to_vec()
            })
            .collect();
        let offsets: Vec<u64> = expected["stream_match_offsets"]
            .as_array()
            .expect("offsets")
            .iter()
            .filter_map(Value::as_u64)
            .collect();
        assert_eq!(scan(&joined, &literal), offsets, "{label}: stream matches");
    }
}

#[test]
fn a_probe_decides_nothing_for_bytes_that_the_evidence_is_not_of() {
    let corpus = corpus("P5/string-index");
    let case = corpus["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .find(|case| case["label"] == "plain")
        .expect("the plain case");
    let data = input("P5", "string-index.plain.bin");
    let limits = &case["capacity"];
    let wire = read(&data, case, limits);
    let row = &case["result"]["plans"][0];
    let target = target_of(&row["plan"]);
    let literal = bytes(row["literal_hex"].as_str().expect("a literal"));
    let limit = limits["decoded_bytes_per_frame"].as_u64().expect("limit");
    let mut changed = data.clone();
    changed.push(b' ');
    let own = select_string_index(&data, &wire, 0, &target, &literal, 1, limit);
    let other = select_string_index(&changed, &wire, 0, &target, &literal, 1, limit);
    assert_eq!(own.decision, Decision::Exclude);
    assert_eq!(other.decision, Decision::Unknown);
    let mut wrong = target;
    wrong.length += 1;
    let named = select_string_index(&data, &wire, 0, &wrong, &literal, 1, limit);
    assert_eq!(named.decision, Decision::Unknown);
}

#[test]
fn a_stored_reference_takes_the_payload_of_an_earlier_frame_of_its_segment() {
    let corpus = corpus("P1/payload-reference");
    let mut checked = 0;
    for case in corpus["cases"].as_array().expect("cases") {
        let label = case["label"].as_str().expect("a label");
        if matches!(label, "parity" | "repair") {
            continue;
        }
        let data = input("P1", case["input_file"].as_str().expect("an input file"));
        let expected = &case["result"];
        for limits in capacities(case) {
            let wire = read(&data, case, limits);
            let segment = expected["segment"]
                .as_u64()
                .map_or(0, |at| usize::try_from(at).expect("a small segment"));
            let item = expected["item"]
                .as_u64()
                .map_or(2, |at| usize::try_from(at).expect("a small item"));
            let frame = frame_at(&wire, segment, item);
            let label = format!("{label}/{}", limits["access"]);
            match (&expected["payload"], &frame.payload.state) {
                (Value::String(state), PayloadState::Verified(decoded)) => {
                    assert_eq!(state, "verified", "{label}");
                    assert_eq!(frame.payload.stored_matches, None, "{label}");
                    if let Some(want) = expected["decoded_hex"].as_str() {
                        assert_eq!(hex(decoded), want, "{label}");
                    }
                }
                (Value::String(state), PayloadState::Damaged(damage)) => {
                    assert_eq!(state, "damaged", "{label}");
                    let want = match expected["finding"][1].as_str() {
                        Some("reference_target") => PayloadDamage::ReferenceTarget,
                        Some("payload_digest") => PayloadDamage::PayloadDigest,
                        Some("decoded_length") => PayloadDamage::DecodedLength,
                        other => panic!("{label}: unexpected damage {other:?}"),
                    };
                    assert_eq!(*damage, want, "{label}");
                }
                (Value::Array(want), PayloadState::Unchecked(refusal)) => {
                    assert_eq!(want[0], "unchecked", "{label}");
                    let name = match refusal {
                        PayloadRefusal::UnknownCodec => "unknown_codec",
                        PayloadRefusal::StoredSize(_)
                        | PayloadRefusal::DecodedSize(_)
                        | PayloadRefusal::TotalDecoded(_) => "exceeds_capacity",
                        PayloadRefusal::NestingDepth(_) => "nesting_depth",
                    };
                    assert_eq!(want[1], name, "{label}");
                }
                (want, state) => panic!("{label}: expected {want}, found {state:?}"),
            }
            checked += 1;
        }
    }
    assert_eq!(checked, 13, "the corpus lists thirteen cases to read");
}

/// The parity case verifies a referring frame through its parity stream, and the repair case
/// replaces the damaged target with the repaired copy that the vector hashes and reads back.
#[test]
fn the_parity_and_repair_cases_match_the_vector() {
    use sha2::{Digest, Sha256};
    let corpus = corpus("P1/payload-reference");
    let cases = corpus["cases"].as_array().expect("cases");
    let case = |label: &str| {
        cases
            .iter()
            .find(|case| case["label"] == label)
            .unwrap_or_else(|| panic!("the {label} case"))
    };

    let parity = case("parity");
    let data = input("P1", parity["input_file"].as_str().expect("an input file"));
    let wire = read(&data, parity, &parity["capacity"]);
    let expected = &parity["result"];
    match &frame_at(&wire, 0, 2).payload.state {
        PayloadState::Verified(decoded) => {
            assert_eq!(
                hex(decoded),
                expected["decoded_hex"],
                "parity: decoded bytes"
            );
        }
        other => panic!("parity: expected verified, found {other:?}"),
    }
    assert!(
        !wire.segments[0]
            .parity_findings
            .iter()
            .any(|finding| finding.code == ParityCode::ParityMismatch),
        "parity: the stream verifies without a mismatch",
    );

    let repair = case("repair");
    let data = input("P1", repair["input_file"].as_str().expect("an input file"));
    let expected = &repair["result"];
    let wire = read(&data, repair, &repair["capacity"]);
    assert!(
        matches!(
            frame_at(&wire, 0, 1).payload.state,
            PayloadState::Damaged(_)
        ),
        "repair: the target payload is damaged",
    );
    let repaired = wire.repaired_copy.as_ref().expect("a repaired copy");
    assert_eq!(
        hex(&Sha256::digest(repaired)),
        expected["repaired_sha256"],
        "repair: the copy hashes to the vector",
    );
    let fresh = read(repaired, repair, &repair["capacity"]);
    assert!(
        matches!(
            frame_at(&fresh, 0, 2).payload.state,
            PayloadState::Verified(_)
        ),
        "repair: the repaired reference verifies",
    );
}

#[test]
fn zero_body_exclusion_names_the_plain_row() {
    // Plan 0 of the plain case is a valid exclusion whose exhaustive scan finds nothing:
    // the decision is exclude with a named signer, and the target unit has no occurrence.
    let corpus = corpus("P5/string-index");
    let case = corpus["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .find(|case| case["label"] == "plain")
        .expect("the plain case");
    let data = input("P5", case["input_file"].as_str().expect("an input file"));
    let limits = &case["capacity"];
    let wire = read(&data, case, limits);
    let row = &case["result"]["plans"][0];
    assert_eq!(row["plan"][0], "exclude");
    let literal = bytes(row["literal_hex"].as_str().expect("a literal"));
    let target = target_of(&row["plan"]);
    let plan = select_string_index(
        &data,
        &wire,
        0,
        &target,
        &literal,
        row["probe_limit"].as_u64().expect("a probe limit"),
        limits["decoded_bytes_per_frame"]
            .as_u64()
            .expect("the frame limit"),
    );
    assert!(matches!(plan.decision, Decision::Exclude));
    assert!(plan.signer.is_some(), "the exclusion names its signer");
    assert_eq!(
        scan(unit_of(&wire, target.position), &literal),
        Vec::<u64>::new()
    );
}
