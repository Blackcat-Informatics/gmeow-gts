// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The work budget of a read (P7 section 2.2) and its complete result against the shared vectors.
//!
//! The key-input schedule (tag 9), the signature verifications (tag 5) and the labelling runs of a
//! P3 fold (tags 3 and 4) are charged by this engine. A case that records a `read_stopped` is
//! compared byte for byte. A case that records a complete read is compared byte for byte with the
//! `read_result` that the P7 encoder gives, unless the read holds a feature whose fields the reader
//! does not yet decide: the encoder then refuses it, and the case is counted as not checked.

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

use std::{cell::Cell, fmt::Write as _, fs};

use gmeow_gts::v2::{
    budget::ReadStopped,
    file_result::{
        encode_read_result, source_index_claims, summary_claims, Claim, ReadAccess, ResultCapacity,
        ResultError,
    },
    reader::{read_wire_with_inputs, Opener, ReadCapacity, ReadInputError},
    sealing::{RecipientKey, SealingInput, SegmentKey},
    signature::{HeldKey, KeyInputs},
    source_index::SourceIndexClaim,
    summary::{ClaimVerdict, SummaryClaims},
};
use serde_json::Value;

/// The names, as `<directory>/<file>`, of the JSON vectors of `directory` whose file names start
/// with `prefix`, in name order.
fn vector_names(directory: &str, prefix: &str) -> Vec<String> {
    let path = vector_path(directory);
    let mut names: Vec<String> = fs::read_dir(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
        .map(|entry| {
            entry
                .expect("a directory entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|file| file.starts_with(prefix) && has_json_extension(file))
        .map(|file| format!("{directory}/{}", file.trim_end_matches(".json")))
        .collect();
    names.sort();
    names
}

fn identifier(hex: &Value) -> [u8; 32] {
    bytes(hex.as_str().expect("a hex key identifier"))
        .try_into()
        .expect("a 32-byte key identifier")
}

/// The trusted identifiers and held keys that a case declares, in the order it lists them.
fn key_inputs(case: &Value) -> (Vec<[u8; 32]>, Vec<HeldKey>) {
    let read = &case["read"];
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
        .map(|entry| {
            // A held key is written as `[key_id, algorithm, public_key]` or as an object.
            let (key_id, algorithm, public_key) = if entry.is_object() {
                (&entry["key_id"], &entry["algorithm"], &entry["public_key"])
            } else {
                (&entry[0], &entry[1], &entry[2])
            };
            HeldKey {
                key_id: identifier(key_id),
                algorithm: algorithm.as_u64().expect("a signature algorithm"),
                public_key: bytes(public_key.as_str().expect("a hex public key")),
            }
        })
        .collect();
    (trusted, held)
}

/// The segment keys and recipient keys of the `sealing_input` that a case declares, in the order it
/// lists them. A case with no `read` object reads with no sealing input.
fn sealing_inputs(case: &Value) -> (Vec<SegmentKey>, Vec<RecipientKey>) {
    let input = &case["read"]["sealing_input"];
    let segment_keys = input["segment_keys"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|entry| {
            // A segment key is written as `[key_id, segment_key]` or as an object.
            let (key_id, segment_key) = if entry.is_object() {
                (&entry["key_id"], &entry["segment_key"])
            } else {
                (&entry[0], &entry[1])
            };
            SegmentKey {
                key_id: identifier(key_id),
                segment_key: identifier(segment_key),
            }
        })
        .collect();
    let recipient_keys = input["recipient_keys"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|entry| RecipientKey {
            suite: entry["suite"].as_u64().expect("a key-wrap suite"),
            recipient_key_id: identifier(&entry["recipient_key_id"]),
            seed: identifier(&entry["seed"]),
        })
        .collect();
    (segment_keys, recipient_keys)
}

/// The registry version that a case reads at: the one its recorded `read_result` claims, and 2
/// for a case that records no result.
fn read_version(case: &Value) -> u64 {
    case["read_result"].as_str().map_or(2, |recorded| {
        recorded_claim(&bytes(recorded)).registry_version
    })
}

fn capacity(case: &Value, access: ReadAccess) -> ReadCapacity {
    ReadCapacity {
        access,
        stored_bytes_per_frame: declared(case, "stored_bytes_per_frame"),
        decoded_bytes_per_frame: declared(case, "decoded_bytes_per_frame"),
        decoded_bytes_per_read: declared(case, "decoded_bytes_per_read"),
        items_per_read: declared(case, "items_per_read"),
        registry_version: read_version(case),
        labelling_units: declared(case, "labelling_units"),
        labelled_lines: declared(case, "labelled_lines"),
        labelled_bytes_per_read: declared(case, "labelled_bytes_per_read"),
        formed_bytes_per_read: declared(case, "formed_bytes_per_read"),
        rebuilt_bytes_per_read: declared(case, "rebuilt_bytes_per_read"),
    }
}

/// Whether the reader of a case holds the reference encoder of P7 4.4: as the case's `read`
/// declares it, and otherwise as this build links it: libzstd 1.5.7 on every target but wasm32
/// (the rule of the conformance work list).
fn holds_reference_encoder(case: &Value) -> bool {
    case["read"]["holds_reference_encoder"]
        .as_bool()
        .unwrap_or(cfg!(not(target_arch = "wasm32")))
}

/// The implementation claim that a case records: the `readers` and `registry_version` fields and
/// the profiles of its `read_result`, which a comparison keeps equal (P7-10).
fn recorded_claim(recorded: &[u8]) -> Claim {
    let record: ciborium::value::Value =
        ciborium::from_reader(recorded).expect("the recorded read result is CBOR");
    let fields = record.as_array().expect("a read result is an array");
    let code = |index: usize| {
        u64::try_from(fields[index].as_integer().expect("a claim code"))
            .expect("a claim code is unsigned")
    };
    let profiles = fields[2]
        .as_array()
        .expect("the profiles of a read result")
        .iter()
        .map(|entry| {
            let pair = entry.as_array().expect("a profile with its checks");
            let number = |value: &ciborium::value::Value| {
                u64::try_from(value.as_integer().expect("a profile number"))
                    .expect("an unsigned profile number")
            };
            (number(&pair[0]), number(&pair[1]))
        })
        .collect();
    Claim {
        readers: code(0),
        registry_version: code(1),
        profiles,
        holds_reference_encoder: false,
    }
}

/// The outcome of one read of a case: its stop, or the encoding of its result, which the encoder
/// refuses for a read it does not judge.
struct Read {
    stopped: Option<ReadStopped>,
    result: Result<Vec<u8>, ResultError>,
}

/// The `length` of an `input_cut`, in bytes.
fn declared_length(cut: &Value) -> usize {
    usize::try_from(cut["length"].as_u64().expect("the cut length")).expect("a length in memory")
}

/// The forward case can state the public key inputs only in field 5 of
/// `read_result`. No file outcome or signature judgement enters the read.
fn recorded_keys(recorded: &str) -> (Vec<[u8; 32]>, Vec<HeldKey>) {
    use ciborium::value::Value as Cbor;
    let record: Cbor =
        ciborium::from_reader(bytes(recorded).as_slice()).expect("the recorded claim is CBOR");
    let inputs = record.as_array().expect("a read result")[5]
        .as_array()
        .expect("key inputs");
    let key = |item: &Cbor| {
        item.as_bytes()
            .expect("key id")
            .as_slice()
            .try_into()
            .expect("32 bytes")
    };
    let trusted = inputs[0]
        .as_array()
        .expect("trusted keys")
        .iter()
        .map(key)
        .collect();
    let held = inputs[1]
        .as_array()
        .expect("held keys")
        .iter()
        .map(|item| {
            let fields = item.as_array().expect("a held key");
            HeldKey {
                key_id: key(&fields[0]),
                algorithm: u64::try_from(fields[1].as_integer().expect("algorithm"))
                    .expect("unsigned code"),
                public_key: fields[2].as_bytes().expect("public key").clone(),
            }
        })
        .collect();
    (trusted, held)
}

/// Reproduce a stated byte edit and verify it before passing the bytes to the reader.
fn edited_input(directory: &str, edit: &Value) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let file = edit["file"].as_str().expect("a source file");
    let mut raw = input_bytes(&vector_path(&format!("{directory}/{file}")))
        .expect("the source input of a byte edit");
    assert_eq!(
        edit["edit"],
        "Keep bytes [0, 3540), then append the opener from bytes [0, 11) of the same file."
    );
    raw.truncate(3540);
    raw.extend_from_within(..11);
    assert_eq!(raw.len(), declared_length(edit));
    assert_eq!(
        &Sha256::digest(&raw)[..],
        bytes(edit["sha256"].as_str().expect("the digest of the edit"))
    );
    raw
}

fn read_bytes(directory: &str, case: &Value) -> Option<Vec<u8>> {
    if case["input_edit"].is_object() {
        return Some(edited_input(directory, &case["input_edit"]));
    }
    if let Some(file) = case["input_file"].as_str() {
        return input_bytes(&vector_path(&format!("{directory}/{file}")));
    }
    let cut = &case["input_cut"];
    let mut raw = input_bytes(&vector_path(cut["file"].as_str()?))?;
    raw.truncate(declared_length(cut));
    Some(raw)
}

/// Read one case of a vector named `<directory>/<file>` with its declared credits and key inputs.
fn read_case(
    name: &str,
    case: &Value,
    signal: Option<&dyn Fn() -> bool>,
    access: ReadAccess,
) -> Read {
    let (directory, _) = name.split_once('/').expect("a vector name has a directory");
    let Some(raw) = read_bytes(directory, case) else {
        return Read {
            stopped: None,
            result: Err(ResultError::Unsupported("an input that ABSENT.md lists")),
        };
    };
    let (trusted, held) = match (
        access,
        case["read"].is_object(),
        case["read_result"].as_str(),
    ) {
        (ReadAccess::Forward, false, Some(recorded)) => recorded_keys(recorded),
        _ => key_inputs(case),
    };
    let (segment_keys, recipient_keys) = sealing_inputs(case);
    let inputs = KeyInputs {
        trusted_keys: &trusted,
        held_keys: &held,
        sealing: SealingInput {
            segment_keys: &segment_keys,
            recipient_keys: &recipient_keys,
        },
    };
    let cryptographic_units = declared(case, "cryptographic_units");
    let read = match read_wire_with_inputs(
        &raw,
        capacity(case, access),
        &inputs,
        cryptographic_units,
        signal,
    ) {
        Ok(read) => read,
        Err(ReadInputError::Stopped(stop)) => {
            return Read {
                stopped: Some(stop.read_stopped()),
                result: Err(ResultError::Unsupported(
                    "a read that ended with read_stopped",
                )),
            }
        }
        Err(error) => panic!("{name}: the case reads at its recorded registry version: {error}"),
    };
    if access == ReadAccess::Forward {
        assert!(
            read.file_fold.is_none(),
            "{name}: forward access labels no file"
        );
        assert!(
            read.segments.iter().all(|segment| segment.fold.is_none()),
            "{name}: forward access labels no segment"
        );
    }
    check_sealed_outcomes(name, case, &read);
    let result = match case["read_result"].as_str() {
        Some(recorded) => encode_read_result(
            &read,
            &Claim {
                holds_reference_encoder: holds_reference_encoder(case),
                ..recorded_claim(&bytes(recorded))
            },
            &ResultCapacity {
                read: capacity(case, access),
                cryptographic_units,
                rebuilt_bytes_per_read: declared(case, "rebuilt_bytes_per_read"),
                formed_bytes_per_read: declared(case, "formed_bytes_per_read"),
            },
            &inputs,
        ),
        None => Err(ResultError::Unsupported("a case that records no result")),
    };
    Read {
        stopped: None,
        result,
    }
}

/// Whether a case reads with the access `forward`.
fn is_forward(case: &Value) -> bool {
    case["capacity"]["access"] == "forward"
}

/// The outcome of the cases of one vector file.
#[derive(Debug, Default)]
struct Tally {
    total: usize,
    matched: usize,
    not_checked: usize,
    failures: Vec<String>,
    /// The label and the wording of each case that the check does not compare.
    skipped: Vec<(String, String)>,
    /// The label and the wording of each case whose computed outcome is not the recorded one.
    differing: Vec<(String, String)>,
}

/// Compare each case with its recording: a case that records a `read_stopped` with the stop that
/// the read computes, and a case that records a complete read with the `read_result` that the
/// encoder gives. A read that the encoder does not judge is counted as not checked.
fn tally_vector(name: &str, access: ReadAccess) -> Tally {
    let document = corpus(name);
    let cases: Vec<&Value> = document["cases"]
        .as_array()
        .expect("the cases of the vector")
        .iter()
        .filter(|case| access == ReadAccess::Whole || is_forward(case))
        .collect();
    assert!(!cases.is_empty(), "{name} has cases");
    let mut tally = Tally {
        total: cases.len(),
        ..Tally::default()
    };
    for case in cases {
        let label = case["label"].as_str().expect("a case label");
        if access == ReadAccess::Whole && case["input_edit"].is_object() {
            // The corpus states such an input as a prose edit of a stored file, not as bytes.
            tally.not_checked += 1;
            tally.skipped.push((
                label.to_owned(),
                "an input that is a stated edit of a corpus file".to_owned(),
            ));
            continue;
        }
        let read = read_case(name, case, None, access);
        if let Some(expected) = case["read_stopped"].as_str() {
            let expected = bytes(expected);
            let computed = read.stopped.map(ReadStopped::encode);
            if computed.as_deref() == Some(expected.as_slice()) {
                tally.matched += 1;
            } else {
                let computed =
                    computed.map_or_else(|| "a complete read".to_owned(), |bytes| hex(&bytes));
                tally.differing.push((
                    label.to_owned(),
                    "the computed stop is not the recorded stop".to_owned(),
                ));
                tally.failures.push(format!(
                    "{label:?}: expected read_stopped {}, computed {computed}",
                    hex(&expected)
                ));
            }
            continue;
        }
        let Some(recorded) = case["read_result"].as_str() else {
            tally.not_checked += 1;
            tally
                .skipped
                .push((label.to_owned(), "the case records no result".to_owned()));
            continue;
        };
        let expected = bytes(recorded);
        match (read.stopped, read.result) {
            (Some(stopped), _) => {
                tally.differing.push((
                    label.to_owned(),
                    "the computed stop is not the recorded stop".to_owned(),
                ));
                tally.failures.push(format!(
                    "{label:?}: expected a read_result, computed {}",
                    hex(&stopped.encode())
                ));
            }
            (None, Ok(computed)) if equal_results(&computed, &expected) => tally.matched += 1,
            (None, Ok(computed)) => {
                tally.differing.push((
                    label.to_owned(),
                    "the computed result is not the recorded result".to_owned(),
                ));
                tally.failures.push(format!(
                    "{label:?}: expected read_result {}, computed {}",
                    hex(&expected),
                    hex(&computed)
                ));
            }
            (None, Err(error)) => {
                tally.not_checked += 1;
                tally.skipped.push((label.to_owned(), error.to_string()));
            }
        }
    }
    tally
}

/// Whether two encoded `read_result`s are equal under P7 READ RESULT EQUALITY, which excludes the
/// payload of the byte string of a `first_generation` file result: that payload is the
/// first-generation reader's own result (P9-3), recorded in the vector from one such reader.
fn equal_results(computed: &[u8], expected: &[u8]) -> bool {
    use ciborium::value::Value as Cbor;
    fn first_generation(value: &Cbor) -> bool {
        matches!(value, Cbor::Array(file)
            if file.len() == 2 && file[0] == Cbor::from(1) && matches!(file[1], Cbor::Bytes(_)))
    }
    if computed == expected {
        return true;
    }
    let (Ok(Cbor::Array(mut computed)), Ok(Cbor::Array(expected))) = (
        ciborium::from_reader::<Cbor, _>(computed),
        ciborium::from_reader::<Cbor, _>(expected),
    ) else {
        return false;
    };
    match (computed.get(6), expected.get(6)) {
        (Some(left), Some(right)) if first_generation(left) && first_generation(right) => {
            computed[6] = right.clone();
            computed == expected
        }
        _ => false,
    }
}

/// Check that each case of a budget vector stops with its recorded `read_stopped`, or completes
/// when the vector records a result.
fn check_stops_as_recorded(name: &str) {
    let document = corpus(name);
    let cases = document["cases"]
        .as_array()
        .expect("the cases of the vector");
    assert!(!cases.is_empty(), "{name} has cases");
    for case in cases {
        let label = case["label"].as_str().expect("a case label");
        let stop = read_case(name, case, None, ReadAccess::Whole).stopped;
        match case["read_stopped"].as_str() {
            Some(expected) => assert_eq!(
                stop.map(ReadStopped::encode),
                Some(bytes(expected)),
                "{name}: {label}"
            ),
            None => assert_eq!(stop, None, "{name}: {label} completes"),
        }
    }
}

/// What a check of named vectors asserts about the cases that it does not compare.
#[derive(Clone, Copy, Default)]
struct Known<'a> {
    /// Whether the check reads the cases that declare the access `forward`, with that access,
    /// instead of every case with the access `whole`.
    forward: bool,
    /// Every case that the check does not compare, by `<vector>#<label>` and grouped by the wording
    /// of its outcome: a read that the encoder does not decide gives its not-decided wording, and a
    /// case whose computed outcome is not the recorded one gives the wording of its difference. The
    /// check fails on a case that is not listed, on a listed case whose wording differs and on a
    /// listed case that is now decided and equal to the recording.
    outcomes: &'a [(&'a str, &'a [&'a str])],
}

/// Check every named vector. The report states, for each file, its total, matched, failed and
/// not-checked case counts, and the expected and computed value of each failure. A case that is not
/// compared is listed by name with its wording in `known`, so that a repaired gap must leave the
/// list.
fn check_vectors(names: &[String], known: Known<'_>) {
    let mut report = String::new();
    let mut actual: Vec<String> = Vec::new();
    for name in names {
        let tally = tally_vector(
            name,
            if known.forward {
                ReadAccess::Forward
            } else {
                ReadAccess::Whole
            },
        );
        writeln!(
            report,
            "{name}: total {}, matched {}, failed {}, not checked {}",
            tally.total,
            tally.matched,
            tally.failures.len(),
            tally.not_checked,
        )
        .expect("a String accepts text");
        for failure in &tally.failures {
            writeln!(report, "  {failure}").expect("a String accepts text");
        }
        for (label, wording) in tally.skipped.iter().chain(&tally.differing) {
            writeln!(report, "  {label:?}: {wording}").expect("a String accepts text");
            actual.push(format!("{name}#{label} => {wording}"));
        }
    }
    let mut expected: Vec<String> = known
        .outcomes
        .iter()
        .flat_map(|(wording, keys)| keys.iter().map(move |key| format!("{key} => {wording}")))
        .collect();
    expected.sort();
    actual.sort();
    let mut failing = false;
    for line in actual.iter().filter(|line| !expected.contains(line)) {
        failing = true;
        writeln!(report, "not compared and not asserted: {line}").expect("a String accepts text");
    }
    for line in expected.iter().filter(|line| !actual.contains(line)) {
        failing = true;
        writeln!(
            report,
            "asserted as not compared but compared or different: {line}"
        )
        .expect("a String accepts text");
    }
    if failing {
        for line in &actual {
            writeln!(report, "compared outcome: {line}").expect("a String accepts text");
        }
    }
    assert!(!failing, "{report}");
}

/// The cases of each check that the check does not compare, by `<vector>#<label>`, grouped by the
/// wording of the outcome (see [`Known::outcomes`]). A case that records no result in its document
/// has nothing to compare. The two cases that differ record, for a fold with no line and no record,
/// a `content_digest` other than the digest of the empty sequence that `L1` states (P3 8.1).
const SEALED_OUTCOMES: &[(&str, &[&str])] = &[
    (
        "the case records no result",
        &[
            "P8/p8-input-precedence#",
            "P8/p8-members-layout-cut#",
            "P8/p8-members-layout-missing#absent",
            "P8/p8-members-layout-missing#after-next-pack",
            "P8/p8-members-layout-missing#boundary-fits",
            "P8/p8-members-layout-missing#clear-between",
            "P8/p8-members-layout-pass#",
        ],
    ),
    (
        "the computed result is not the recorded result",
        &[
            "P8/p8-members-first-below-boundary#",
            "P8/p8-members-first-names-neighbour#",
        ],
    ),
];

const P7_SEALED_OUTCOMES: &[(&str, &[&str])] = &[(
    "the case records no result",
    &["P7/idx-sealed#", "P7/idx-sealed#version-1-reader"],
)];

const P9_READ_OUTCOMES: &[(&str, &[&str])] = &[];

/// INVARIANT: each key-input debit (tag 9) and each signature verification (tag 5) is taken from the
/// cryptographic credit before its operation, so a read stops at the first debit the credit cannot
/// cover, with that stage's tag (P7 2.2, DEBIT ORDER AND REFUSAL).
#[test]
fn a_signature_read_stops_at_the_debit_the_cryptographic_credit_cannot_cover() {
    check_stops_as_recorded("P7/read__budget__signature");
}

/// INVARIANT: every verification of a repeated signer is debited 68 units at stage 5 before it runs,
/// and the read stops at the first verification the remaining credit cannot cover (P7 2.2).
#[test]
fn repeated_signatures_stop_at_the_first_verification_the_credit_cannot_cover() {
    check_stops_as_recorded("P7/read__budget__signatures-repeated");
}

/// INVARIANT: the credit that covers the worked example of the cryptographic credit reads the file
/// whole, and its result records the sealed pack that no member index follows as an
/// `index_claim_failed` with the reason `sealed_members` at the pack, beside its `unreferenced_unit`
/// (P8 8.3, P8-45; P7 2.2).
#[test]
fn the_sealed_example_reads_as_recorded_at_the_credit_that_covers_it() {
    check_vectors(
        &["P7/read__budget__sealed-example".to_owned()],
        Known::default(),
    );
}

/// INVARIANT: a caller signal observed at a failed debit's observation point ends the read as
/// `cancelled`, never as `budget` (P7 2.2, CALLER CANCELLATION).
#[test]
fn a_signal_observed_at_a_failed_debit_reports_cancelled_and_not_budget() {
    let document = corpus("P7/read__budget__signatures-repeated");
    let cases = document["cases"]
        .as_array()
        .expect("the cases of the vector");
    let case = cases
        .iter()
        .find(|case| case["label"] == "credit-0")
        .expect("the zero-credit case");
    // The observation before the first debit is the first observation; the signal is seen at the
    // second, which is the observation point of the failing tag-9 debit.
    let observations = Cell::new(0_u32);
    let signal = || {
        observations.set(observations.get() + 1);
        observations.get() >= 2
    };
    assert_eq!(
        read_case(
            "P7/read__budget__signatures-repeated",
            case,
            Some(&signal),
            ReadAccess::Whole,
        )
        .stopped,
        Some(ReadStopped::Cancelled)
    );
}

/// INVARIANT: the fold of one quad debits its own fold at stage 3 and the labelled set of the file
/// at stage 4 in that order, and stops at the first debit that the labelling credit cannot cover
/// (P7 2.2, L1 8.6).
#[test]
fn a_one_quad_read_stops_at_the_labelling_debit_the_credit_cannot_cover() {
    check_vectors(&["P7/read__budget__one-quad".to_owned()], Known::default());
}

/// INVARIANT: every structural index case is checked at its recorded registry version,
/// including false claims, a malformed payload and an unknown frame type. A claim that
/// disagrees reports its P5 reason exactly once.
#[test]
fn every_structural_index_vector_reads_at_its_recorded_version() {
    let mut names: Vec<String> = vector_names("P5", "structural-index-");
    assert_eq!(
        names.len(),
        4,
        "the four structural index vectors: {names:?}"
    );
    names.push("P5/index-each-claim".to_owned());
    check_vectors(&names, Known::default());
    let name = "P7/idx-structural-index";
    let vector = corpus(name);
    let mut compared = 0;
    for case in vector["cases"].as_array().unwrap() {
        if case["capacity"]["access"] == "whole" {
            let read = read_case(name, case, None, ReadAccess::Whole);
            assert_eq!(read.stopped, None);
            assert_eq!(
                read.result.unwrap(),
                bytes(case["read_result"].as_str().unwrap())
            );
            compared += 1;
        }
    }
    assert_eq!(compared, 2);
}

/// INVARIANT: a frame with a broken link whose payload check gives `malformed_value` with
/// `codec_constraint` has no `chain_break` beside it (P1-62).
#[test]
fn a_codec_constraint_withholds_the_finding_of_a_broken_link() {
    let names = ["P1/chain-break-withheld-codec-constraint".to_owned()];
    check_vectors(&names, Known::default());
}

/// INVARIANT: every labelling vector of P3 (its guaranteed, limit, size, weight and lowering
/// cases) and of P7 stops with the recorded labelling stop or gives the recorded `read_result` byte
/// for byte (P3 6.4, P7 1.1 and 2.2, L1 8.6).
#[test]
fn every_labelling_vector_stops_or_reads_as_recorded() {
    let mut names = vector_names("P3", "labelling-");
    names.extend(vector_names("P3", "lowering-"));
    names.extend(vector_names("P7", "read__labelling__"));
    check_vectors(&names, Known::default());
}

/// The P8 vectors of the frames and of the sealed frames of a file, by the start of their names. A
/// vector whose cases read no file is left out by [`sealed_case_vectors`].
const SEALED_CASE_PREFIXES: [&str; 2] = ["p8-", "sealed-"];

/// The names of the P8 case vectors of [`SEALED_CASE_PREFIXES`]: those whose cases read a file.
fn sealed_case_vectors() -> Vec<String> {
    let mut names: Vec<String> = SEALED_CASE_PREFIXES
        .iter()
        .flat_map(|prefix| vector_names("P8", prefix))
        .filter(|name| corpus(name)["cases"][0]["input_file"].is_string())
        .collect();
    names.sort();
    names.dedup();
    names
}

/// INVARIANT: every P8 case vector that reads sealed frames gives the recorded `read_result` byte for
/// byte, or is one of the named cases of [`SEALED_OUTCOMES`]. A `suppress` frame opened
/// from a sealed frame that no trusted key signs is counted as unauthenticated (P3 9.4).
#[test]
fn every_sealed_case_vector_reads_as_recorded_or_is_a_named_gap() {
    check_vectors(
        &sealed_case_vectors(),
        Known {
            outcomes: SEALED_OUTCOMES,
            ..Known::default()
        },
    );
    let name = "P8/p8-audiences-suppress";
    let mut case = corpus(name)["cases"]
        .as_array()
        .expect("the cases of the vector")
        .iter()
        .find(|case| case["label"] == "every-key")
        .expect("the case with every key")
        .clone();
    case["read"]["trusted_keys"] = Value::Array(Vec::new());
    let read = read_case(name, &case, None, ReadAccess::Whole);
    let result = read.result.expect("a read result");
    // The fields `visible`, `end` and `left_out` end the result, and the last commit has no
    // authenticated signature either.
    assert_eq!(result[result.len() - 5..], [0x82, 1, 1, 2, 0]);
}

/// The `opaque_reason` codes that P8 7.2 gives a sealed frame that is not opened (P8 3.6).
const OPAQUE_DAMAGED: u64 = 1;
const OPAQUE_MALFORMED: u64 = 2;
const OPAQUE_UNSUPPORTED_CRITICAL: u64 = 4;
const OPAQUE_EXCEEDS_CAPACITY: u64 = 7;
const OPAQUE_UNKNOWN_CODEC: u64 = 8;
const OPAQUE_MISSING_KEY: u64 = 9;

/// The `fold_state` of the `keys` and `sealed` frames of a recorded `read_result`, as `(position,
/// frame type, fold tag, opaque reason)`, with the ordinal of its segment first.
fn recorded_sealed_folds(recorded: &[u8]) -> Vec<(usize, usize, u64, u64, Option<u64>)> {
    let record: ciborium::value::Value =
        ciborium::from_reader(recorded).expect("the recorded read result is CBOR");
    let number = |value: &ciborium::value::Value| {
        u64::try_from(value.as_integer().expect("an integer")).expect("an unsigned integer")
    };
    let array = |value: &ciborium::value::Value| value.as_array().expect("an array").clone();
    let file = array(&array(&record)[6]);
    let mut folds = Vec::new();
    for (ordinal, segment) in array(&file[1]).iter().enumerate() {
        for frame in array(&array(segment)[16]) {
            let frame = array(&frame);
            let kind = array(&frame[3]);
            let fold = array(&frame[8]);
            if kind.len() == 2 && matches!(number(&kind[1]), 17 | 18) {
                folds.push((
                    ordinal,
                    usize::try_from(number(&frame[0])).expect("a position"),
                    number(&kind[1]),
                    number(&fold[0]),
                    fold.get(1).map(number),
                ));
            }
        }
    }
    folds
}

/// INVARIANT: the opening of a `keys` or `sealed` frame decides what the recorded read decides: a
/// frame that the recording folds is applied or opened, and a frame that the recording leaves opaque
/// is refused or not opened with the same reason (P8 4.3 and 7.2). The findings that give the
/// reasons are not compared here; the outcome of each frame is.
fn check_sealed_outcomes(name: &str, case: &Value, read: &gmeow_gts::v2::reader::WireRead<'_>) {
    use gmeow_gts::v2::sealing::{InnerFrame, NotOpened, SealedOutcome};
    let Some(recorded) = case["read_result"].as_str() else {
        return;
    };
    if !name.starts_with("P8/") {
        return;
    }
    let label = case["label"].as_str().unwrap_or_default();
    for (ordinal, position, kind, tag, reason) in recorded_sealed_folds(&bytes(recorded)) {
        let outcome = read.segments[ordinal]
            .frames
            .iter()
            .find(|frame| frame.position == position)
            .and_then(|frame| frame.sealed.clone());
        let agrees = match (kind, tag, reason, &outcome) {
            (17, 1, _, Some(SealedOutcome::KeysApplied { .. }))
            | (17, 3, Some(OPAQUE_MALFORMED), Some(SealedOutcome::KeysRefused))
            | (18, 1, _, Some(SealedOutcome::Opened(InnerFrame { unfolded: None, .. })))
            // An inner frame that the judgement of its type refuses (P8 7.2, step 10).
            | (
                18,
                3,
                Some(OPAQUE_MALFORMED | OPAQUE_UNSUPPORTED_CRITICAL),
                Some(SealedOutcome::Opened(_)),
            )
            // A frame that no judgement reaches: its link is broken or its payload unchecked.
            | (_, 3, Some(_), None) => true,
            (18, 3, Some(code), Some(SealedOutcome::NotOpened(not_opened))) => {
                matches!(
                    (code, not_opened),
                    (OPAQUE_DAMAGED, NotOpened::Damaged)
                        | (
                            OPAQUE_MALFORMED,
                            NotOpened::Malformed | NotOpened::MalformedPayload
                        )
                        | (
                            OPAQUE_EXCEEDS_CAPACITY,
                            NotOpened::ExceedsCapacity | NotOpened::PayloadCapacity
                        )
                        | (OPAQUE_UNKNOWN_CODEC, NotOpened::UnknownCodec(_))
                        | (OPAQUE_MISSING_KEY, NotOpened::MissingKey)
                        | (OPAQUE_UNSUPPORTED_CRITICAL, NotOpened::UnknownInner)
                )
            }
            _ => false,
        };
        assert!(
            agrees,
            "{name} {label:?}: frame {position} of type {kind} is recorded as fold {tag} {reason:?}, the reader decided {outcome:?}"
        );
    }
}

/// INVARIANT: the P7 vectors that read sealed frames give the recorded `read_result`, or are a named
/// gap. A sealed frame whose inner payload would bring the total decoded length of the read above its
/// capacity is opaque with `exceeds_capacity` and `total_decoded`, its payload `unchecked`, and its
/// segment `intact_unchecked` (P8 7.2 step 9; P7 1.2).
#[test]
fn the_p7_sealed_vectors_read_as_recorded_or_are_named_gaps() {
    check_vectors(
        &[
            "P7/idx-sealed".to_owned(),
            "P7/left-out-sealed".to_owned(),
            "P7/read__capacity__rebuilt-sealed".to_owned(),
            "P7/read__capacity__total-sealed".to_owned(),
            "P7/read__capacity__total-sealed-at-capacity".to_owned(),
            "P7/read__sealed-snapshot".to_owned(),
        ],
        Known {
            outcomes: P7_SEALED_OUTCOMES,
            ..Known::default()
        },
    );
}

/// The names, as `<directory>/<file>`, of every vector that has a case with the access `forward`,
/// in name order.
fn forward_vectors() -> Vec<String> {
    let mut names = Vec::new();
    for directory in ["P1", "P3", "P7", "PF-stream"] {
        names.extend(vector_names(directory, "").into_iter().filter(|name| {
            corpus(name)["cases"]
                .as_array()
                .is_some_and(|cases| cases.iter().any(is_forward))
        }));
    }
    names
}

/// The three forward inputs stored in the separate release archive. If one
/// exists, compare it under the same rules as every checked-in case.
fn forward_absent() -> Vec<&'static str> {
    [
        (
            "P7/stream-parity.parity-stale-equal.bin",
            "P7/stream-parity#parity-stale-equal",
        ),
        (
            "P7/stream-parity.parity-stale-geometry.bin",
            "P7/stream-parity#parity-stale-geometry",
        ),
        (
            "PF-stream/stream-stream-read.whole.bin",
            "PF-stream/stream-stream-read#whole",
        ),
    ]
    .into_iter()
    .filter_map(|(file, key)| (!vector_path(file).exists()).then_some(key))
    .collect()
}

/// INVARIANT: a read with the access `forward` of the whole input gives the recorded `read_result`
/// of the stream point whose end is declared at the end of the input (P7 3.7 and 3.8), for every
/// case whose read the encoder judges.
#[test]
fn every_forward_vector_reads_as_recorded_or_is_a_named_gap() {
    check_vectors(
        &forward_vectors(),
        Known {
            forward: true,
            outcomes: &[(
                "the read result of an input that ABSENT.md lists is not decided yet",
                &forward_absent(),
            )],
        },
    );
}

/// The P9 reader vectors, and the reads of the converted files that P9 records, by vector name.
fn p9_read_vectors() -> Vec<String> {
    let mut names = vector_names("P9", "reader__");
    names.extend(vector_names("P9", "convert__storage-two-converters"));
    names
}

/// INVARIANT: a `second_only` reader reports a first-generation file as `unsupported_generation`
/// and a file of this generation that holds a first-generation header after its first item as an
/// opaque item (P9 1, P9-2, P9-5); the reads of converted files give the recorded result (P9 2).
#[test]
fn every_p9_read_vector_reads_as_recorded_or_is_a_named_gap() {
    check_vectors(
        &p9_read_vectors(),
        Known {
            outcomes: P9_READ_OUTCOMES,
            ..Known::default()
        },
    );
}

/// The unsigned integer that a CBOR head at the start of `bytes` gives, and the length of the head.
fn head(bytes: &[u8]) -> (usize, usize) {
    match bytes[0] & 0x1f {
        small @ 0..=23 => (usize::from(small), 1),
        24 => (usize::from(bytes[1]), 2),
        25 => (usize::from(u16::from_be_bytes([bytes[1], bytes[2]])), 3),
        other => panic!("a head of additional information {other} is outside these frames"),
    }
}

/// The offsets in a plain frame item, of the layout that the segment writer produces, of the end of
/// the fields that its identifier covers and of the identifier.
fn frame_offsets(item: &[u8]) -> (usize, usize) {
    assert_eq!(&item[..2], &[0x8b, 0x02], "a plain frame item");
    let mut cursor = std::io::Cursor::new(&item[5..]);
    let _: ciborium::value::Value =
        ciborium::from_reader(&mut cursor).expect("the content record is CBOR");
    let content_end = 5 + usize::try_from(cursor.position()).expect("a position in memory");
    let (length, width) = head(&item[content_end..]);
    // The payload digest, the stored-form marker, the payload head and the payload.
    let marker = content_end + width + 2 + 32;
    assert_eq!(&item[marker..marker + 2], &[0x81, 0x01], "plain storage");
    let (stored, stored_width) = head(&item[marker + 2..]);
    assert_eq!(
        stored, length,
        "a plain payload is as long as its decoded form"
    );
    let payload_end = marker + 2 + stored_width + length;
    (marker, payload_end + 2)
}

/// The frame item `item` linked after the frame `predecessor`, its identifier, and its signatures
/// element in place of the one it holds. The identifier does not cover the signatures.
fn rechained(item: &[u8], predecessor: &[u8; 32], signatures: &[u8]) -> (Vec<u8>, [u8; 32]) {
    let (fields_end, identifier_at) = frame_offsets(item);
    let mut hash = blake3::Hasher::new_derive_key("gts2 frame");
    hash.update(&[0x87, 0x58, 0x20]);
    hash.update(predecessor);
    hash.update(&item[2..fields_end]);
    let identifier: [u8; 32] = *hash.finalize().as_bytes();
    let mut linked = item[..identifier_at].to_vec();
    linked.extend_from_slice(&identifier);
    linked.extend_from_slice(signatures);
    (linked, identifier)
}

/// The read of `bytes` with the access `forward` at the cryptographic credit `credit`: the stop of
/// the read, if it stopped.
fn healed_before_sealed(credit: u64, bytes: &[u8], case: &Value) -> Option<ReadStopped> {
    let (trusted, held) = key_inputs(case);
    let (segment_keys, recipient_keys) = sealing_inputs(case);
    let inputs = KeyInputs {
        trusted_keys: &trusted,
        held_keys: &held,
        sealing: SealingInput {
            segment_keys: &segment_keys,
            recipient_keys: &recipient_keys,
        },
    };
    let capacity = ReadCapacity {
        access: ReadAccess::Forward,
        registry_version: 2,
        ..ReadCapacity::default()
    };
    match read_wire_with_inputs(bytes, capacity, &inputs, credit, None) {
        Ok(_) => None,
        Err(ReadInputError::Stopped(stop)) => Some(stop.read_stopped()),
        Err(error) => panic!("the read stops only at a debit: {error}"),
    }
}

/// INVARIANT: at a boundary that requires checks for two frames, a forward read performs the
/// openings first and then the signature verifications in frame order, so a healed frame is
/// verified on its computed identifier after the opening of the frame that heals it (P7 3.8 and
/// P7-134). The input is the keys frame and the sealed pack of the worked example, re-chained, with
/// the signatures of one of its signed frames on the keys frame and the identifier of the keys frame
/// damaged so that the sealed pack heals it.
#[test]
fn a_healed_frame_is_verified_after_the_opening_of_the_frame_that_heals_it() {
    let document = corpus("P7/read__budget__sealed-example");
    let case = document["cases"]
        .as_array()
        .expect("the cases of the vector")
        .iter()
        .find(|case| case["label"] == "credit-840")
        .expect("the full-credit case");
    let raw = fs::read(vector_path("P7/read__budget__sealed-example.bin")).expect("the example");
    let read = gmeow_gts::v2::reader::read_wire(&raw, ReadCapacity::default());
    let segment = &read.segments[0];
    let item = |position: usize| &raw[segment.items[position].offset..segment.items[position].end];
    let Opener::Header(Ok(header)) = &segment.opener else {
        panic!("the example opens with a header");
    };
    let header_id = header.identifier.expect("the header has an identifier");
    let signed = item(3);
    let (_, identifier_at) = frame_offsets(signed);
    let signatures = signed[identifier_at + 32..].to_vec();
    assert_ne!(signatures, [0x80], "the third frame is signed");
    // The keys frame carries the signatures of the third frame, and the sealed pack follows it.
    assert_eq!(segment.items[0].offset, 0, "the header opens the file");
    let mut bytes = item(0).to_vec();
    let (keys, keys_id) = rechained(item(1), &header_id, &signatures);
    // Damage the stored identifier of the keys frame, which the link of the sealed pack heals.
    let (_, keys_identifier_at) = frame_offsets(item(1));
    let damaged = bytes.len() + keys_identifier_at;
    bytes.extend_from_slice(&keys);
    let (sealed, _) = rechained(item(2), &keys_id, &[0x80]);
    bytes.extend_from_slice(&sealed);
    bytes[damaged] ^= 1;

    // The cryptographic credit at which the read completes.
    let (mut low, mut high) = (0_u64, 4096_u64);
    assert!(healed_before_sealed(high, &bytes, case).is_none());
    while low + 1 < high {
        let middle = u64::midpoint(low, high);
        if healed_before_sealed(middle, &bytes, case).is_none() {
            high = middle;
        } else {
            low = middle;
        }
    }
    let total = high;
    let stopped = |credit| {
        healed_before_sealed(credit, &bytes, case)
            .expect("a credit below the total stops")
            .encode()
    };
    // The debits are the key inputs (644), the verification of the keys frame on its stored
    // identifier (68), the key resolution (tag 1, 38) and the opening (tag 2, 22) of the sealed
    // pack, and last the verification of the keys frame on its computed identifier (68).
    assert_eq!(stopped(total - 1), [0x83, 1, 1, 5]);
    assert_eq!(stopped(total - 68), [0x83, 1, 1, 5]);
    assert_eq!(stopped(total - 69), [0x83, 1, 1, 2]);
    assert_eq!(total, 840);
}

/// The encoded `read_result` of a whole read of the fixture at `path` by a reader of registry
/// version 3 with capacities that no fixture reaches.
fn read_fixture_whole(path: &std::path::Path) -> Vec<u8> {
    let empty = serde_json::json!({});
    let (trusted, held) = key_inputs(&empty);
    let (segment_keys, recipient_keys) = sealing_inputs(&empty);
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
        stored_bytes_per_frame: 1 << 26,
        decoded_bytes_per_frame: 1 << 26,
        decoded_bytes_per_read: 1 << 40,
        items_per_read: 1 << 30,
        registry_version: 3,
        labelling_units: u64::MAX,
        labelled_lines: 1 << 30,
        labelled_bytes_per_read: 1 << 40,
        formed_bytes_per_read: 1 << 40,
        rebuilt_bytes_per_read: 1 << 40,
    };
    let raw = fs::read(path).expect("a fixture");
    let read = read_wire_with_inputs(&raw, capacity, &inputs, u64::MAX, None)
        .unwrap_or_else(|error| panic!("{}: {error:?}", path.display()));
    encode_read_result(
        &read,
        &Claim {
            readers: 1,
            registry_version: 3,
            profiles: Vec::new(),
            holds_reference_encoder: false,
        },
        &ResultCapacity {
            read: capacity,
            cryptographic_units: u64::MAX,
            rebuilt_bytes_per_read: 1 << 40,
            formed_bytes_per_read: 1 << 40,
        },
        &inputs,
    )
    .unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// The fixtures of `directory` with the extension `extension`, in name order.
fn fixtures(directory: &str, extension: &str) -> Vec<std::path::PathBuf> {
    let mut files: Vec<_> = fs::read_dir(vector_path(directory))
        .expect("the fixture directory")
        .map(|entry| entry.expect("a directory entry").path())
        .filter(|path| path.extension().is_some_and(|found| found == extension))
        .collect();
    files.sort();
    assert!(!files.is_empty(), "{directory} holds .{extension} fixtures");
    files
}

/// Whether an encoded `read_result` holds a `malformed_value` finding with the reason
/// `forbidden_combination` anywhere in its lists.
fn holds_forbidden_combination(result: &[u8]) -> bool {
    use ciborium::value::Value as Cbor;
    fn walk(value: &Cbor) -> bool {
        let Cbor::Array(items) = value else {
            return false;
        };
        let forbidden = Cbor::Array(vec![Cbor::Integer(2.into()), Cbor::Integer(10.into())]);
        (items.len() == 7 && items[0] == Cbor::Integer(7.into()) && items[1] == forbidden)
            || items.iter().any(walk)
    }
    walk(&ciborium::from_reader(result).expect("a read result is CBOR"))
}

/// INVARIANT: a whole read judges every frame of the P10 publication fixtures, whose segments hold
/// `snapshot` frames: each is `not_content`, or `opaque` with the finding of its payload, and adds
/// nothing to the fold (P10 4.1; P7 1.3 and `R11`). No fixture is refused by the encoder.
#[test]
fn every_snapshot_publication_fixture_reads_whole() {
    for path in fixtures("P10/snapshot-publication", "bin") {
        read_fixture_whole(&path);
    }
}

/// INVARIANT: a certification carrier after an earlier segment passes the generic reader checks,
/// and a carrier read alone, whose minimal header stands at offset 0, fails step 1 with
/// `forbidden_combination` (P11 1.1).
#[test]
fn a_certification_carrier_passes_the_generic_checks_only_after_a_segment() {
    for path in fixtures("P11", "gts") {
        assert!(
            !holds_forbidden_combination(&read_fixture_whole(&path)),
            "{}",
            path.display()
        );
    }
    for path in fixtures("P11", "bin") {
        assert!(
            holds_forbidden_combination(&read_fixture_whole(&path)),
            "{}",
            path.display()
        );
    }
}

/// INVARIANT: a whole read judges every frame of the P12 working-state fixtures, whose segments
/// hold transparent `state_page` frames and, in the release, `executable` descriptors: each is
/// `not_content` and adds nothing to the fold, and no fixture is refused by the encoder (P12-4 and
/// P12-9; P7 1.3 and `R11`).
#[test]
fn every_working_state_fixture_reads_whole() {
    for path in fixtures("P12", "gts") {
        read_fixture_whole(&path);
    }
}

/// The fold state and the findings, each as a code and the code of its reason, of a frame.
type FrameOutcome = (ciborium::value::Value, Vec<(u64, Option<u64>)>);

/// The fold state and the findings of the frame at `position` in an encoded `read_result`: the
/// frame result is the array of eleven fields whose first is the position and whose type is
/// `frame_type`.
fn frame_outcome(result: &[u8], position: u64, frame_type: u64) -> Option<FrameOutcome> {
    use ciborium::value::Value as Cbor;
    fn number(value: &Cbor) -> Option<u64> {
        u64::try_from(value.as_integer()?).ok()
    }
    fn find(value: &Cbor, position: u64, frame_type: u64) -> Option<&Vec<Cbor>> {
        let items = value.as_array()?;
        let present =
            |wanted: u64| Cbor::Array(vec![Cbor::Integer(2.into()), Cbor::Integer(wanted.into())]);
        if items.len() == 11
            && number(&items[0]) == Some(position)
            && items[3] == present(frame_type)
        {
            return Some(items);
        }
        items
            .iter()
            .find_map(|item| find(item, position, frame_type))
    }
    let record: Cbor = ciborium::from_reader(result).ok()?;
    let frame = find(&record, position, frame_type)?;
    let findings = frame[10]
        .as_array()?
        .iter()
        .map(|finding| {
            let fields = finding.as_array()?;
            let reason = fields[1]
                .as_array()
                .filter(|option| option.len() == 2)
                .and_then(|option| number(&option[1]));
            Some((number(&fields[0])?, reason))
        })
        .collect::<Option<_>>()?;
    Some((frame[8].clone(), findings))
}

/// The fold state of a vector's `result`, as the encoded array of its codes.
fn fold_codes(fold: &Value) -> Vec<u64> {
    let reason = |name: &str| match name {
        "malformed" => 2,
        "unknown_frame_type" => 3,
        other => panic!("an opaque reason that the vector does not use: {other}"),
    };
    match fold {
        Value::String(name) if name == "not_content" => vec![2],
        Value::Array(pair) if pair[0] == "opaque" => {
            vec![3, reason(pair[1].as_str().expect("an opaque reason"))]
        }
        other => panic!("a fold state that the vector does not use: {other}"),
    }
}

/// The finding of a vector's `result` as its code and the code of its reason.
fn finding_codes(finding: &Value) -> (u64, Option<u64>) {
    let code = |name: &str| match name {
        "malformed_value" | "unregistered_value" => 7,
        "unknown_enumeration_value" => 5,
        "index_claim_failed" => 18,
        "out_of_range" => 6,
        "unknown_frame_type" => 2,
        "summary_range" => 101,
        "summary_membership" => 102,
        "source_index" => 105,
        "unordered_or_repeated" => 8,
        "not_deterministic" => 3,
        other => panic!("a finding name that the vector does not use: {other}"),
    };
    let name = |index: usize| code(finding[index].as_str().expect("a finding name"));
    (name(0), Some(name(1)))
}

/// The verdict that a vector's `result` states for a claim.
fn stated_verdict(text: &str) -> ClaimVerdict {
    match text {
        "verified" => ClaimVerdict::Verified,
        "unverified" => ClaimVerdict::Unverified,
        other => panic!("a verdict that the vector does not use: {other}"),
    }
}

/// The encoded `read_result` of one read of a case, with the claims of its summaries and source
/// indexes.
struct JudgedCase {
    label: String,
    encoded: Vec<u8>,
    summaries: Vec<SummaryClaims>,
    sources: Vec<SourceIndexClaim>,
}

/// Read one case of a vector with the access `access` and the capacity that it declares, at the
/// registry version of its `read`.
fn judge_case(
    case: &Value,
    raw: &[u8],
    access: ReadAccess,
    declared_capacity: &Value,
) -> JudgedCase {
    let registry = case["read"]["registry_version"]
        .as_u64()
        .expect("the version");
    let label = format!("{} under {access:?}", case["label"]);
    let shaped = serde_json::json!({ "capacity": declared_capacity });
    let capacity = ReadCapacity {
        access,
        stored_bytes_per_frame: declared(&shaped, "stored_bytes_per_frame"),
        decoded_bytes_per_frame: declared(&shaped, "decoded_bytes_per_frame"),
        decoded_bytes_per_read: declared(&shaped, "decoded_bytes_per_read"),
        items_per_read: declared(&shaped, "items_per_read"),
        registry_version: registry,
        labelling_units: declared(&shaped, "labelling_units"),
        labelled_lines: declared(&shaped, "labelled_lines"),
        labelled_bytes_per_read: declared(&shaped, "labelled_bytes_per_read"),
        formed_bytes_per_read: declared(&shaped, "formed_bytes_per_read"),
        rebuilt_bytes_per_read: declared(&shaped, "rebuilt_bytes_per_read"),
    };
    let (trusted, held) = key_inputs(case);
    let (segment_keys, recipient_keys) = sealing_inputs(case);
    let inputs = KeyInputs {
        trusted_keys: &trusted,
        held_keys: &held,
        sealing: SealingInput {
            segment_keys: &segment_keys,
            recipient_keys: &recipient_keys,
        },
    };
    let cryptographic_units = declared(&shaped, "cryptographic_units");
    let read = read_wire_with_inputs(raw, capacity, &inputs, cryptographic_units, None)
        .unwrap_or_else(|error| panic!("{label}: {error:?}"));
    let claim = Claim {
        readers: 1,
        registry_version: registry,
        profiles: Vec::new(),
        holds_reference_encoder: false,
    };
    let record = ResultCapacity {
        read: capacity,
        cryptographic_units,
        rebuilt_bytes_per_read: declared(&shaped, "rebuilt_bytes_per_read"),
        formed_bytes_per_read: declared(&shaped, "formed_bytes_per_read"),
    };
    let encoded = encode_read_result(&read, &claim, &record, &inputs)
        .unwrap_or_else(|error| panic!("{label}: {error}"));
    let summaries = summary_claims(&read, &claim, &record, &inputs)
        .unwrap_or_else(|error| panic!("{label}: {error}"));
    let sources = source_index_claims(&read, &claim, &record, &inputs)
        .unwrap_or_else(|error| panic!("{label}: {error}"));
    JudgedCase {
        label,
        encoded,
        summaries,
        sources,
    }
}

/// Read one case of `segment-summary` with the access `access` and the capacity that it declares,
/// and check the summary at item 3 against the `result` of the case.
fn judge_summary(case: &Value, raw: &[u8], access: ReadAccess, declared_capacity: &Value) {
    let result = &case["result"];
    let JudgedCase {
        label,
        encoded,
        summaries: claims,
        ..
    } = judge_case(case, raw, access, declared_capacity);
    let (fold, findings) = frame_outcome(&encoded, 3, 22)
        .unwrap_or_else(|| panic!("{label}: the summary stands at item 3"));
    let expected_fold = if result["fold"].is_null() {
        vec![2]
    } else {
        fold_codes(&result["fold"])
    };
    let expected: Vec<ciborium::value::Value> = expected_fold
        .into_iter()
        .map(|code| ciborium::value::Value::Integer(code.into()))
        .collect();
    assert_eq!(
        fold,
        ciborium::value::Value::Array(expected),
        "{label}: fold"
    );
    let expected_findings: Vec<_> = result["finding"]
        .as_array()
        .map(|finding| finding_codes(&Value::Array(finding.clone())))
        .into_iter()
        .collect();
    assert_eq!(findings, expected_findings, "{label}: findings");
    if let Some(range) = result["range"].as_str() {
        assert_eq!(claims.len(), 1, "{label}: one summary is admitted");
        assert_eq!(
            claims[0].range,
            Some(stated_verdict(range)),
            "{label}: range"
        );
        let membership = result["membership"].as_str().expect("a membership verdict");
        assert_eq!(
            claims[0].membership,
            Some(stated_verdict(membership)),
            "{label}: membership"
        );
    }
    for (claim, name) in [
        (claims.first().and_then(|c| c.range), "summary_range"),
        (
            claims.first().and_then(|c| c.membership),
            "summary_membership",
        ),
    ] {
        if result["finding"][1] == name {
            assert_eq!(claim, Some(ClaimVerdict::Contradicted), "{label}: {name}");
        }
    }
}

/// INVARIANT: every case of `segment-summary` that selects nothing reads, under whole access and
/// under forward access where the case lists it, as its `result` states: the fold state of the
/// summary at item 3, its findings, and the verdict of each claim (P5 4.5, P5-23a to P5-23c;
/// P7 `R11` and `R19`). A comparison that is unavailable gives no finding.
#[test]
fn a_summary_reads_as_the_segment_summary_vector_states() {
    let vector: Value = serde_json::from_str(
        &fs::read_to_string(vector_path("P5/segment-summary.json")).expect("the vector"),
    )
    .expect("the vector is JSON");
    let mut judged = 0;
    for case in vector["cases"].as_array().expect("the cases") {
        if !case["selection"].is_null() {
            continue;
        }
        let raw = read_bytes("P5", case).expect("the input of the case");
        let accesses = std::iter::once((ReadAccess::Whole, &case["capacity"])).chain(
            case["capacities_read"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|forward| (ReadAccess::Forward, forward)),
        );
        for (access, declared_capacity) in accesses {
            judge_summary(case, &raw, access, declared_capacity);
            judged += 1;
        }
    }
    assert_eq!(
        judged, 16,
        "ten cases, and each listed forward capacity of three of them"
    );
}

/// INVARIANT: every case of `source-index` that states the findings, the verified claims or the
/// frame types of its indexes reads, under whole access and under forward access, as its `result`
/// states: each of the six indexes of a family carries the findings of its admission and of its
/// comparison with the covered records, a claim that equals them is verified, and a claim over a
/// sealed prefix or a registry that does not hold the type is not (P5-23g and P5-23h; P7 `R11`
/// and `R19`).
#[test]
fn a_source_index_reads_as_the_source_index_vector_states() {
    let vector: Value = serde_json::from_str(
        &fs::read_to_string(vector_path("P5/source-index.json")).expect("the vector"),
    )
    .expect("the vector is JSON");
    let mut judged = 0;
    for case in vector["cases"].as_array().expect("the cases") {
        let result = &case["result"];
        let by_item = result["findings_by_item"].as_array();
        let verified = result["verified_items"].as_array();
        let unknown = result["unknown_frame_type_items"].as_array();
        let sealed = result["claim"].as_str();
        if by_item.is_none() && verified.is_none() && unknown.is_none() && sealed.is_none() {
            continue;
        }
        let raw = read_bytes("P5", case).expect("the input of the case");
        let accesses = std::iter::once((ReadAccess::Whole, &case["capacity"])).chain(
            case["capacities_read"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|forward| (ReadAccess::Forward, forward)),
        );
        for (access, declared_capacity) in accesses {
            let judge = judge_case(case, &raw, access, declared_capacity);
            let label = &judge.label;
            let position = |item: &Value| item.as_u64().expect("an item");
            for item in by_item.into_iter().flatten() {
                let found = frame_outcome(&judge.encoded, position(&item[0]), 26)
                    .unwrap_or_else(|| panic!("{label}: a source index stands at item {item}"));
                let expected = finding_codes(&Value::Array(
                    item.as_array().expect("an item")[1..].to_vec(),
                ));
                assert_eq!(found.1, [expected], "{label}: findings at item {item}");
            }
            for item in verified.into_iter().flatten() {
                let at = usize::try_from(position(item)).expect("an item");
                let claim = judge.sources.iter().find(|claim| claim.position == at);
                assert_eq!(
                    claim.map(|claim| claim.verdict),
                    Some(ClaimVerdict::Verified),
                    "{label}: item {item} is verified"
                );
                let found = frame_outcome(&judge.encoded, position(item), 26);
                assert_eq!(
                    found.map(|found| found.1),
                    Some(Vec::new()),
                    "{label}: item {item}"
                );
            }
            if let Some(items) = unknown {
                for item in items {
                    let found = frame_outcome(&judge.encoded, position(item), 26)
                        .unwrap_or_else(|| panic!("{label}: item {item}"));
                    let opaque = ciborium::value::Value::Array(vec![3.into(), 3.into()]);
                    assert_eq!(found.0, opaque, "{label}: item {item} is an unknown type");
                }
            }
            if sealed.is_some() {
                let at = usize::try_from(position(&result["item"])).expect("an item");
                let claim = judge.sources.iter().find(|claim| claim.position == at);
                assert_eq!(
                    claim.map(|claim| claim.verdict),
                    Some(ClaimVerdict::Unverified),
                    "{label}: the claim is unverified"
                );
            }
            judged += 1;
        }
    }
    assert!(judged >= 8, "the cases of the vector are judged");
}
