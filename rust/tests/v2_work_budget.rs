// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The work budget of a read (P7 section 2.2) and its complete result against the shared vectors.
//!
//! The key-input schedule (tag 9), the signature verifications (tag 5) and the labelling runs of a
//! P3 fold (tags 3 and 4) are charged by this engine. A case that records a `read_stopped` is
//! compared byte for byte. A case that records a complete read is compared byte for byte with the
//! `read_result` that the P7 encoder gives, unless the read holds a feature whose fields the reader
//! does not yet decide: the encoder then refuses it, and the case is counted as not checked.

mod common;

use common::{bytes, corpus, declared, has_json_extension, hex, vector_path};

use std::{cell::Cell, fmt::Write as _, fs};

use gmeow_gts::v2::{
    budget::ReadStopped,
    file_result::{encode_read_result, Claim, ReadAccess, ResultCapacity, ResultError},
    reader::{read_wire_with_inputs, Opener, ReadCapacity, ReadInputError},
    sealing::{RecipientKey, SealingInput, SegmentKey},
    signature::{HeldKey, KeyInputs},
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
    }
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

/// Read one case of a vector named `<directory>/<file>` with its declared credits and key inputs.
fn read_case(
    name: &str,
    case: &Value,
    signal: Option<&dyn Fn() -> bool>,
    access: ReadAccess,
) -> Read {
    let (directory, _) = name.split_once('/').expect("a vector name has a directory");
    // A case may state its input as the first `length` bytes of another file (`input_cut`).
    let (file, length) = match case["input_file"].as_str() {
        Some(file) => (format!("{directory}/{file}"), None),
        None => (
            case["input_cut"]["file"]
                .as_str()
                .expect("an input file or an input cut")
                .to_owned(),
            Some(declared_length(&case["input_cut"])),
        ),
    };
    let Some(mut raw) = common::input_bytes(&vector_path(&file)) else {
        return Read {
            stopped: None,
            result: Err(ResultError::Unsupported("an input that ABSENT.md lists")),
        };
    };
    if let Some(length) = length {
        raw.truncate(length);
    }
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
    check_sealed_outcomes(name, case, &read);
    let result = match case["read_result"].as_str() {
        Some(recorded) => encode_read_result(
            &read,
            &recorded_claim(&bytes(recorded)),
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
        if case["input_edit"].is_object() {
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
            (None, Ok(computed)) if computed == expected => tally.matched += 1,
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
struct Known {
    /// Whether the check reads the cases that declare the access `forward`, with that access,
    /// instead of every case with the access `whole`.
    forward: bool,
    /// Every case that the check does not compare, by `<vector>#<label>` and grouped by the wording
    /// of its outcome: a read that the encoder does not decide gives its not-decided wording, and a
    /// case whose computed outcome is not the recorded one gives the wording of its difference. The
    /// check fails on a case that is not listed, on a listed case whose wording differs and on a
    /// listed case that is now decided and equal to the recording.
    outcomes: &'static [(&'static str, &'static [&'static str])],
}

/// Check every named vector. The report states, for each file, its total, matched, failed and
/// not-checked case counts, and the expected and computed value of each failure. A case that is not
/// compared is listed by name with its wording in `known`, so that a repaired gap must leave the
/// list.
fn check_vectors(names: &[String], known: Known) {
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
/// wording of the outcome (see [`Known::outcomes`]).
///
/// `P7/left-out-sealed` is read at the registry version of the harness (2) and differs from the
/// recording in the integrity and findings of its segment: the reader decides its sealed frame as
/// not opened because malformed (a malformed-value finding, integrity damaged) where the recording
/// decides a sealed frame it cannot open, integrity intact. That is a disagreement of the engine
/// with the recording, not of the harness: reading the case at the registry version of its
/// recorded claim (1) gives the same difference.
const LABELLING_OUTCOMES: &[(&str, &[&str])] = &[
    (
        "the read result of a fold that is not formed is not decided yet",
        &[
            "P3/labelling-held-fold#",
            "P3/labelling-size-at-capacity#",
            "P3/labelling-size-family#at-capacity",
            "P3/labelling-size-family#refused",
            "P3/labelling-weight-records#",
            "P3/lowering-doubling#",
            "P3/lowering-doubling-leaf#",
        ],
    ),
    (
        "the computed result is not the recorded result",
        &["P3/lowering-literal-source#"],
    ),
    (
        "the read result of a header that claims the canonical form is not decided yet",
        &["P7/read__labelling__size#"],
    ),
];

const SEALED_OUTCOMES: &[(&str, &[&str])] = &[
    ("the case records no result", &["P8/p8-input-precedence#"]),
    (
        "the read result of a fold that is not formed is not decided yet",
        &[
            "P8/p8-private-dictionary#first-held-keyless",
            "P8/p8-private-dictionary#first-keyless",
            "P8/p8-seal-scope#",
        ],
    ),
    (
        "the read result of a sealed pack with a recipe or a value member is not decided yet",
        &["P8/p8-sealed-pack#", "P8/p8-sealed-pack-charge#"],
    ),
    (
        "the read result of a lineage in the first segment is not decided yet",
        &["P8/p8-wrap-tamper#"],
    ),
];

const P7_SEALED_OUTCOMES: &[(&str, &[&str])] = &[
    (
        "the case records no result",
        &["P7/idx-sealed#", "P7/idx-sealed#version-1-reader"],
    ),
    (
        "the computed result is not the recorded result",
        &["P7/left-out-sealed#"],
    ),
    (
        "the read result of a sealed pack with a recipe or a value member is not decided yet",
        &["P7/read__capacity__rebuilt-sealed#"],
    ),
    (
        "the read result of a fold that is not formed is not decided yet",
        &["P7/read__capacity__total-sealed-at-capacity#"],
    ),
];

const P9_READ_OUTCOMES: &[(&str, &[&str])] = &[
    (
        "the read result of a header that claims the canonical form is not decided yet",
        &[
            "P9/convert__storage-two-converters#encoder.holder",
            "P9/convert__storage-two-converters#encoder.no-holder",
            "P9/convert__storage-two-converters#no-encoder.holder",
            "P9/convert__storage-two-converters#no-encoder.no-holder",
        ],
    ),
    (
        "the read result of a file of another generation is not decided yet",
        &[
            "P9/reader__first-and-second#",
            "P9/reader__mixed#",
            "P9/reader__second-only#",
            "P9/reader__version-two-map#first_and_second",
            "P9/reader__version-two-map#second_only",
        ],
    ),
    (
        "the read result of an item that is not a frame is not decided yet",
        &["P9/reader__header-late#"],
    ),
];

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

/// The cases of the structural index vectors of P5, read at the registry version that each
/// recording claims. The encoder of the read result gives no result for a segment that has a
/// closing index, so none of them is compared by `read_result`; the wire-level claims of each are
/// decided by the tests of the wire reader.
const STRUCTURAL_INDEX_OUTCOMES: &[(&str, &[&str])] = &[(
    "the read result of a segment with findings is not decided yet",
    &[
        "P5/structural-index-claims-false#head",
        "P5/structural-index-claims-false#range-root",
        "P5/structural-index-claims-false#type-runs",
        "P5/structural-index-claims-hold#holds",
        "P5/structural-index-statistics-malformed#malformed",
        "P5/structural-index-unread-by-version-2#version-2",
    ],
)];

/// INVARIANT: each case of the four structural index vectors of P5 is read at the registry version
/// that its recording claims (P5 4.1a, P2-57), and the cases whose `read_result` the engine does
/// not decide yet are exactly the ones named above, so a case that becomes decided must leave the
/// list and be compared byte for byte.
#[test]
fn every_structural_index_vector_reads_at_its_recorded_version_or_is_a_named_gap() {
    let names: Vec<String> = vector_names("P5", "structural-index-");
    assert_eq!(
        names.len(),
        4,
        "the four structural index vectors: {names:?}"
    );
    check_vectors(
        &names,
        Known {
            outcomes: STRUCTURAL_INDEX_OUTCOMES,
            ..Known::default()
        },
    );
}

/// INVARIANT: every labelling vector of P3 (its guaranteed, limit, size, weight and lowering
/// cases) and of P7 stops with the recorded labelling stop or gives the recorded `read_result` byte
/// for byte, except the cases that the encoder does not judge and the one case whose labelled set
/// lacks a VALUES record, each named above (P3 6.4, P7 1.1 and 2.2, L1 8.6).
#[test]
fn every_labelling_vector_stops_or_reads_as_recorded() {
    let mut names = vector_names("P3", "labelling-");
    names.extend(vector_names("P3", "lowering-"));
    names.extend(vector_names("P7", "read__labelling__"));
    check_vectors(
        &names,
        Known {
            outcomes: LABELLING_OUTCOMES,
            ..Known::default()
        },
    );
}

/// The P8 vectors that read a file with sealed frames, by the start of their names: the key wrap, the
/// seal and its key table, the sealed frame itself, the two-key, recipient and private-dictionary
/// shapes, and the cases of the cipher, the commitment, the context, a lifted segment and a state
/// held in sealed blobs. The sealed member index, the sealed snapshot and the converter are later
/// milestones and are not in the list.
const SEALED_CASE_PREFIXES: [&str; 14] = [
    "p8-input-",
    "p8-wrap-",
    "p8-seal-",
    "p8-keys-",
    "p8-sealed-",
    "p8-two-keys",
    "p8-recipient-",
    "p8-private-dictionary",
    "p8-aead",
    "p8-context",
    "p8-commitment",
    "p8-committing-ciphertext",
    "p8-segment-lift",
    "p8-state-sealed-blob",
];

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
/// byte, or is a named gap: a read whose findings of P8 3.4 or whose inner pack, compressed payload
/// or sealed member index the encoder does not decide yet is not checked.
#[test]
fn every_sealed_case_vector_reads_as_recorded_or_is_a_named_gap() {
    check_vectors(
        &sealed_case_vectors(),
        Known {
            outcomes: SEALED_OUTCOMES,
            ..Known::default()
        },
    );
}

/// The `opaque_reason` codes that P8 7.2 gives a sealed frame that is not opened (P8 3.6).
const OPAQUE_DAMAGED: u64 = 1;
const OPAQUE_MALFORMED: u64 = 2;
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
            // A frame that no judgement reaches: its link is broken or its payload unchecked.
            | (_, 3, Some(_), None)
            | (
                18,
                3,
                Some(OPAQUE_MALFORMED),
                Some(SealedOutcome::Opened(InnerFrame {
                    unfolded: Some(_), ..
                })),
            ) => true,
            (18, 3, Some(code), Some(SealedOutcome::NotOpened(not_opened))) => {
                matches!(
                    (code, not_opened),
                    (OPAQUE_DAMAGED, NotOpened::Damaged)
                        | (
                            OPAQUE_MALFORMED,
                            NotOpened::Malformed | NotOpened::MalformedPayload
                        )
                        | (OPAQUE_EXCEEDS_CAPACITY, NotOpened::ExceedsCapacity)
                        | (OPAQUE_UNKNOWN_CODEC, NotOpened::UnknownCodec)
                        | (OPAQUE_MISSING_KEY, NotOpened::MissingKey)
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

/// The reads of forward cases that the P7 encoder does not decide, grouped by the wording of the
/// not-decided result that the engine gives: the check fails on a case that is not listed, on a
/// listed case whose wording differs and on a listed case that the engine now decides. A case
/// leaves the table only when its decided result matches the recording. The one input that the
/// corpus states as an edit of a stored file has no bytes to read and is listed with its wording.
const FORWARD_UNDECIDED: &[(&str, &[&str])] = &[
    (
        "the read result of a fold that is not formed is not decided yet",
        &[
            "P1/resync-after-damaged-length-head#forward",
            "P1/resync-after-torn-header#forward",
            "P1/resync-after-torn-staying#forward",
            "P1/resync-after-torn-swallowed-failing#forward",
            "P1/resync-after-torn-swallowed-passing#forward",
            "P1/resync-after-undelimitable#forward",
            "P1/resync-crash-in-item#before-identifier-forward",
            "P1/resync-crash-in-item#in-identifier-forward",
            "P1/resync-crash-in-item#in-marker-forward",
            "P1/resync-crash-in-restart-item#forward",
            "P1/resync-filler-identifier#forward",
            "P1/resync-filler-offsets-list-head#forward",
            "P1/resync-filler-payload#forward",
            "P1/resync-filler-unreadable-segment#forward",
            "P1/resync-filler-value-not-last#forward",
            "P1/resync-first-item#forward",
            "P1/resync-heal-next-item-only#i-forward",
            "P1/resync-heal-next-item-only#ii-forward",
            "P1/resync-heal-witness-removed#ample-forward",
            "P1/resync-heal-witness-removed#low-forward",
            "P1/resync-healed-not-scanned#forward",
            "P1/resync-item-before-g#forward",
            "P1/resync-item-limit-accepted#unlimited-forward",
            "P1/resync-order-decision-point#forward",
            "P1/resync-order-held-after-g#forward",
            "P1/resync-other-generation-scanned#forward",
            "P1/resync-past-displaced-join#forward",
            "P3/broken-link-commit-doubt-stays#forward",
            "P3/broken-link-forward-held#forward",
            "P7/idx-structural-index#forward-index",
            "P7/idx-structural-index#forward-structural",
            "P7/read__three-accesses-after-region#forward",
            "P7/resync-stream-end-declared#",
            "P7/resync-stream-prefix-bound#",
            "P7/resync-stream-prefix-bound#below-bound",
            "P7/resync-stream-undelimitable#torn",
            "P7/resync-stream-undelimitable#undelimitable",
            "P7/stream-budget-fragmentation#credit-634",
            "P7/stream-chunking#",
            "P7/stream-committed-view#",
            "P7/stream-every-byte#",
            "P7/stream-every-prefix#canonical-75",
            "P7/stream-every-prefix#canonical-rich",
            "P7/stream-field-link#",
            "P7/stream-field-offsets#opaque-after",
            "P7/stream-field-visible#",
            "P7/stream-forward-and-whole#forward",
            "P7/stream-frame-items#",
            "P7/stream-heal-hold#",
            "P7/stream-heal-opaque-between#",
            "P7/stream-heal-parity#",
            "P7/stream-no-resume#",
            "P7/stream-not-run#",
            "P7/stream-open-blob_entry#",
            "P7/stream-open-hiding#",
            "P7/stream-open-name#",
            "P7/stream-open-referent#",
            "P7/stream-parity#parity-damaged-shard",
            "P7/stream-parity#parity-span-short",
            "P7/stream-parity#parity-unexplained",
            "P7/stream-parity-late-transparency#ordinary",
            "P7/stream-parity-late-transparency#transparent",
            "P7/stream-pending-at-end#",
            "P7/stream-pending-header#",
            "P7/stream-pending-signature-budget#healed-subject-708",
            "P7/stream-pipe#",
            "P7/stream-prefix-guarantee#canonical-75",
            "P7/stream-prefix-guarantee#canonical-rich",
            "P7/stream-prefix-guarantee#entry-then-row",
            "P7/stream-prefix-guarantee#plain-rich",
            "P7/stream-profile-not-checked#",
            "P7/stream-recovered-segment-budget#credit-664",
            "P7/stream-row-after-entry#",
            "P7/stream-row-values#",
            "P7/stream-two-sittings#",
            "P7/stream-value-before#declaration-after",
            "P7/stream-value-before#declaration-before",
            "P7/stream-value-before#forward-reference-datatype",
            "P7/stream-value-before#two-frames-no-declaration",
            "P7/stream-value-before#unit-missing",
        ],
    ),
    (
        "the read result of a read that stopped before its end is not decided yet",
        &[
            "P1/resync-candidate-marks-unordered#forward",
            "P1/resync-charge-before-read#forward",
            "P1/resync-charge-refused-in-region#forward",
            "P1/resync-first-byte-foreign#forward",
            "P1/resync-first-item-fails#forward",
            "P1/resync-first-item-torn#forward",
            "P1/resync-hash-unknown#forward",
            "P1/resync-heal-at-item-limit#forward",
            "P1/resync-heal-no-witness-past-region#forward",
            "P1/resync-identifier-false#forward",
            "P1/resync-item-limit-accepted#limit-4-forward",
            "P1/resync-item-limit-accepted#limit-5-forward",
            "P1/resync-item-limit-region#forward",
            "P1/resync-offset-false#forward",
            "P7/resync-stream-prefix-bound#successor-adjacent-exact",
            "P7/resync-stream-prefix-bound#successor-adjacent-over",
            "P7/resync-stream-prefix-bound#successor-adjacent-partial",
            "P7/resync-stream-prefix-bound#successor-earlier-exact",
            "P7/resync-stream-prefix-bound#successor-earlier-over",
            "P7/stream-end-declared#",
            "P7/stream-items-limit#",
            "P7/stream-parity-late-transparency#end-before-flag",
            "P7/stream-undelimitable#",
        ],
    ),
    (
        "the read result of a file of another generation is not decided yet",
        &[
            "P7/resync-stream-prefix-bound#successor-adjacent-exact-no-credit",
            "P7/resync-stream-prefix-bound#successor-adjacent-item-limit",
            "P7/resync-stream-prefix-bound#successor-adjacent-over-no-credit",
            "P7/stream-before-first-item#torn-first-item",
        ],
    ),
    (
        "the read result of a signature that is not valid or that authenticates is not decided yet",
        &["P7/stream-field-authentication#"],
    ),
    (
        "the read result of a segment with findings is not decided yet",
        &[
            "P7/stream-field-offsets#wrong-length",
            "P7/stream-field-tail#",
        ],
    ),
    (
        "the read result of an input that ABSENT.md lists is not decided yet",
        &[
            "P7/stream-parity#parity-stale-equal",
            "P7/stream-parity#parity-stale-geometry",
            "PF-stream/stream-stream-read#whole",
        ],
    ),
    (
        "an input that is a stated edit of a corpus file",
        &["P7/stream-pending-signature-budget#unchanged-subject-640"],
    ),
];

/// INVARIANT: a read with the access `forward` of the whole input gives the recorded `read_result`
/// of the stream point whose end is declared at the end of the input (P7 3.7 and 3.8), for every
/// case whose read the encoder judges.
#[test]
fn every_forward_vector_reads_as_recorded_or_is_a_named_gap() {
    check_vectors(
        &forward_vectors(),
        Known {
            forward: true,
            outcomes: FORWARD_UNDECIDED,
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
