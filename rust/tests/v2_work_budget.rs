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

use std::{
    cell::Cell,
    fmt::Write as _,
    fs,
    path::{Path, PathBuf},
};

use gmeow_gts::v2::{
    budget::ReadStopped,
    file_result::{encode_read_result, Claim, ReadAccess, ResultCapacity, ResultError},
    reader::{read_wire_with_inputs, ReadCapacity},
    sealing::{RecipientKey, SealingInput, SegmentKey},
    signature::{HeldKey, KeyInputs},
};
use serde_json::Value;

fn vector_path(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../vectors/v2")
        .join(relative)
}

/// The vector document `name`, given as `<directory>/<file>` without its `.json` suffix.
fn corpus(name: &str) -> Value {
    let path = vector_path(&format!("{name}.json"));
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    serde_json::from_str(&text).expect("the budget vector is JSON")
}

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
        .filter(|file| file.starts_with(prefix) && file.ends_with(".json"))
        .map(|file| format!("{directory}/{}", file.trim_end_matches(".json")))
        .collect();
    names.sort();
    names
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

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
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

/// A credit or limit that a case declares in its `capacity` object.
fn declared(case: &Value, key: &str) -> u64 {
    case["capacity"][key]
        .as_u64()
        .unwrap_or_else(|| panic!("the case declares {key}"))
}

fn capacity(case: &Value, access: ReadAccess) -> ReadCapacity {
    ReadCapacity {
        access,
        stored_bytes_per_frame: declared(case, "stored_bytes_per_frame"),
        decoded_bytes_per_frame: declared(case, "decoded_bytes_per_frame"),
        decoded_bytes_per_read: declared(case, "decoded_bytes_per_read"),
        items_per_read: declared(case, "items_per_read"),
        registry_version: 2,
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
        Err(stop) => {
            return Read {
                stopped: Some(stop.read_stopped()),
                result: Err(ResultError::Unsupported(
                    "a read that ended with read_stopped",
                )),
            }
        }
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
            (Some(stopped), _) => tally.failures.push(format!(
                "{label:?}: expected a read_result, computed {}",
                hex(&stopped.encode())
            )),
            (None, Ok(computed)) if computed == expected => tally.matched += 1,
            (None, Ok(computed)) => tally.failures.push(format!(
                "{label:?}: expected read_result {}, computed {}",
                hex(&expected),
                hex(&computed)
            )),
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

/// The cases that a check of named vectors expects not to compare, by vector name.
#[derive(Clone, Copy, Default)]
struct Known {
    /// Vectors with a case whose read the P7 encoder does not judge yet.
    unjudged: &'static [&'static str],
    /// Vectors with a case whose result differs from the recording.
    diverging: &'static [&'static str],
    /// Whether the check reads the cases that declare the access `forward`, with that access,
    /// instead of every case with the access `whole`.
    forward: bool,
    /// When set, every case that the check does not compare is asserted instead of skipped: the
    /// table groups `<vector>#<label>` keys by the wording of the not-decided result that the read
    /// gives, and the check fails on a case that is not in the table, on a case whose wording
    /// differs and on a listed case that the engine decides.
    undecided: Option<&'static [(&'static str, &'static [&'static str])]>,
}

/// Check every named vector. The report states, for each file, its total, matched, failed and
/// not-checked case counts, and the expected and computed value of each failure. A vector that
/// `known` lists must still be unjudged or diverging, so that a repaired gap is removed from it.
fn check_vectors(names: &[String], known: Known) {
    let mut report = String::new();
    let mut failing = false;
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
        for (label, wording) in &tally.skipped {
            writeln!(report, "  not checked {label:?}: {wording}").expect("a String accepts text");
            actual.push(format!("{name}#{label} => {wording}"));
        }
        let unjudged = known.unjudged.contains(&name.as_str());
        let diverging = known.diverging.contains(&name.as_str());
        let unexpected = (!tally.failures.is_empty() && !diverging)
            || (tally.failures.is_empty() && diverging)
            || (known.undecided.is_none()
                && ((tally.not_checked > 0 && !unjudged) || (tally.not_checked == 0 && unjudged)));
        if unexpected {
            writeln!(report, "  ^ not as the known gaps of this check state")
                .expect("a String accepts text");
        }
        failing |= unexpected;
    }
    if let Some(table) = known.undecided {
        let mut expected: Vec<String> = table
            .iter()
            .flat_map(|(wording, keys)| keys.iter().map(move |key| format!("{key} => {wording}")))
            .collect();
        expected.sort();
        actual.sort();
        if expected != actual {
            failing = true;
            for line in actual.iter().filter(|line| !expected.contains(line)) {
                writeln!(report, "undecided but not asserted: {line}")
                    .expect("a String accepts text");
            }
            for line in expected.iter().filter(|line| !actual.contains(line)) {
                writeln!(
                    report,
                    "asserted undecided but decided or different: {line}"
                )
                .expect("a String accepts text");
            }
        }
    }
    assert!(!failing, "{report}");
}

/// The P3 and P7 labelling vectors with a complete case whose read holds a feature that the P7
/// encoder does not judge yet: a canonical claim and its index and parity frames, a blob, value or
/// record frame, and held or ill-formed content that the fold does not form.
const LABELLING_UNJUDGED: &[&str] = &[
    "P3/labelling-held-fold",
    "P3/labelling-size-at-capacity",
    "P3/labelling-size-family",
    "P3/labelling-weight-records",
    "P3/lowering-doubling",
    "P3/lowering-doubling-leaf",
    "P7/read__labelling__size",
];

/// The labelling vectors whose recorded result the engine does not give yet: the labelled set of
/// a fold that holds a typed-value literal lacks the `record` line of its VALUES pair (P3-34), so
/// its content digest differs.
const LABELLING_DIVERGING: &[&str] = &["P3/lowering-literal-source"];

/// INVARIANT: each key-input debit (tag 9) and each signature verification (tag 5) is taken from the
/// cryptographic credit before its operation, so a read stops at the first debit the credit cannot
/// cover, with that stage's tag (P7 2.2, DEBIT ORDER AND REFUSAL).
#[test]
fn a_signature_read_stops_at_the_debit_the_cryptographic_credit_cannot_cover() {
    check_stops_as_recorded("P7/read__budget__signature");
}

/// INVARIANT: every verification of a repeated signer is debited 20 units at stage 5 before it runs,
/// and the read stops at the first verification the remaining credit cannot cover (P7 2.2).
#[test]
fn repeated_signatures_stop_at_the_first_verification_the_credit_cannot_cover() {
    check_stops_as_recorded("P7/read__budget__signatures-repeated");
}

/// INVARIANT: the worked example of the cryptographic credit spends the unwrap of a recipient entry
/// (tag 1, 38 units), the opening of a sealed frame (tag 2, 22 units), the key inputs (tag 9) and
/// two signatures (tag 5) to a total of 200, so the credit 137 stops at the unwrap, the credit 159
/// at the opening, the credit 199 at the second signature and the credit 200 completes (P7 2.2).
#[test]
fn the_sealed_example_stops_at_the_unwrap_and_the_opening_the_credit_cannot_cover() {
    check_stops_as_recorded("P7/read__budget__sealed-example");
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

/// INVARIANT: each labelling run of a P3 fold (tags 3 and 4) is debited from the labelling credit
/// before it runs, so a guaranteed labelled read stops at the first run the credit cannot cover
/// (P7 2.2, L1 8.6).
#[test]
fn labelling_limit_guaranteed_stops_at_the_labelling_run_the_credit_cannot_cover() {
    check_vectors(
        &["P3/labelling-limit-guaranteed".to_owned()],
        Known::default(),
    );
}

/// INVARIANT: the same labelling debit order holds for a limit that is not guaranteed (P7 2.2, L1 8.6).
#[test]
fn labelling_limit_not_guaranteed_stops_at_the_labelling_run_the_credit_cannot_cover() {
    check_vectors(
        &["P3/labelling-limit-not-guaranteed".to_owned()],
        Known::default(),
    );
}

/// INVARIANT: a fold with twin terms in one component is labelled as one run, and a read with the
/// credit that covers it gives the recorded result (P3 6.4, P7 1.1).
#[test]
fn lowering_twins_in_one_component_reads_as_the_recorded_result() {
    check_vectors(
        &["P3/lowering-twins-one-component".to_owned()],
        Known::default(),
    );
}

/// INVARIANT: every labelling vector of P7 stops at the labelling debit that its credit cannot
/// cover, with the stage of that debit, or gives its recorded result (P7 2.2, L1 8.6).
#[test]
fn read_labelling_vectors_stop_where_their_labelling_credit_cannot_cover_a_debit() {
    check_vectors(
        &vector_names("P7", "read__labelling__"),
        Known {
            unjudged: LABELLING_UNJUDGED,
            diverging: &[],
            forward: false,
            undecided: None,
        },
    );
}

/// INVARIANT: the fold of one quad debits its own fold at stage 3 and the labelled set of the file
/// at stage 4 in that order, and stops at the first debit that the labelling credit cannot cover
/// (P7 2.2, L1 8.6).
#[test]
fn a_one_quad_read_stops_at_the_labelling_debit_the_credit_cannot_cover() {
    check_vectors(&["P7/read__budget__one-quad".to_owned()], Known::default());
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
            unjudged: LABELLING_UNJUDGED,
            diverging: LABELLING_DIVERGING,
            forward: false,
            undecided: None,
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

/// The P8 case vectors with a case that the encoder does not decide yet: `p8-input-precedence`
/// records no result; `p8-private-dictionary` (two cases) and `p8-seal-scope` hold a fold that is
/// not formed (a `forward_reference` or an `opaque_term` row, a clear recipe frame);
/// `p8-sealed-pack` and `p8-sealed-pack-charge` hold a sealed pack with a recipe or a value member
/// (rebuild states and the total rebuilt); `p8-wrap-tamper` holds a lineage in its first segment.
/// The sealed outcome of each of their `keys` and `sealed` frames is still compared with the
/// recording.
const SEALED_UNJUDGED: &[&str] = &[
    "P8/p8-input-precedence",
    "P8/p8-private-dictionary",
    "P8/p8-seal-scope",
    "P8/p8-sealed-pack",
    "P8/p8-sealed-pack-charge",
    "P8/p8-wrap-tamper",
];

/// INVARIANT: every P8 case vector that reads sealed frames gives the recorded `read_result` byte for
/// byte, or is a named gap: a read whose findings of P8 3.4 or whose inner pack, compressed payload
/// or sealed member index the encoder does not decide yet is not checked.
#[test]
fn every_sealed_case_vector_reads_as_recorded_or_is_a_named_gap() {
    check_vectors(
        &sealed_case_vectors(),
        Known {
            unjudged: SEALED_UNJUDGED,
            diverging: &[],
            forward: false,
            undecided: None,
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
            | (18, 1, _, Some(SealedOutcome::Opened(InnerFrame { unfolded: None, .. }))) => true,
            (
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
            // A frame that no judgement reaches: its link is broken or its payload unchecked.
            (_, 3, Some(_), None) => true,
            _ => false,
        };
        assert!(
            agrees,
            "{name} {label:?}: frame {position} of type {kind} is recorded as fold {tag} {reason:?}, the reader decided {outcome:?}"
        );
    }
}

/// The P7 vectors that read sealed frames outside the P8 case vectors, with a case whose read the
/// encoder does not decide yet: `read__capacity__rebuilt-sealed` holds a sealed pack with a recipe
/// and a value member (rebuild states), `read__capacity__total-sealed-at-capacity` a fold that
/// holds a `forward_reference` row, and `idx-sealed` has cases that record no result.
const P7_SEALED_UNJUDGED: &[&str] = &[
    "P7/idx-sealed",
    "P7/read__capacity__rebuilt-sealed",
    "P7/read__capacity__total-sealed-at-capacity",
];

/// The P7 vector whose recorded result is that of a reader of registry version `1` (P7, `Under
/// registry version 1`): the engine implements registry version `2` only, so it computes the
/// segment of a registry version `2` file as a reader of version `2` does.
const P7_SEALED_DIVERGING: &[&str] = &["P7/left-out-sealed"];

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
            unjudged: P7_SEALED_UNJUDGED,
            diverging: P7_SEALED_DIVERGING,
            forward: false,
            undecided: None,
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
        "the read result of a segment with findings is not decided yet",
        &[
            "P1/resync-after-damaged-length-head#forward",
            "P1/resync-after-torn-header#forward",
            "P1/resync-after-torn-staying#forward",
            "P1/resync-after-torn-swallowed-failing#forward",
            "P1/resync-after-torn-swallowed-passing#forward",
            "P1/resync-after-undelimitable#forward",
            "P1/resync-crash-in-item#before-identifier-forward",
            "P1/resync-crash-in-item#in-marker-forward",
            "P1/resync-crash-in-restart-item#forward",
            "P1/resync-filler-offsets-list-head#forward",
            "P1/resync-heal-next-item-only#i-forward",
            "P1/resync-heal-next-item-only#ii-forward",
            "P1/resync-heal-witness-removed#ample-forward",
            "P1/resync-heal-witness-removed#low-forward",
            "P1/resync-item-limit-accepted#unlimited-forward",
            "P1/resync-order-decision-point#forward",
            "P1/resync-order-held-after-g#forward",
            "P7/idx-structural-index#forward-index",
            "P7/idx-structural-index#forward-structural",
            "P7/read__three-accesses-after-region#forward",
            "P7/resync-stream-end-declared#",
            "P7/resync-stream-prefix-bound#",
            "P7/resync-stream-prefix-bound#below-bound",
            "P7/resync-stream-undelimitable#torn",
            "P7/resync-stream-undelimitable#undelimitable",
            "P7/stream-chunking#",
            "P7/stream-every-prefix#canonical-75",
            "P7/stream-every-prefix#canonical-rich",
            "P7/stream-field-offsets#opaque-after",
            "P7/stream-field-offsets#wrong-length",
            "P7/stream-field-tail#",
            "P7/stream-frame-items#",
            "P7/stream-no-resume#",
            "P7/stream-not-run#",
            "P7/stream-parity#parity-damaged-shard",
            "P7/stream-parity#parity-span-short",
            "P7/stream-parity#parity-unexplained",
            "P7/stream-parity-late-transparency#ordinary",
            "P7/stream-parity-late-transparency#transparent",
            "P7/stream-pipe#",
            "P7/stream-prefix-guarantee#canonical-75",
            "P7/stream-prefix-guarantee#canonical-rich",
            "P7/stream-profile-not-checked#",
            "P7/stream-recovered-segment-budget#credit-664",
            "P7/stream-two-sittings#",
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
        "the read result of an opener that is not a readable header is not decided yet",
        &[
            "P1/resync-crash-in-item#in-identifier-forward",
            "P1/resync-filler-unreadable-segment#forward",
            "P1/resync-first-item#forward",
            "P1/resync-past-displaced-join#forward",
        ],
    ),
    (
        "the read result of a fold that is not formed is not decided yet",
        &[
            "P1/resync-filler-identifier#forward",
            "P1/resync-filler-payload#forward",
            "P1/resync-filler-value-not-last#forward",
            "P1/resync-healed-not-scanned#forward",
            "P1/resync-item-before-g#forward",
            "P1/resync-other-generation-scanned#forward",
            "P3/broken-link-forward-held#forward",
            "P7/stream-budget-fragmentation#credit-634",
            "P7/stream-committed-view#",
            "P7/stream-every-byte#",
            "P7/stream-field-link#",
            "P7/stream-field-visible#",
            "P7/stream-heal-hold#",
            "P7/stream-heal-parity#",
            "P7/stream-open-blob_entry#",
            "P7/stream-open-hiding#",
            "P7/stream-open-name#",
            "P7/stream-open-referent#",
            "P7/stream-pending-at-end#",
            "P7/stream-pending-header#",
            "P7/stream-pending-signature-budget#healed-subject-708",
            "P7/stream-prefix-guarantee#entry-then-row",
            "P7/stream-prefix-guarantee#plain-rich",
            "P7/stream-row-after-entry#",
            "P7/stream-row-values#",
            "P7/stream-value-before#declaration-after",
            "P7/stream-value-before#declaration-before",
            "P7/stream-value-before#forward-reference-datatype",
            "P7/stream-value-before#two-frames-no-declaration",
            "P7/stream-value-before#unit-missing",
        ],
    ),
    (
        "the read result of an item that is not a frame is not decided yet",
        &[
            "P3/broken-link-commit-doubt-stays#forward",
            "P7/stream-heal-opaque-between#",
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
        "the read result of the checks of the profile stream is not decided yet",
        &["P7/stream-forward-and-whole#forward"],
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
            undecided: Some(FORWARD_UNDECIDED),
            ..Known::default()
        },
    );
}

/// The P9 reader vectors, and the reads of the converted files that P9 records, by vector name.
fn p9_read_vectors() -> Vec<String> {
    let mut names = vector_names("P9", "reader__");
    names.extend(vector_names("P9", "convert__storage-two-converters"));
    names
}

/// The P9 read vectors whose read the P7 encoder does not judge yet: the read result of a file of
/// another generation (the first-generation reader's own result form for `first_and_second`, the
/// finding `unsupported_generation` for `second_only`), of an item that is not a frame, and of a
/// header that claims the canonical form (the canonical check).
const P9_READ_UNJUDGED: &[&str] = &[
    "P9/convert__storage-two-converters",
    "P9/reader__first-and-second",
    "P9/reader__header-late",
    "P9/reader__mixed",
    "P9/reader__second-only",
    "P9/reader__version-two-map",
];

/// INVARIANT: a `second_only` reader reports a first-generation file as `unsupported_generation`
/// and a file of this generation that holds a first-generation header after its first item as an
/// opaque item (P9 1, P9-2, P9-5); the reads of converted files give the recorded result (P9 2).
#[test]
fn every_p9_read_vector_reads_as_recorded_or_is_a_named_gap() {
    check_vectors(
        &p9_read_vectors(),
        Known {
            unjudged: P9_READ_UNJUDGED,
            ..Known::default()
        },
    );
}
