// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Selective erasure across two sealed files (P8 4.4, 6 and 7.2), read with and without each
//! file's own key input. The files come from the test-side writer in `common/sealed_file.rs`.
//!
//! Metadata exposure of the files, which a keyless reader sees: the header and the `keys` frame
//! are clear, so the key identifiers, the key contexts, the number of recipient entries and the
//! count of sealed frames are visible. Each sealed frame shows its key index, its ordinal and its
//! ciphertext length, which is the padded plaintext length plus the tag. The record names are sealed inside the padded plaintext.
//! These are the envelope leaks of P8 10.
//!
//! Residual custody assumptions: the segment keys here are fixed test values and are not random;
//! the tests show what a key reproduces, not what a custodian destroyed. A holder of any segment
//! secret, recipient seed or retained master reopens the file, so the tests pin what each surviving
//! path reproduces and never report a file erased while one of them remains.

#[path = "common/sealed_file.rs"]
mod sealed_file;

use gmeow_gts::v2::{
    reader::{read_wire_with_inputs, ReadCapacity},
    sealing::{
        hpke, xwing, NotOpened, RecipientKey, SealedOutcome, SealingInput, SegmentKey as ReadKey,
        SEALED,
    },
    signature::KeyInputs,
};
use sealed_file::{sealed_segment, sealed_segment_with_recipients, Record, SegmentKey};

/// The key of file A: a distinct identifier, a distinct segment key and a distinct context.
fn key_a() -> SegmentKey {
    SegmentKey {
        key_id: [0xa1; 32],
        secret: [0xa2; 32],
        context: b"file-a".to_vec(),
    }
}

/// The key of file B.
fn key_b() -> SegmentKey {
    SegmentKey {
        key_id: [0xb1; 32],
        secret: [0xb2; 32],
        context: b"file-b".to_vec(),
    }
}

/// Read `raw` with the given segment keys and return the outcome of each sealed frame, in order.
fn sealed_outcomes(raw: &[u8], keys: &[ReadKey]) -> Vec<SealedOutcome> {
    sealed_outcomes_with_recipients(raw, keys, &[])
}

/// Read `raw` with the given segment keys and recipient keys and return the outcome of each sealed
/// frame, in order.
fn sealed_outcomes_with_recipients(
    raw: &[u8],
    keys: &[ReadKey],
    recipients: &[RecipientKey],
) -> Vec<SealedOutcome> {
    let inputs = KeyInputs {
        sealing: SealingInput {
            segment_keys: keys,
            recipient_keys: recipients,
        },
        ..KeyInputs::default()
    };
    let capacity = ReadCapacity {
        registry_version: 2,
        ..ReadCapacity::default()
    };
    let read = read_wire_with_inputs(raw, capacity, &inputs, u64::MAX, None)
        .expect("the credits are not exhausted");
    read.segments[0]
        .frames
        .iter()
        .filter(|frame| frame.frame_type == Some(SEALED))
        .map(|frame| frame.sealed.clone().expect("a sealed frame has an outcome"))
        .collect()
}

fn read_key(key: &SegmentKey) -> ReadKey {
    ReadKey {
        key_id: key.key_id,
        segment_key: key.secret,
    }
}

/// INVARIANT: a sealed file opens to its records with the key input of its own file (P8 4.4, 7.2).
#[test]
fn a_sealed_file_opens_with_its_own_key_input() {
    let records = [Record { name: [1; 32] }, Record { name: [2; 32] }];
    let raw = sealed_segment(&key_a(), &records);
    let outcomes = sealed_outcomes(&raw, &[read_key(&key_a())]);
    assert_eq!(outcomes.len(), records.len());
    assert!(
        outcomes
            .iter()
            .all(|outcome| matches!(outcome, SealedOutcome::Opened(_))),
        "{outcomes:?}"
    );
}

/// INVARIANT: without the key of a file, each of its sealed frames is opaque with `missing_key`
/// and gives no record (P8 7.2 step 2), whatever the other file's key does.
#[test]
fn a_sealed_file_without_its_key_is_missing_key() {
    let records = [Record { name: [1; 32] }, Record { name: [2; 32] }];
    let raw_a = sealed_segment(&key_a(), &records);
    let outcomes = sealed_outcomes(&raw_a, &[read_key(&key_b())]);
    assert_eq!(
        outcomes,
        vec![SealedOutcome::NotOpened(NotOpened::MissingKey); records.len()]
    );
}

/// INVARIANT: once the key of file A is withdrawn, every view of A that the writer builds has each
/// sealed frame opaque with `missing_key`, while file B still opens with its own key and gives its
/// record unchanged (P8 7.2 step 2, the withdrawal of item 2 of issue 1045). The views are the full
/// file, an earlier prefix of it and a byte-identical restored copy. Checkpoint and predecessor
/// lineage files are not written by this writer and are not covered here.
#[test]
fn a_withdrawn_key_leaves_every_view_of_a_missing_key_and_file_b_open() {
    let records = [
        Record { name: [1; 32] },
        Record { name: [2; 32] },
        Record { name: [3; 32] },
    ];
    let original = sealed_segment(&key_a(), &records);
    let earlier = sealed_segment(&key_a(), &records[..2]);
    let restored = original.clone();
    let file_b = sealed_segment(&key_b(), &[Record { name: [9; 32] }]);

    for (view, raw, count) in [
        ("original", &original, records.len()),
        ("earlier", &earlier, 2),
        ("restored", &restored, records.len()),
    ] {
        let outcomes = sealed_outcomes(raw, &[read_key(&key_b())]);
        assert_eq!(
            outcomes,
            vec![SealedOutcome::NotOpened(NotOpened::MissingKey); count],
            "view {view}"
        );
    }
    let b_outcomes = sealed_outcomes(&file_b, &[read_key(&key_b())]);
    assert_eq!(b_outcomes.len(), 1);
    assert!(
        matches!(b_outcomes[0], SealedOutcome::Opened(_)),
        "{b_outcomes:?}"
    );
}

/// INVARIANT: a surviving recipient wrap of the segment key of A keeps A readable with no segment
/// key for A (P8 9.1 and 9.4), so A is never reported erased while such a wrap exists (item 3 of
/// issue 1045). Without the recipient's seed the same bytes are missing their key.
#[test]
fn a_surviving_recipient_wrap_keeps_a_readable_without_its_segment_key() {
    let records = [Record { name: [1; 32] }, Record { name: [2; 32] }];
    let seed = [0x31; 32];
    let public = xwing::public_key(&seed);
    let recipient_key_id = hpke::recipient_key_id(hpke::HPKE_BASE_XWING, &public);
    let raw = sealed_segment_with_recipients(&key_a(), &[seed], &records);

    let recipient = RecipientKey {
        suite: hpke::HPKE_BASE_XWING,
        recipient_key_id,
        seed,
    };
    let outcomes = sealed_outcomes_with_recipients(&raw, &[], &[recipient]);
    assert_eq!(outcomes.len(), records.len());
    assert!(
        outcomes
            .iter()
            .all(|outcome| matches!(outcome, SealedOutcome::Opened(_))),
        "{outcomes:?}"
    );

    let without = sealed_outcomes(&raw, &[]);
    assert_eq!(
        without,
        vec![SealedOutcome::NotOpened(NotOpened::MissingKey); records.len()]
    );
}

/// INVARIANT: a segment secret that scope B holds also opens file A under A's original identifier
/// and context, so withdrawing A's identifier does not erase A while that secret survives (the
/// shared-secret path of GUIDE 5.13; item 3 of issue 1045).
#[test]
fn a_shared_secret_retained_from_b_reopens_a_under_a_original_identifier() {
    let records = [Record { name: [1; 32] }, Record { name: [2; 32] }];
    let shared_secret = key_b().secret;
    let file_a = sealed_segment(
        &SegmentKey {
            key_id: key_a().key_id,
            secret: shared_secret,
            context: key_a().context,
        },
        &records,
    );
    let outcomes = sealed_outcomes(
        &file_a,
        &[ReadKey {
            key_id: key_a().key_id,
            segment_key: shared_secret,
        }],
    );
    assert_eq!(outcomes.len(), records.len());
    assert!(
        outcomes
            .iter()
            .all(|outcome| matches!(outcome, SealedOutcome::Opened(_))),
        "{outcomes:?}"
    );
}

/// INVARIANT: a segment key that a retained master secret reproduces opens file A, so A is never
/// reported erased while the master and A's identifier survive (the derivation-root path of GUIDE
/// 5.13; item 3 of issue 1045). The derivation is the test's own: HMAC-free BLAKE3 keyed derivation
/// over the master and the key identifier.
#[test]
fn a_segment_key_reproduced_from_a_retained_master_reopens_a() {
    let records = [Record { name: [1; 32] }, Record { name: [2; 32] }];
    let master = [0x7e; 32];
    let derived = blake3::derive_key(
        "gts2 test master",
        &[master.as_slice(), &key_a().key_id].concat(),
    );
    let file_a = sealed_segment(
        &SegmentKey {
            key_id: key_a().key_id,
            secret: derived,
            context: key_a().context,
        },
        &records,
    );
    let reproduced = blake3::derive_key(
        "gts2 test master",
        &[master.as_slice(), &key_a().key_id].concat(),
    );
    let outcomes = sealed_outcomes(
        &file_a,
        &[ReadKey {
            key_id: key_a().key_id,
            segment_key: reproduced,
        }],
    );
    assert!(
        outcomes
            .iter()
            .all(|outcome| matches!(outcome, SealedOutcome::Opened(_))),
        "{outcomes:?}"
    );
    assert_eq!(outcomes.len(), records.len());
}

/// INVARIANT: a key-agent backup taken before the withdrawal of A still reopens A, so A is never
/// reported erased while the backup survives. The withdrawn agent reads A as `missing_key`, and the
/// retained entry of A opens every record of A (the retained-backup path of GUIDE 5.13; item 3 of
/// issue 1045). File B opens with its own key in both states.
#[test]
fn a_retained_key_agent_backup_reopens_a_after_its_withdrawal() {
    let records = [Record { name: [1; 32] }, Record { name: [2; 32] }];
    let file_a = sealed_segment(&key_a(), &records);
    let file_b = sealed_segment(&key_b(), &[Record { name: [9; 32] }]);
    let backup = read_key(&key_a());

    let withdrawn = sealed_outcomes(&file_a, &[read_key(&key_b())]);
    assert_eq!(
        withdrawn,
        vec![SealedOutcome::NotOpened(NotOpened::MissingKey); records.len()]
    );
    let restored = sealed_outcomes(&file_a, &[backup]);
    assert_eq!(restored.len(), records.len());
    assert!(
        restored
            .iter()
            .all(|outcome| matches!(outcome, SealedOutcome::Opened(_))),
        "{restored:?}"
    );
    let b_outcomes = sealed_outcomes(&file_b, &[read_key(&key_b())]);
    assert!(
        matches!(b_outcomes.as_slice(), [SealedOutcome::Opened(_)]),
        "{b_outcomes:?}"
    );
}

/// The length and the BLAKE3 digest of file A of the three records of
/// `the_writer_reproduces_the_pinned_bytes_of_file_a`.
const PINNED_LENGTH: usize = 779;
const PINNED_DIGEST: &str = "33218ecfcd20d9b3d44bdcff85ef669fecbfdddcf8afc56272d6a4a39a3430c4";

/// INVARIANT: the writer reproduces the pinned bytes of file A, so the same inputs give the same
/// length and digest (issue 1045 item 5: the exact bytes are published by this pin). A change to the
/// framing or the sealing changes the pin and must be made deliberately.
#[test]
fn the_writer_reproduces_the_pinned_bytes_of_file_a() {
    let records = [
        Record { name: [1; 32] },
        Record { name: [2; 32] },
        Record { name: [3; 32] },
    ];
    let raw = sealed_segment(&key_a(), &records);
    assert_eq!(raw.len(), PINNED_LENGTH);
    assert_eq!(blake3::hash(&raw).to_hex().as_str(), PINNED_DIGEST);
}

/// The length and the BLAKE3 digest of file B of the one record of
/// `the_writer_reproduces_the_pinned_bytes_of_file_b`.
const PINNED_B_LENGTH: usize = 353;
const PINNED_B_DIGEST: &str = "d8cc86cbedf96e98b0d285602b346526c65f090eee9239907089d544f5314476";

/// INVARIANT: the writer reproduces the pinned bytes of file B, the file whose key survives the
/// withdrawal of the key of A, so the bytes that a reader of B still opens are published exactly
/// (the exact input bytes of the example).
#[test]
fn the_writer_reproduces_the_pinned_bytes_of_file_b() {
    let raw = sealed_segment(&key_b(), &[Record { name: [9; 32] }]);
    assert_eq!(raw.len(), PINNED_B_LENGTH);
    assert_eq!(blake3::hash(&raw).to_hex().as_str(), PINNED_B_DIGEST);
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

fn outcome_name(outcome: &SealedOutcome) -> String {
    match outcome {
        SealedOutcome::Opened(_) => "opened".to_owned(),
        SealedOutcome::NotOpened(NotOpened::MissingKey) => "missing_key".to_owned(),
        other => format!("{other:?}"),
    }
}

/// Write the fixture that the second reader checks (`python/scripts/check_sealed_ab.py`): files A
/// and B, the key of each, and the outcome that this reader gives each sealed frame of each case.
/// Run it with `just sealed-ab-second-reader`; it writes under `.stage/sealed-ab/` and nowhere in
/// the corpus.
#[test]
#[ignore = "writes the second-reader fixture; run through `just sealed-ab-second-reader`"]
fn write_sealed_ab_fixture() {
    let records = [Record { name: [1; 32] }, Record { name: [2; 32] }];
    let file_a = sealed_segment(&key_a(), &records);
    let file_b = sealed_segment(&key_b(), &[Record { name: [9; 32] }]);
    let cases = [
        ("a_with_own_key", "a", &file_a, read_key(&key_a())),
        ("a_after_withdrawal", "a", &file_a, read_key(&key_b())),
        ("b_with_own_key", "b", &file_b, read_key(&key_b())),
        ("b_with_a_key", "b", &file_b, read_key(&key_a())),
    ];
    let expected: Vec<serde_json::Value> = cases
        .iter()
        .map(|(label, file, raw, key)| {
            let outcomes = sealed_outcomes(raw, std::slice::from_ref(key));
            serde_json::json!({
                "label": label,
                "file": file,
                "key": hex(&key.key_id),
                "outcomes": outcomes.iter().map(outcome_name).collect::<Vec<_>>(),
            })
        })
        .collect();
    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../.stage/sealed-ab");
    std::fs::create_dir_all(&directory).expect("the fixture directory");
    std::fs::write(directory.join("a.gts"), &file_a).expect("file A");
    std::fs::write(directory.join("b.gts"), &file_b).expect("file B");
    let keys = serde_json::json!({
        "a": {"key_id": hex(&key_a().key_id), "segment_key": hex(&key_a().secret)},
        "b": {"key_id": hex(&key_b().key_id), "segment_key": hex(&key_b().secret)},
        "cases": expected,
    });
    std::fs::write(
        directory.join("fixture.json"),
        serde_json::to_vec_pretty(&keys).expect("the fixture as JSON"),
    )
    .expect("the fixture manifest");
}
