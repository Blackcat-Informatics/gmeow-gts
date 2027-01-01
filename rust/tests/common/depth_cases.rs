// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Crafted segments whose payloads nest deeper than the bound (P1 6.3a, P8 7.2 DEPTH), each with
//! its result under both accesses. The fields of a frame are written in hexadecimal.

use ciborium::Value;
use gmeow_gts::v2::{
    file_result::{encode_read_result, Claim, ResultCapacity},
    reader::{read_wire_with_inputs, ReadAccess, ReadCapacity},
    sealing::{associated_data, pad, SealKeys, SealingInput, SegmentKey},
    signature::KeyInputs,
};

use super::{hex_text::hex, items};

/// The refusal for depth, as its finding code and reason.
const DEPTH: (u64, u64) = (20, 100);
const BROKEN: (u64, u64) = (11, 0);
/// `unknown_enumeration_value` with `unknown_frame_type`.
const UNKNOWN_TYPE: (u64, u64) = (5, 2);
const UNSUPPORTED: (u64, u64) = (6, 0);
/// The reasons of `malformed_value`.
const WRONG_TYPE: (u64, u64) = (7, 4);
const WRONG_LENGTH: (u64, u64) = (7, 5);
const OUT_OF_RANGE: (u64, u64) = (7, 6);
const UNREGISTERED: (u64, u64) = (7, 7);
const REPEATED: (u64, u64) = (7, 8);
const INCONSISTENT: (u64, u64) = (7, 9);
const FORBIDDEN: (u64, u64) = (7, 10);
const PADDING: (u64, u64) = (7, 93);

/// The payload state, and the fold state as `0` or its opaque reason.
const VERIFIED: u64 = 1;
const UNCHECKED: u64 = 3;
const FOLDED: u64 = 0;
const DAMAGED: u64 = 1;
const MALFORMED: u64 = 2;
const UNKNOWN_FRAME: u64 = 3;
const CRITICAL: u64 = 4;
const STOPPED: u64 = 5;
const CHAIN_BREAK: u64 = 6;
const CAPACITY: u64 = 7;
const UNKNOWN_CODEC: u64 = 8;

const KEY: SegmentKey = SegmentKey {
    key_id: [1; 32],
    segment_key: [2; 32],
};
const QUADS: &str = "820101";
const ONE_QUAD: &str = "8481828101018182020181018101";

/// One frame; a flag of `None` is the one that its type requires.
#[derive(Clone)]
struct Frame {
    kind: u64,
    content: String,
    payload: String,
    critical: Option<bool>,
    transparent: Option<bool>,
    /// The target of a `stored_reference`, which stores no bytes of its own.
    target: Option<u8>,
    /// Whether another identifier than the computed one is stored.
    broken: bool,
    /// The bytes of `decoded_length` in place of the length of the payload.
    length: Option<&'static str>,
    /// The bytes of `storage` and `payload` in place of plain storage.
    storage: Option<&'static str>,
}

/// The findings, the payload state and the fold state of a frame.
type Outcome = (Vec<(u64, u64)>, u64, u64);

/// The parts of a read result that the cases state.
struct Read {
    links: Vec<u64>,
    frames: Vec<Outcome>,
    integrity: u64,
}

fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len() % 2 == 0, "whole bytes: {text}");
    (0..text.len())
        .step_by(2)
        .map(|at| {
            text.get(at..at + 2)
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
                .expect("a hexadecimal byte")
        })
        .collect()
}

/// The CBOR head of major type `major` with `argument`.
fn head(major: u8, argument: usize) -> Vec<u8> {
    let major = major << 5;
    let argument = u32::try_from(argument).expect("a short item");
    match argument {
        0..=23 => vec![major | argument.to_le_bytes()[0]],
        24..=0xff => vec![major | 0x18, argument.to_le_bytes()[0]],
        0x100..=0xffff => [&[major | 0x19][..], &argument.to_be_bytes()[2..]].concat(),
        _ => [&[major | 0x1a][..], &argument.to_be_bytes()].concat(),
    }
}

/// `levels` arrays around a scalar, which stands `levels` below the first item.
fn chain(levels: usize) -> String {
    format!("{}00", "81".repeat(levels))
}

fn digest(byte: u8) -> String {
    format!("5820{}", format!("{byte:02x}").repeat(32))
}

/// One binding of a triple nested through its objects, whose deepest item stands at depth 1025.
fn deep_bindings() -> String {
    let zero = digest(0);
    format!(
        "8182{}820282{zero}41628202{zero}",
        "820383820100820100".repeat(510)
    )
}

fn frame(kind: u64, content: &str, payload: &str) -> Frame {
    Frame {
        kind,
        content: content.to_owned(),
        payload: payload.to_owned(),
        critical: None,
        transparent: None,
        target: None,
        broken: false,
        length: None,
        storage: None,
    }
}

/// A critical `quads` frame with a value of registry version 4, which stops the fold of a reader
/// of version 3.
fn stop() -> Frame {
    frame(2, "820901", ONE_QUAD)
}

fn keys() -> Frame {
    frame(
        17,
        "820100",
        &format!("828183{}014080", hex_digest_of_key()),
    )
}

fn hex_digest_of_key() -> String {
    format!("5820{}", hex(&KEY.key_id))
}

fn header(version: u8) -> Vec<u8> {
    unhex(&format!("870102{version:02x}01810181018101"))
}

/// Append `frame` after the frame of identifier `previous`, which becomes its own.
fn append(data: &mut Vec<u8>, previous: &mut [u8; 32], frame: &Frame) {
    let flag = |set| if set { 0xf5 } else { 0xf4 };
    let payload = unhex(&frame.payload);
    let mut fields = head(0, usize::try_from(frame.kind).expect("a small code"));
    fields.push(flag(
        frame
            .critical
            .unwrap_or(frame.kind < 14 || frame.kind == 18),
    ));
    fields.push(flag(
        frame.transparent.unwrap_or(matches!(frame.kind, 16 | 23)),
    ));
    fields.extend(unhex(&frame.content));
    fields.extend(frame.length.map_or_else(|| head(0, payload.len()), unhex));
    fields.extend([0x58, 0x20]);
    fields.extend(blake3::derive_key("gts2 payload", &payload));
    let preimage = [&[0x87, 0x58, 0x20][..], &previous[..], &fields].concat();
    *previous = blake3::derive_key("gts2 frame", &preimage);
    data.extend([0x8b, 0x02]);
    data.extend(fields);
    if let Some(target) = frame.target {
        data.extend([0x82, 0x03, target, 0x40]);
    } else if let Some(storage) = frame.storage {
        data.extend(unhex(storage));
    } else {
        data.extend([0x81, 0x01]);
        data.extend(head(2, payload.len()));
        data.extend(payload);
    }
    data.extend([0x58, 0x20]);
    data.push(previous[0] ^ u8::from(frame.broken));
    data.extend(&previous[1..]);
    data.push(0x80);
}

/// A segment of registry version `version` with `frames`, each linked to the one before it.
fn segment(version: u8, frames: &[Frame]) -> Vec<u8> {
    let mut data = header(version);
    let mut previous = blake3::derive_key("gts2 header", &data);
    for frame in frames {
        append(&mut data, &mut previous, frame);
    }
    data
}

/// The sealed frame of ordinal `ordinal` that holds the inner record `record`.
fn sealed_frame(h0: &[u8; 32], ordinal: u8, record: &str) -> Frame {
    let ad = associated_data(h0, &KEY.key_id, &[], 0, u64::from(ordinal));
    let (sv, ciphertext) = SealKeys::derive(&KEY.segment_key)
        .seal(&ad, &pad(unhex(record)))
        .expect("a short plaintext");
    let content = format!("8300{ordinal:02x}5820{}", hex(&sv));
    frame(18, &content, &hex(&ciphertext))
}

/// A `keys` frame, a sealed frame of each inner record of `inner` and the frames of `after`.
fn sealed(version: u8, inner: &[String], after: &[Frame]) -> Vec<u8> {
    let h0 = blake3::derive_key("gts2 header", &header(version));
    let mut frames = vec![keys()];
    for (ordinal, record) in (1..).zip(inner) {
        frames.push(sealed_frame(&h0, ordinal, record));
    }
    frames.extend_from_slice(after);
    segment(version, &frames)
}

/// A parity frame of the first byte of a segment of identifier `h0`, whose predecessor is `anchor`.
/// Its table holds, which is what a read needs to resume at it (P5 7.2, step 6).
fn parity(h0: &[u8; 32], anchor: &[u8; 32]) -> Frame {
    let shard = format!("50{}", "00".repeat(16));
    let lists = format!("81{shard}84{}", shard.repeat(4));
    let table = unhex(&format!("835820{}{lists}", hex(h0)));
    let content = format!(
        "850100015820{}5820{}",
        hex(anchor),
        hex(&blake3::derive_key("gts2 parity table", &table)),
    );
    let payload = format!("83{lists}590100{}", "00".repeat(256));
    frame(16, &content, &payload)
}

/// The record of an inner frame with plain storage.
fn inner(kind: u8, content: &str, payload: &str) -> String {
    let decoded = unhex(payload);
    format!(
        "86{kind:02x}{content}{}5820{}8101{}{payload}",
        hex(&head(0, decoded.len())),
        hex(&blake3::derive_key("gts2 payload", &decoded)),
        hex(&head(2, decoded.len())),
    )
}

fn number(value: &Value) -> u64 {
    u64::try_from(value.as_integer().expect("an integer")).expect("unsigned")
}

/// The last segment of the result of reading `data` by a reader of registry version `reader`.
fn read(data: &[u8], reader: u64, access: ReadAccess) -> Read {
    read_within(
        data,
        ReadCapacity {
            registry_version: reader,
            access,
            ..ReadCapacity::default()
        },
    )
}

/// The last segment of the result of reading `data` within `capacity`.
fn read_within(data: &[u8], capacity: ReadCapacity) -> Read {
    let reader = capacity.registry_version;
    let held = [KEY];
    let inputs = KeyInputs {
        sealing: SealingInput {
            segment_keys: if reader > 1 { &held } else { &[] },
            recipient_keys: &[],
        },
        ..KeyInputs::default()
    };
    let read =
        read_wire_with_inputs(data, capacity, &inputs, u64::MAX, None).expect("a completed read");
    let claim = Claim {
        readers: 2,
        registry_version: reader,
        profiles: Vec::new(),
        holds_reference_encoder: false,
    };
    let record = ResultCapacity {
        read: capacity,
        cryptographic_units: u64::MAX,
        rebuilt_bytes_per_read: 1 << 37,
        formed_bytes_per_read: 1 << 37,
    };
    let encoded = encode_read_result(&read, &claim, &record, &inputs).expect("a read result");
    let result: Value = ciborium::from_reader(encoded.as_slice()).expect("CBOR");
    let segments = items(&items(&items(&result)[6])[1]);
    let segment = items(&segments[segments.len() - 1]);
    let frames = items(&segment[16]);
    Read {
        links: frames
            .iter()
            .map(|frame| number(&items(frame)[4]))
            .collect(),
        frames: frames.iter().map(|frame| outcome(items(frame))).collect(),
        integrity: number(&segment[8]),
    }
}

fn outcome(frame: &[Value]) -> Outcome {
    let findings = items(&frame[frame.len() - 1])
        .iter()
        .map(|finding| {
            let finding = items(finding);
            let reason = items(&finding[1]).get(1).map_or(0, number);
            if (number(&finding[0]), reason) == DEPTH {
                // The finding states the extent of the item of the frame and the refused depth.
                assert_eq!(number(&items(&finding[4])[1]), number(&frame[1]));
                assert_eq!(number(&items(&finding[5])[1]), number(&frame[2]));
                assert_eq!(number(&items(&finding[6])[1]), 1025);
            }
            (number(&finding[0]), reason)
        })
        // Each frame stands past the last commit, and a row may name a term of no frame.
        .filter(|&(code, _)| !matches!(code, 17 | 22 | 23))
        .collect();
    let fold = items(&frame[8]);
    (
        findings,
        number(&items(&frame[5])[0]),
        fold.get(1).map_or(FOLDED, number),
    )
}

/// Require `want` of the frame at `at` of the last segment, under both accesses.
fn check(label: &str, data: &[u8], reader: u64, at: usize, want: &Outcome) {
    for access in [ReadAccess::Whole, ReadAccess::Forward] {
        let found = read(data, reader, access);
        assert_eq!(&found.frames[at], want, "{label}, {access:?}");
    }
}

/// `check` by a reader of registry version 3 with the limits of `limits`.
fn check_within(label: &str, data: &[u8], limits: ReadCapacity, at: usize, want: &Outcome) {
    for access in [ReadAccess::Whole, ReadAccess::Forward] {
        let capacity = ReadCapacity {
            registry_version: 3,
            access,
            ..limits
        };
        let found = read_within(data, capacity);
        assert_eq!(&found.frames[at], want, "{label}, {access:?}");
    }
}

/// Check every case against a reader of registry version 3.
pub(crate) fn check_all() {
    clear_failures_before_the_refusal();
    clear_refusals();
    certifications_and_summaries();
    string_index_options();
    references_and_healed_links();
    outcomes_of_a_reference_itself();
    stops_of_the_fold();
    layout_of_a_keys_frame();
    transparent_frames();
    sealed_records();
    sealed_payloads();
    failures_that_a_clear_frame_shares();
    indexes_after_the_end_of_the_fold();
    indexes_of_a_sealed_segment_after_the_end_of_the_fold();
    flags_after_the_end_of_the_fold();
    openings_after_the_end_of_the_fold();
}

/// A typed failure that the bytes before the first too deep item decide stands without a refusal.
fn clear_failures_before_the_refusal() {
    let zero = digest(0);
    let deep = chain(1023);
    let base = "8407818201010101";
    let recipe = format!("84{zero}0582030001");
    let scheme = format!("860081018201{zero}010901");
    let cases = [
        // The id base is judged against the terms before the frame, before any payload byte.
        (3, 1, base, format!("828180{deep}"), INCONSISTENT),
        (4, 1, base, format!("82818209{deep}80"), INCONSISTENT),
        (3, 3, QUADS, format!("838180{deep}80"), WRONG_LENGTH),
        (3, 5, "8101", format!("818260{deep}"), WRONG_TYPE),
        (3, 10, &recipe, format!("81{deep}"), UNREGISTERED),
        (3, 13, "820100", format!("828180{deep}"), WRONG_LENGTH),
        // The role of a snapshot is judged before its body, whose map stands before the chain.
        (4, 19, "80", format!("8204{deep}"), UNREGISTERED),
        (3, 19, "80", format!("820182a0{deep}"), WRONG_TYPE),
        // The interval of a summary, the revision of an executable and the scheme of a string
        // index are values of the content record.
        (3, 22, "820001", format!("81{}", chain(1100)), OUT_OF_RANGE),
        (3, 24, "8102", format!("81{deep}"), OUT_OF_RANGE),
        (3, 24, "8101", format!("8f{deep}"), WRONG_TYPE),
        (3, 25, &scheme, format!("81{deep}"), UNREGISTERED),
        // The key table is read past a cipher that the reader does not hold.
        (
            3,
            17,
            "820100",
            format!("8281{}", chain(1100)),
            WRONG_LENGTH,
        ),
        (
            4,
            17,
            "820100",
            format!("828183{zero}09{deep}80"),
            WRONG_TYPE,
        ),
        // A byte after the one item of the payload.
        (
            3,
            2,
            QUADS,
            format!("{ONE_QUAD}{}", chain(1024)),
            WRONG_LENGTH,
        ),
    ];
    for (version, kind, content, payload, reason) in cases {
        let data = segment(version, &[frame(kind, content, &payload)]);
        let want = (vec![reason], VERIFIED, MALFORMED);
        check(&format!("type {kind} {content}"), &data, 3, 0, &want);
    }
    // The ids of a `terms` frame that is not folded stay reserved.
    let terms = [
        frame(1, "8400818201010101", &format!("828180{}", chain(1100))),
        frame(1, "8401818201010101", ONE_TERM),
    ];
    check(
        "ids",
        &segment(3, &terms),
        3,
        1,
        &(vec![], VERIFIED, FOLDED),
    );
    // After the fold has stopped an index is still judged.
    let index = frame(15, &format!("8201{zero}"), &format!("86818180{deep}"));
    let want = (vec![WRONG_LENGTH], VERIFIED, MALFORMED);
    check("index", &segment(4, &[stop(), index]), 3, 1, &want);
}

/// The content record and the payload of a `terms` frame of one term.
const ONE_TERM: &str = "82818401810081054575726e3a6180";

/// One refused frame: the registry version of the segment, the position of the frame, the frames,
/// the findings of the frame and its fold state.
type Refusal = (u8, usize, Vec<Frame>, Vec<(u64, u64)>, u64);

/// The refusals that the version of the reader alone decides.
fn refusals_by_the_reader() -> Vec<Refusal> {
    let deep = chain(1023);
    let newer_rows = format!("8481828109{deep}8080");
    let quad = || frame(2, QUADS, ONE_QUAD);
    vec![
        // The version of the reader decides, whatever that of the segment.
        (
            1,
            0,
            vec![frame(6, "8101", &deep_bindings())],
            vec![DEPTH],
            CAPACITY,
        ),
        (
            3,
            0,
            vec![frame(19, "80", &format!("8201{deep}"))],
            vec![DEPTH],
            CAPACITY,
        ),
        // A value of a newer version is no failure, and the refusal adds no unknown type.
        (
            4,
            0,
            vec![frame(2, QUADS, &newer_rows)],
            vec![DEPTH],
            CAPACITY,
        ),
        (
            4,
            1,
            vec![
                quad(),
                frame(22, "820001", &format!("81830901{}", chain(1022))),
            ],
            vec![DEPTH],
            CAPACITY,
        ),
    ]
}

/// The refusals of frames that no rule of a part judges, and those beside a rule that reads no
/// byte of the payload.
fn refusals_without_a_part() -> Vec<Refusal> {
    let zero = digest(0);
    let deep = chain(1023);
    let shallow_rows = format!("848180{deep}8080");
    let newer_index = format!("8681821863{deep}80808080");
    let index = |content: &str| frame(15, &format!("82{content}{zero}"), &newer_index);
    vec![
        // The content of a frame with a broken link or a malformed envelope is not judged.
        (
            3,
            0,
            vec![Frame {
                broken: true,
                ..frame(17, "820100", &format!("8281{}", chain(1100)))
            }],
            vec![BROKEN, DEPTH],
            CHAIN_BREAK,
        ),
        (
            3,
            0,
            vec![Frame {
                critical: Some(false),
                ..frame(2, QUADS, &shallow_rows)
            }],
            vec![FORBIDDEN, DEPTH],
            MALFORMED,
        ),
        (
            3,
            0,
            vec![Frame {
                critical: Some(true),
                ..frame(17, "820100", &format!("81{}", chain(1024)))
            }],
            vec![FORBIDDEN, DEPTH],
            MALFORMED,
        ),
        // After the fold has stopped no part judges the frame, and a `keys` frame has no finding.
        (
            4,
            1,
            vec![stop(), frame(2, QUADS, &shallow_rows)],
            vec![DEPTH],
            STOPPED,
        ),
        (
            4,
            1,
            vec![stop(), frame(17, "820000", &format!("8281{}", chain(1100)))],
            vec![DEPTH],
            STOPPED,
        ),
        // The refusal and the rule of an index in a sealed segment (P8-28) stand together.
        (
            4,
            1,
            vec![keys(), index("01")],
            vec![DEPTH, FORBIDDEN],
            MALFORMED,
        ),
        (
            4,
            0,
            vec![index("00"), keys()],
            vec![DEPTH, FORBIDDEN],
            MALFORMED,
        ),
    ]
}

/// The refusal stands where no typed failure of the payload is made.
fn clear_refusals() {
    let cases = refusals_by_the_reader()
        .into_iter()
        .chain(refusals_without_a_part());
    for (row, (version, at, frames, mut findings, fold)) in cases.enumerate() {
        let label = format!("refusal {row}");
        let data = segment(version, &frames);
        for access in [ReadAccess::Whole, ReadAccess::Forward] {
            let mut found = read(&data, 3, access).frames.swap_remove(at);
            found.0.sort_unstable();
            findings.sort_unstable();
            assert_eq!(
                found,
                (findings.clone(), UNCHECKED, fold),
                "{label}, {access:?}"
            );
        }
    }
    // A reader of an earlier version applies no bound.
    let data = segment(2, &[frame(6, "8101", &deep_bindings())]);
    check("earlier reader", &data, 2, 0, &(vec![], VERIFIED, FOLDED));
}

/// A certification and a summary are judged in the order of their bytes (P11 1.1 and P5 4.5).
fn certifications_and_summaries() {
    let deep = "81".repeat(1100);
    let entry = "830201840801480000000000000000".to_owned() + "4100";
    // A certification follows a header of its own, so it stands in a second segment.
    let certified = |payload: &str| {
        let first = segment(3, &[frame(2, QUADS, ONE_QUAD)]);
        [first, segment(3, &[frame(20, "80", payload)])].concat()
    };
    for tail in ["00", "a0", "f6", "1801"] {
        let want = (vec![WRONG_LENGTH], VERIFIED, MALFORMED);
        check(
            "certification",
            &certified(&format!("{deep}{tail}")),
            3,
            0,
            &want,
        );
    }
    // The statement of the wrong type stands before the map and before the trailing byte.
    let want = (vec![WRONG_TYPE], VERIFIED, MALFORMED);
    check("statement", &certified("8400a081018000"), 3, 0, &want);

    // The place of a certification is judged before its payload.
    let want = (vec![FORBIDDEN], VERIFIED, MALFORMED);
    let misplaced = [frame(2, QUADS, ONE_QUAD), frame(20, "80", &deep)];
    check("misplaced", &segment(3, &misplaced), 3, 1, &want);

    let repeated = format!("82{entry}{entry}");
    for (version, payload, finding, fold) in [
        // The kind is judged before the length of the entry.
        (4, "81820900", UNKNOWN_TYPE, UNKNOWN_FRAME),
        (3, "81820900", UNREGISTERED, MALFORMED),
        (3, "8183090180", UNREGISTERED, MALFORMED),
        (3, "81820100", WRONG_LENGTH, MALFORMED),
        (3, "8180", WRONG_LENGTH, MALFORMED),
        (3, repeated.as_str(), REPEATED, MALFORMED),
    ] {
        let frames = [frame(2, QUADS, ONE_QUAD), frame(22, "820001", payload)];
        let want = (vec![finding], VERIFIED, fold);
        check(payload, &segment(version, &frames), 3, 1, &want);
    }
}

/// The envelope check reads the shape of an option, so the link holds; its tag is a value of the
/// content record, judged by its part (P1 5.1). A tag that only a later version may hold makes the
/// frame one of unknown type (P2-62), and a refusal for depth stands over it.
fn string_index_options() {
    for version in [3, 4] {
        for (tag, zero) in [
            ("8100", true),
            ("820000", true),
            ("8103", false),
            ("83030000", false),
        ] {
            for (payload, deep) in [(chain(1101), true), ("80".to_owned(), false)] {
                let content = format!("8600{tag}8201{}010101", digest(0));
                let data = segment(version, &[frame(25, &content, &payload)]);
                let want = match (version == 3 || zero, deep) {
                    (true, _) => (vec![UNREGISTERED], VERIFIED, MALFORMED),
                    (false, true) => (vec![DEPTH], UNCHECKED, CAPACITY),
                    (false, false) => (vec![UNKNOWN_TYPE], VERIFIED, UNKNOWN_FRAME),
                };
                check(
                    &format!("tag {tag} version {version} deep {deep}"),
                    &data,
                    3,
                    0,
                    &want,
                );
                assert_eq!(read(&data, 3, ReadAccess::Whole).links, [1], "{tag}");
            }
        }
    }
}

/// A `stored_reference` has the outcome that its target has in the end (P1-40c).
fn references_and_healed_links() {
    let shallow = format!("848180{}8080", chain(1023));
    let pair = |target: Frame| {
        let reference = Frame {
            target: Some(0),
            ..target.clone()
        };
        segment(3, &[target, reference])
    };
    let data = pair(frame(6, "8101", &deep_bindings()));
    check("target", &data, 3, 0, &(vec![DEPTH], UNCHECKED, CAPACITY));
    check("reference", &data, 3, 1, &(vec![], UNCHECKED, CAPACITY));
    let data = pair(frame(2, QUADS, &shallow));
    for at in [0, 1] {
        let want = (vec![WRONG_LENGTH], VERIFIED, MALFORMED);
        check("malformed target", &data, 3, at, &want);
    }
    let healed = Frame {
        broken: true,
        ..frame(2, QUADS, &shallow)
    };
    let data = segment(3, &[healed, frame(2, QUADS, ONE_QUAD)]);
    let want = (vec![(12, 0), WRONG_LENGTH], VERIFIED, MALFORMED);
    check("healed", &data, 3, 0, &want);
}

/// A `stored_reference` to the frame at `target`, with the other fields of `of`.
fn to(target: u8, of: &Frame) -> Frame {
    Frame {
        target: Some(target),
        ..of.clone()
    }
}

/// A reference runs the steps before the lookup itself, and a failed lookup is its own damage: the
/// refusal of its target for depth replaces neither (P1-40c, P1 5.4).
fn outcomes_of_a_reference_itself() {
    let deep = frame(6, "8101", &deep_bindings());
    let size = u64::try_from(unhex(&deep.payload).len()).expect("a short payload");
    total_of_a_reference(&deep, size);
    failed_lookups(&deep);
    references_to_refused_rows();
    references_to_a_refused_codec();
    stored_size_of_a_reference(&deep, size);
}

/// The total of decoded bytes is charged before the lookup.
fn total_of_a_reference(deep: &Frame, size: u64) {
    let data = segment(3, &[deep.clone(), to(0, deep)]);
    let limits = ReadCapacity {
        decoded_bytes_per_read: size + 1,
        ..ReadCapacity::default()
    };
    check_within(
        "target before the total",
        &data,
        limits,
        0,
        &(vec![DEPTH], UNCHECKED, CAPACITY),
    );
    check_within(
        "total of the reference",
        &data,
        limits,
        1,
        &(vec![(20, 86)], UNCHECKED, CAPACITY),
    );
}

/// A lookup that fails is the damage of the reference itself.
fn failed_lookups(deep: &Frame) {
    let missing = (vec![(13, 103)], 2, DAMAGED);
    let other = Frame {
        kind: 7,
        ..to(0, deep)
    };
    check(
        "target of another type",
        &segment(3, &[deep.clone(), other]),
        3,
        1,
        &missing,
    );
    let refused = Frame {
        critical: Some(false),
        ..deep.clone()
    };
    let data = segment(3, &[refused, to(0, deep)]);
    check("malformed target", &data, 3, 1, &missing);
    let data = segment(3, &[deep.clone(), to(0, deep), to(1, deep)]);
    check("target that is a reference", &data, 3, 2, &missing);
}

/// The refusal of the target comes before the length and the digest of the reference, also when
/// only the end of the fold decides it.
fn references_to_refused_rows() {
    let rows = frame(2, QUADS, &format!("848180{}8080", chain(1023)));
    for (label, payload) in [
        ("length", format!("{}00", rows.payload)),
        ("digest", rows.payload.replace("8080", "8081")),
    ] {
        let reference = Frame {
            payload,
            ..to(1, &rows)
        };
        let data = segment(4, &[stop(), rows.clone(), reference]);
        check(label, &data, 3, 2, &(vec![], UNCHECKED, STOPPED));
        for access in [ReadAccess::Whole, ReadAccess::Forward] {
            assert_eq!(read(&data, 3, access).integrity, 2, "{label}, {access:?}");
        }
    }
}

/// Any other refusal of the target gives the reference its state and no finding.
fn references_to_a_refused_codec() {
    let newer = Frame {
        storage: Some("82090040"),
        ..frame(2, QUADS, ONE_QUAD)
    };
    let data = segment(
        4,
        &[
            newer.clone(),
            Frame {
                storage: None,
                ..to(0, &newer)
            },
        ],
    );
    check(
        "codec of the target",
        &data,
        3,
        0,
        &(vec![(5, 1)], UNCHECKED, UNKNOWN_CODEC),
    );
    check(
        "codec of the reference",
        &data,
        3,
        1,
        &(vec![], UNCHECKED, UNKNOWN_CODEC),
    );
}

/// The stored size of a frame is that of its own bytes, which a reference does not have.
fn stored_size_of_a_reference(deep: &Frame, size: u64) {
    let data = segment(3, &[deep.clone(), to(0, deep)]);
    let limits = ReadCapacity {
        stored_bytes_per_frame: size - 1,
        ..ReadCapacity::default()
    };
    check_within(
        "size of the target",
        &data,
        limits,
        0,
        &(vec![(20, 31)], UNCHECKED, CAPACITY),
    );
    check_within(
        "size of the reference",
        &data,
        limits,
        1,
        &(vec![], UNCHECKED, CAPACITY),
    );
}

/// A critical frame of an unknown type stops the fold whatever else its envelope breaks (P1 3.3,
/// P2-59), and a newer inner type stops it at any sealed frame that opens (P8-33).
fn stops_of_the_fold() {
    let quad = frame(2, QUADS, ONE_QUAD);
    let stopped = (vec![], VERIFIED, STOPPED);
    let unknown = Frame {
        critical: Some(true),
        length: Some("60"),
        ..frame(30, "80", "")
    };
    let data = segment(4, &[unknown.clone(), quad.clone()]);
    check(
        "malformed unknown",
        &data,
        3,
        0,
        &(vec![UNSUPPORTED, WRONG_TYPE], 2, MALFORMED),
    );
    check("after a malformed unknown", &data, 3, 1, &stopped);
    order_beside_the_stop(&unknown, &quad);
    let ancillary = Frame {
        critical: Some(false),
        ..unknown
    };
    let data = segment(4, &[ancillary, quad.clone()]);
    check(
        "malformed ancillary",
        &data,
        3,
        0,
        &(vec![UNKNOWN_TYPE, WRONG_TYPE], 2, MALFORMED),
    );
    check(
        "after a malformed ancillary",
        &data,
        3,
        1,
        &(vec![], VERIFIED, FOLDED),
    );

    let h0 = blake3::derive_key("gts2 header", &header(4));
    let newer = sealed_frame(&h0, 1, &inner(12, "80", "80"));
    let healed = Frame {
        broken: true,
        ..newer
    };
    let data = segment(4, &[keys(), healed, quad.clone()]);
    check(
        "healed sealed",
        &data,
        3,
        1,
        &(vec![(12, 0), UNSUPPORTED], VERIFIED, CRITICAL),
    );
    check("after a healed sealed", &data, 3, 2, &stopped);

    // The read resumes at a parity frame after a byte that begins no item, so the next frame is
    // detached. A forward read does not resume there.
    let first = sealed_frame(&h0, 1, &inner(2, QUADS, ONE_QUAD));
    let mut data = segment(4, &[keys(), first]);
    data.push(0xff);
    let mut previous = [9; 32];
    append(&mut data, &mut previous, &parity(&h0, &[9; 32]));
    previous = [9; 32];
    let newer = sealed_frame(&h0, 2, &inner(12, "80", "80"));
    append(&mut data, &mut previous, &newer);
    append(&mut data, &mut previous, &quad);
    let frames = read(&data, 3, ReadAccess::Whole).frames;
    assert_eq!(frames.len(), 5, "the read resumes");
    assert_eq!(
        frames[3],
        (vec![UNSUPPORTED], VERIFIED, CRITICAL),
        "detached"
    );
    assert_eq!(frames[4], stopped, "after a detached frame");
}

/// `unsupported_critical` stands at the step ITEMS, before the `malformed_value` of the same step by
/// its encoding, and before the findings of the steps LINKS and PAYLOAD CHECK (P7 1.4).
fn order_beside_the_stop(malformed: &Frame, after: &Frame) {
    let sound = frame(30, "80", "80");
    let broken = |frame: &Frame| Frame {
        broken: true,
        critical: Some(true),
        ..frame.clone()
    };
    let other_bytes = Frame {
        critical: Some(true),
        storage: Some("81014100"),
        ..sound.clone()
    };
    for (label, frame, want) in [
        (
            "malformed and broken",
            broken(malformed),
            (vec![UNSUPPORTED, WRONG_TYPE], 2, MALFORMED),
        ),
        (
            "broken",
            broken(&sound),
            (vec![UNSUPPORTED, BROKEN], VERIFIED, CHAIN_BREAK),
        ),
        (
            "another payload digest",
            other_bytes,
            (vec![UNSUPPORTED, (13, 12)], 2, DAMAGED),
        ),
    ] {
        let mut data = segment(4, &[]);
        let mut previous = blake3::derive_key("gts2 header", &data);
        append(&mut data, &mut previous, &frame);
        // The next frame links to the stored identifier, so a broken link does not heal.
        previous[0] ^= u8::from(frame.broken);
        append(&mut data, &mut previous, after);
        check(label, &data, 3, 0, &want);
        check(label, &data, 3, 1, &(vec![], VERIFIED, STOPPED));
    }
}

/// Only transparent frames stand between a `keys` frame and the sealed frame under its entry: any
/// other item breaks the layout (P8-61), a damaged region and an `offsets` item included.
fn layout_of_a_keys_frame() {
    let opener = header(3);
    let h0 = blake3::derive_key("gts2 header", &opener);
    let under = sealed_frame(&h0, 1, &inner(2, QUADS, ONE_QUAD));

    // Whole access resumes at the parity frame after the region, so it meets the sealed frame.
    let mut region = segment(3, &[keys()]);
    region.push(0xff);
    let mut previous = [9; 32];
    append(&mut region, &mut previous, &parity(&h0, &[9; 32]));
    previous = [9; 32];
    append(&mut region, &mut previous, &under);

    let mut offsets = opener;
    let mut previous = h0;
    append(&mut offsets, &mut previous, &keys());
    let lengths = [
        head(0, header(3).len()),
        head(0, offsets.len() - header(3).len()),
    ];
    offsets.extend([0x82, 0x04, 0x82]);
    offsets.extend(lengths.concat());
    append(&mut offsets, &mut previous, &under);

    let page = frame(
        23,
        &format!("8601{0}828202{0}01000009", digest(0)),
        &"00".repeat(9),
    );
    // The transparent frame is no predecessor, so the sealed frame links to the `keys` frame.
    let mut transparent = header(3);
    let mut keys_identifier = h0;
    append(&mut transparent, &mut keys_identifier, &keys());
    append(&mut transparent, &mut keys_identifier.clone(), &page);
    append(&mut transparent, &mut keys_identifier, &under);

    let refused = (vec![REPEATED], VERIFIED, MALFORMED);
    let applied = (vec![], VERIFIED, FOLDED);
    let mut found = Vec::new();
    let mut want = Vec::new();
    for (label, data, outcome) in [
        ("damaged region", &region, &refused),
        ("offsets", &offsets, &refused),
        ("transparent frame", &transparent, &applied),
    ] {
        for access in [ReadAccess::Whole, ReadAccess::Forward] {
            let mut frames = read(data, 3, access).frames;
            if label == "transparent frame" {
                assert_eq!(frames[2], applied, "the sealed frame opens, {access:?}");
            }
            found.push((label, access, frames.swap_remove(0)));
            want.push((label, access, outcome.clone()));
        }
    }
    assert_eq!(found, want);
    let resumed = read(&region, 3, ReadAccess::Whole).frames;
    assert_eq!(resumed.len(), 3, "the read resumes after the region");
}

/// A transparent frame leaves the integrity of its segment alone (P7 1.3), and the content of one
/// with a broken link is not judged.
fn transparent_frames() {
    let zero = digest(0);
    let refused = Frame {
        transparent: Some(true),
        ..frame(17, "820100", &format!("81{}", chain(1024)))
    };
    let data = segment(3, &[refused]);
    let page = frame(
        23,
        &format!("8601{zero}828202{zero}01000009"),
        &"00".repeat(9),
    );
    let broken = segment(
        3,
        &[Frame {
            broken: true,
            ..page.clone()
        }],
    );
    check("page", &broken, 3, 0, &(vec![BROKEN], VERIFIED, FOLDED));
    let page = segment(3, &[page]);
    check(
        "page pin",
        &page,
        3,
        0,
        &(vec![UNREGISTERED], VERIFIED, MALFORMED),
    );
    for access in [ReadAccess::Whole, ReadAccess::Forward] {
        for data in [&data, &page] {
            assert_eq!(read(data, 3, access).integrity, 1, "{access:?}");
        }
    }
}

/// An inner record is judged in the order of its bytes, then its padding and the rules of its type
/// (P8 7.2 step 8).
fn sealed_records() {
    let zero = digest(0);
    let deep = chain(1100);
    let bindings = format!("8606810101{zero}");
    let malformed = |finding| (vec![finding], VERIFIED, MALFORMED);
    for (version, reader, record, want) in [
        (
            3,
            3,
            format!("8606821801818181{deep}"),
            malformed(WRONG_LENGTH),
        ),
        (
            4,
            3,
            format!("{bindings}820900{deep}"),
            malformed(WRONG_TYPE),
        ),
        // No sealed frame has a `stored_reference`, which registry version 3 adds (P1-40b).
        (3, 3, format!("{bindings}82030040"), malformed(FORBIDDEN)),
        (2, 2, format!("{bindings}82030040"), malformed(UNREGISTERED)),
        // The inner type 11 belongs to registry version 3, and it is stored plain (P8-66).
        (2, 3, format!("860b8000{zero}810140"), malformed(FORBIDDEN)),
        (
            2,
            2,
            format!("860b8000{zero}810140"),
            malformed(UNREGISTERED),
        ),
        (
            3,
            3,
            format!("860b8001{zero}8202014100"),
            malformed(FORBIDDEN),
        ),
        // A compressed payload has a decoded length of at least 1 (P1-35), after the padding.
        (
            3,
            3,
            format!("8606810100{zero}82020140"),
            malformed(FORBIDDEN),
        ),
        (
            2,
            2,
            format!("8606810100{zero}82020140"),
            malformed(FORBIDDEN),
        ),
        (
            3,
            3,
            format!("8606810100{zero}82020140{}", "01".repeat(9)),
            malformed(PADDING),
        ),
        // A codec that the reader does not hold leaves the payload unchecked (P8-32).
        (
            4,
            3,
            format!("{bindings}82020940"),
            (vec![(5, 1)], UNCHECKED, UNKNOWN_CODEC),
        ),
        (
            4,
            3,
            format!("{bindings}82090040"),
            (vec![(5, 1)], UNCHECKED, UNKNOWN_CODEC),
        ),
        // A newer type stops the fold, and a too deep content refuses the record.
        (
            4,
            3,
            inner(12, &chain(1022), "80"),
            (vec![UNSUPPORTED], VERIFIED, CRITICAL),
        ),
        (
            4,
            3,
            inner(12, &chain(1023), "80"),
            (vec![DEPTH], UNCHECKED, CAPACITY),
        ),
        (3, 3, inner(6, &deep, "80"), malformed(WRONG_TYPE)),
    ] {
        check(
            &record,
            &sealed(version, std::slice::from_ref(&record), &[]),
            reader,
            1,
            &want,
        );
    }
}

/// The decoded inner payload is a root of its own (P8 7.2 step 10).
fn sealed_payloads() {
    let deep = chain(1100);
    let limit = chain(1023);
    let terms = "8400818201010101";
    let malformed = |finding| (vec![finding], VERIFIED, MALFORMED);
    let refused = (vec![DEPTH], UNCHECKED, CAPACITY);
    let newer_rows = format!("8481828109{limit}8080");
    for (version, record, want) in [
        (2, inner(6, "8101", &deep_bindings()), refused.clone()),
        (3, inner(11, "80", &format!("8201{limit}")), refused.clone()),
        (4, inner(2, QUADS, &newer_rows), refused),
        (
            3,
            inner(6, "8102", &format!("8280{deep}")),
            malformed(WRONG_LENGTH),
        ),
        (4, inner(2, "820100", &newer_rows), malformed(OUT_OF_RANGE)),
        (
            4,
            inner(1, "8407818201010101", &format!("828180{deep}")),
            malformed(INCONSISTENT),
        ),
        (
            3,
            inner(10, "820001", &format!("81{deep}")),
            malformed(WRONG_LENGTH),
        ),
        (3, inner(11, "80", "820180"), (vec![], VERIFIED, FOLDED)),
        (
            3,
            inner(11, "80", &format!("8204{limit}")),
            malformed(UNREGISTERED),
        ),
    ] {
        let data = sealed(version, &[record], &[]);
        check(&format!("sealed {want:?}"), &data, 3, 1, &want);
        let integrity = match want.1 {
            UNCHECKED => 2,
            _ if want.2 == MALFORMED => 3,
            _ => 1,
        };
        let found = read(&data, 3, ReadAccess::Whole).integrity;
        assert_eq!(found, integrity, "sealed {want:?}");
    }
    // A damaged inner payload is not judged for its depth.
    let plain = inner(6, "8101", &deep_bindings());
    let digest_of = hex(&blake3::derive_key(
        "gts2 payload",
        &unhex(&deep_bindings()),
    ));
    let damaged = plain.replace(&digest_of, &"01".repeat(32));
    let want = (vec![(13, 12)], 2, DAMAGED);
    check("damaged", &sealed(3, &[damaged], &[]), 3, 1, &want);
    // The ids of an inner `terms` frame that is not folded stay reserved, for a sealed frame and
    // for a clear one.
    let failed = inner(1, terms, &format!("828180{deep}"));
    let next = "8401818201010101";
    let folded = (vec![], VERIFIED, FOLDED);
    let data = sealed(3, &[failed.clone(), inner(1, next, ONE_TERM)], &[]);
    check("sealed ids", &data, 3, 2, &folded);
    let data = sealed(3, &[failed], &[frame(1, next, ONE_TERM)]);
    check("clear ids", &data, 3, 2, &folded);
}

/// A `keys` frame, a sealed frame under its entry with `field` in place of its ordinal, and a sound
/// sealed frame under the same entry.
fn after_a_malformed_use(version: u8, field: &str) -> Vec<u8> {
    let h0 = blake3::derive_key("gts2 header", &header(version));
    let sound = sealed_frame(&h0, 2, &inner(2, QUADS, ONE_QUAD));
    let malformed = Frame {
        content: format!("8300{field}{}", digest(0)),
        ..sound.clone()
    };
    segment(version, &[keys(), malformed, sound])
}

/// A sealed frame has the outcome of the clear frame of its inner type, and the rules on the
/// envelope of a sealed frame and on its plaintext come before it (P8 7.2, steps 8 and 10).
fn failures_that_a_clear_frame_shares() {
    let malformed = |finding| (vec![finding], VERIFIED, MALFORMED);
    let quad = frame(2, QUADS, ONE_QUAD);
    let folded = (vec![], VERIFIED, FOLDED);
    let mut cases = Vec::new();

    for version in [3, 4] {
        // A plaintext without a complete item is of a wrong length, whatever stops its item.
        for record in ["ff", "1c", "f818", "5f01ff", "8606ff", "8606811c"] {
            cases.push((
                format!("plaintext {record}"),
                sealed(version, &[record.to_owned()], &[]),
                1,
                malformed(WRONG_LENGTH),
            ));
        }
        // The flags of the type `sealed` are fixed (P8-6), and its key index counts as a use of
        // the entry whatever they are (P8-61).
        let h0 = blake3::derive_key("gts2 header", &header(version));
        let sound = sealed_frame(&h0, 1, &inner(2, QUADS, ONE_QUAD));
        let ancillary = Frame {
            critical: Some(false),
            ..sound.clone()
        };
        let data = segment(version, &[keys(), ancillary]);
        let refused = malformed(FORBIDDEN);
        cases.push(("not critical".into(), data.clone(), 1, refused.clone()));
        cases.push(("keys before it".into(), data, 0, folded.clone()));
        let transparent = Frame {
            transparent: Some(true),
            ..sound
        };
        let data = segment(version, &[keys(), transparent]);
        cases.push(("transparent".into(), data, 1, refused));
        // The key index stands before the fields that break the content, whatever they hold: a
        // field that nests to the bound of the frame, and an undefined value.
        for (name, field) in [("deep", chain(1021)), ("undefined", "f7".to_owned())] {
            let data = after_a_malformed_use(version, &field);
            for (at, want) in [
                (0, folded.clone()),
                (1, malformed(WRONG_TYPE)),
                (2, folded.clone()),
            ] {
                cases.push((format!("{name} field, frame {at}"), data.clone(), at, want));
            }
        }
        // No registry version adds a tag to the option of a media type (P2-66).
        for tag in ["8100", "820000", "8103", "83030000", "8104", "820300"] {
            let content = format!("838201{}00{tag}", digest(0));
            cases.push((
                format!("media type {tag}"),
                segment(version, &[frame(12, &content, "")]),
                0,
                malformed(UNREGISTERED),
            ));
            cases.push((
                format!("sealed media type {tag}"),
                sealed(version, &[inner(8, &content, "")], &[]),
                1,
                malformed(UNREGISTERED),
            ));
        }
        for (kind, payload, reason) in [
            (2, "0081828101018182020181018101", WRONG_TYPE),
            (3, "841801828101018182020181018101", WRONG_LENGTH),
        ] {
            cases.push((
                format!("clear {payload}"),
                segment(version, &[frame(kind.into(), QUADS, payload)]),
                0,
                malformed(reason),
            ));
            cases.push((
                format!("sealed {payload}"),
                sealed(version, &[inner(kind, QUADS, payload)], &[]),
                1,
                malformed(reason),
            ));
        }
    }

    // A newer kind of a pack member stops the fold of its segment.
    let pack = "8281830580004100";
    let stopped = (vec![], VERIFIED, STOPPED);
    let critical = (vec![UNSUPPORTED], VERIFIED, CRITICAL);
    let clear = segment(4, &[frame(13, "820100", pack), quad.clone()]);
    let within = sealed(4, &[inner(9, "820100", pack)], &[quad]);
    cases.push(("clear pack".into(), clear.clone(), 0, critical.clone()));
    cases.push(("after a clear pack".into(), clear, 1, stopped.clone()));
    cases.push(("sealed pack".into(), within.clone(), 1, critical));
    cases.push(("after a sealed pack".into(), within, 2, stopped));

    let mut failed = Vec::new();
    for (label, data, at, want) in &cases {
        for access in [ReadAccess::Whole, ReadAccess::Forward] {
            let found = read(data, 3, access).frames.swap_remove(*at);
            if found != *want {
                let version = data[3];
                failed.push(format!(
                    "{label}, version {version}, {access:?}: {found:?}, want {want:?}"
                ));
            }
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// A critical frame of a type that no registry version holds, which stops the fold by its envelope.
fn unknown_type() -> Frame {
    Frame {
        critical: Some(true),
        ..frame(30, "80", "")
    }
}

/// The failure of an index payload before its first too deep item stands after the end of the fold,
/// where a code of a later registry version is read past (P5 4.3).
fn indexes_after_the_end_of_the_fold() {
    let (zero, deep) = (digest(0), chain(1023));
    // A type run of code 99, then a graph directory entry without a field, then the deep item.
    let start = "81821863018180";
    let want = (vec![WRONG_LENGTH], VERIFIED, MALFORMED);
    for (kind, payload) in [
        (15, format!("86{start}{deep}808080")),
        (21, format!("84{start}{deep}80")),
    ] {
        let index = frame(kind, &format!("8201{zero}"), &payload);
        let data = segment(4, &[unknown_type(), index]);
        check(&format!("index {kind}"), &data, 3, 1, &want);
    }
}

/// An index beside a `keys` or `sealed` frame is refused by P8-28, and for its depth only when no
/// failure of its payload stands before the first too deep item (P1 6.3a).
fn indexes_of_a_sealed_segment_after_the_end_of_the_fold() {
    let (zero, deep) = (digest(0), chain(1023));
    let h0 = blake3::derive_key("gts2 header", &header(4));
    let pack = sealed_frame(&h0, 1, &inner(2, QUADS, ONE_QUAD));
    let newer = sealed_frame(&h0, 1, &inner(23, QUADS, ONE_QUAD));
    // After a stop code 99 is read past, whatever ended the fold (P5 4.3; P8-33).
    // The directory entry without a field fails before the deep item. The fields of a graph name of
    // the later tag 9 are read past, so no failure stands before a deep item in them.
    let failing = format!("81821863018180{deep}");
    let deep_name = format!("8081828209{deep}80");
    let alone = (vec![FORBIDDEN], VERIFIED, MALFORMED);
    let both = (vec![DEPTH, FORBIDDEN], UNCHECKED, MALFORMED);
    for (label, kind, payload, want) in [
        ("index", 15, format!("86{failing}808080"), &alone),
        ("structural", 21, format!("84{failing}80"), &alone),
        ("deep index", 15, format!("86{deep_name}80808080"), &both),
        ("deep structural", 21, format!("84{deep_name}8080"), &both),
    ] {
        let index = frame(kind, &format!("8201{zero}"), &payload);
        for (ended, before, want) in [
            (
                "clear type",
                vec![keys(), pack.clone(), unknown_type()],
                want,
            ),
            ("inner type", vec![keys(), newer.clone()], want),
            ("value", vec![keys(), pack.clone(), stop()], want),
            // A fold that goes on judges code 99 as an unknown value, which is no failure.
            ("nothing", vec![keys(), pack.clone()], &both),
        ] {
            let at = before.len();
            let data = segment(4, &[before, vec![index.clone()]].concat());
            check(&format!("{label}, ended by {ended}"), &data, 3, at, want);
        }
    }
}

/// The flags of a `keys` and a `sealed` frame are judged at ITEMS, whatever ended the fold (P8-6).
fn flags_after_the_end_of_the_fold() {
    let h0 = blake3::derive_key("gts2 header", &header(4));
    let want = (vec![FORBIDDEN], VERIFIED, MALFORMED);
    for (name, stop) in [("type", unknown_type()), ("value", stop())] {
        let wrong = Frame {
            critical: Some(true),
            ..keys()
        };
        let data = segment(4, &[stop.clone(), wrong]);
        check(&format!("keys after a {name}"), &data, 3, 1, &want);
        let wrong = Frame {
            critical: Some(false),
            ..sealed_frame(&h0, 2, &inner(2, QUADS, ONE_QUAD))
        };
        let data = segment(4, &[keys(), stop, wrong]);
        check(&format!("sealed after a {name}"), &data, 3, 2, &want);
    }
}

/// A critical frame of an unknown type, clear or inner, ends the admission of keys and the opening
/// of frames, so a read debits nothing for them (P7-135). The offered key takes 10 units and each
/// opening 18.
fn openings_after_the_end_of_the_fold() {
    let h0 = blake3::derive_key("gts2 header", &header(4));
    let pack = |ordinal| sealed_frame(&h0, ordinal, &inner(2, QUADS, ONE_QUAD));
    let unknown = sealed_frame(&h0, 2, &inner(23, QUADS, ONE_QUAD));
    for (label, want, frames) in [
        ("no later frame", 28, vec![keys(), pack(1), unknown_type()]),
        ("sealed", 28, vec![keys(), pack(1), unknown_type(), pack(3)]),
        ("keys and sealed", 10, vec![unknown_type(), keys(), pack(2)]),
        ("inner type", 46, vec![keys(), pack(1), unknown, pack(3)]),
    ] {
        let data = segment(4, &frames);
        for access in [ReadAccess::Whole, ReadAccess::Forward] {
            assert_eq!(units_of(&data, access), Some(want), "{label}, {access:?}");
        }
    }
}

/// The least cryptographic credit that completes the read of `data` by a reader of version 3.
fn units_of(data: &[u8], access: ReadAccess) -> Option<u64> {
    let capacity = ReadCapacity {
        registry_version: 3,
        access,
        ..ReadCapacity::default()
    };
    let inputs = KeyInputs {
        sealing: SealingInput {
            segment_keys: &[KEY],
            recipient_keys: &[],
        },
        ..KeyInputs::default()
    };
    (0..100).find(|&units| read_wire_with_inputs(data, capacity, &inputs, units, None).is_ok())
}
