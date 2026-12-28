// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The v2 wire reader: dispatch, framing tails, link repair and resync against the published vectors.

use std::{fs, path::Path};

use ciborium::Value;
use gmeow_gts::v2::read_result::parity_findings;
use gmeow_gts::{
    v2::{
        file_result::{encode_read_result, Claim, ResultCapacity},
        reader::{
            read_wire, read_wire_with_inputs, read_wire_with_keys, read_wire_with_trust,
            read_wire_with_work, Authenticity, ClosingFinding, CommitCheck, Dispatch,
            FramingFailure, FramingReason, IndexOutcome, IndexWireClaims, ItemKind, Judgement,
            LinkState, Opener, PayloadDamage, PayloadRefusal, PayloadState, ReadAccess,
            ReadCapacity, ReadStop, ReadUsage, ResyncRefusal, SignatureStage, UncommittedTail,
            WireWorkStop,
        },
        sealing::{SealingInput, SegmentKey},
        signature::KeyInputs,
        signature::{HeldKey, HeldKeys, SignatureReason, SignatureResult, SignatureStatus},
        writer::SegmentWriter,
        Header, HeaderError, MalformedReason,
    },
    wire,
};

fn vector(name: &str) -> Vec<u8> {
    vector_in("P1", name)
}

fn vector_in(part: &str, name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../vectors/v2")
        .join(part)
        .join(name);
    fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

#[test]
fn dispatches_by_the_typed_generation_field() {
    for (name, expected) in [
        (
            "append-generation.first-generation-header.bin",
            Dispatch::FirstGeneration,
        ),
        (
            "append-generation.first-generation-map-and-frame.bin",
            Dispatch::FirstGeneration,
        ),
        (
            "append-generation.header-generation-3.bin",
            Dispatch::UnsupportedGeneration(3),
        ),
    ] {
        let input = vector(name);
        let result = read_wire(&input, ReadCapacity::default());
        assert_eq!(result.dispatch, Some(expected), "{name}");
        assert_eq!(
            result.segments,
            [] as [gmeow_gts::v2::reader::WireSegment<'_>; 0]
        );
        assert!(result.stop.is_none());
    }
    let input = [0x87, 0x18, 1, 2, 1, 1, 0x81, 1, 0x81, 1, 0x81, 1];
    let result = read_wire(&input, ReadCapacity::default());
    assert_eq!(result.dispatch, Some(Dispatch::SecondGeneration));
    assert!(matches!(result.segments[0].opener, Opener::Header(Err(_))));
}

#[test]
fn framing_distinguishes_torn_and_undelimitable_tails() {
    let mut input = vector("link-ok.bin");
    let end = input.len();
    for (tail, reason) in [
        (&[0x58][..], FramingReason::TornTail),
        (&[0xbf, 0, 0xff], FramingReason::UndelimitableInput),
        (&[0x5f, 0x78], FramingReason::UndelimitableInput),
    ] {
        input.truncate(end);
        input.extend_from_slice(tail);
        let result = read_wire(&input, ReadCapacity::default());
        assert_eq!(
            result.stop,
            Some(ReadStop::Framing(FramingFailure {
                reason,
                offset: end,
                length: tail.len()
            })),
        );
        assert_eq!(result.segments[0].items.last().unwrap().end, end);
    }
}

#[test]
fn repairs_a_link_only_with_the_direct_admitted_witness() {
    let input = vector("link-healed-before-transparent.bin");
    let read = read_wire(&input, ReadCapacity::default());
    let frames = &read.segments[0].frames;
    assert_eq!(frames[0].link.state, LinkState::Healed);
    assert_eq!(frames[1].link.state, LinkState::Linked);
    assert!(frames[1].transparent);
    assert_eq!(read.segments[0].head, frames[0].link.computed_identifier);

    let cap = ReadCapacity {
        items_per_read: 2,
        ..ReadCapacity::default()
    };
    let bounded = read_wire(&input, cap);
    assert_eq!(bounded.segments[0].frames[0].link.state, LinkState::Broken);
    assert!(matches!(bounded.stop, Some(ReadStop::ItemLimit { .. })));

    let opaque = vector("link-heal-opaque-between.bin");
    let read = read_wire(&opaque, ReadCapacity::default());
    let segment = &read.segments[0];
    assert!(matches!(segment.items[3].kind, ItemKind::Malformed(_)));
    assert_eq!(
        segment
            .frames
            .iter()
            .map(|frame| frame.link.state)
            .collect::<Vec<_>>(),
        [
            LinkState::Linked,
            LinkState::Broken,
            LinkState::Broken,
            LinkState::Linked
        ],
    );
}

#[test]
fn a_walked_resync_opens_a_segment_using_the_computed_identifier() {
    let input = vector("resync-displaced-join.bin");
    let read = read_wire(&input, ReadCapacity::default());
    let [_, segment] = read.segments.as_slice() else {
        panic!("expected two segments");
    };
    let Opener::Resync(Ok(resync)) = segment.opener else {
        panic!("expected a readable resync opener");
    };
    assert_ne!(resync.claimed_offset, segment.items[0].offset as u64);
    assert!(segment
        .frames
        .iter()
        .all(|frame| frame.link.state == LinkState::Linked));
    assert!(read.stop.is_none());
}

#[test]
fn resync_distinguishes_a_damaged_region_from_a_torn_prefix() {
    for (name, reason, damaged_at, recovered_at, old_end) in [
        (
            "resync-after-undelimitable.whole.bin",
            FramingReason::UndelimitableInput,
            209,
            210,
            210,
        ),
        (
            "resync-after-damaged-length-head.whole.bin",
            FramingReason::TornTail,
            114,
            535,
            114,
        ),
    ] {
        let input = vector(name);
        let result = read_wire(&input, ReadCapacity::default());
        let [before, resumed] = result.segments.as_slice() else {
            panic!("{name}: expected two segments");
        };
        assert_eq!(before.end_offset, old_end, "{name}");
        assert_eq!(
            before.framing_failure,
            Some(FramingFailure {
                reason,
                offset: damaged_at,
                length: recovered_at - damaged_at,
            })
        );
        assert_eq!(
            before.items.last().unwrap().kind == ItemKind::DamagedRegion,
            reason == FramingReason::UndelimitableInput,
        );
        assert!(resumed.scanned);
        assert_eq!(resumed.items[0].offset, recovered_at);
        assert!(resumed
            .frames
            .iter()
            .all(|frame| frame.link.state == LinkState::Linked));
        assert!(result.stop.is_none());
    }
}

#[test]
fn the_complete_item_before_lost_framing_keeps_its_wire_extent() {
    let input = vector("resync-after-torn-swallowed.passing-whole.bin");
    let result = read_wire(&input, ReadCapacity::default());
    let [before, resumed] = result.segments.as_slice() else {
        panic!("expected two segments");
    };
    assert_eq!(before.end_offset, 306);
    let locator = before.items.last().unwrap();
    assert_eq!(locator.kind, ItemKind::Locator);
    assert_eq!(locator.end, 311);
    assert!(before.framing_failure.is_none());
    assert_eq!(before.frames.len(), 1);
    assert_eq!(
        before.closing_grammar,
        [] as [(usize, gmeow_gts::v2::HeaderError); 0]
    );
    assert_eq!(
        before.closing_findings,
        [ClosingFinding::IndexLocator { position: 2 }]
    );
    assert!(resumed.scanned);
    assert_eq!(resumed.items[0].offset, 306);
}

#[test]
fn offsets_check_every_retained_item_and_report_count_or_length_disagreement() {
    use ClosingFinding::IndexOffsets;
    for (name, mismatch) in [
        ("offsets-holds.bin", false),
        ("offsets-counts-opaque.bin", false),
        ("offsets-length-differs.bin", true),
        ("offsets-count-short.bin", true),
        ("offsets-count-long.bin", true),
    ] {
        let data = vector(name);
        let read = read_wire(&data, ReadCapacity::default());
        let findings = &read.segments[0].closing_findings;
        if mismatch {
            assert_eq!(findings, &[IndexOffsets { position: 3 }], "{name}");
        } else {
            assert!(findings.is_empty(), "{name}");
        }
    }
}

#[test]
fn locator_claim_names_the_last_well_typed_index_frame_type() {
    use ClosingFinding::IndexLocator;
    for (part, name, expected) in [
        ("P1", "locator-last-index.first.bin", Some(6)),
        ("P1", "locator-last-index.second.bin", None),
        ("P1", "locator-index-type-long-form.bin", Some(8)),
        ("P5", "locator-closing-index.bin", Some(6)),
    ] {
        let data = vector_in(part, name);
        let read = read_wire(&data, ReadCapacity::default());
        let findings = &read.segments[0].closing_findings;
        assert_eq!(
            findings,
            &expected
                .into_iter()
                .map(|position| IndexLocator { position })
                .collect::<Vec<_>>(),
            "{name}",
        );
    }
}

#[test]
fn misplaced_closing_items_report_placement_before_grammar_or_claims() {
    for (name, expected) in [
        ("segment-two-offsets.bin", &[1, 2][..]),
        ("segment-two-locators.bin", &[1, 2][..]),
        ("segment-locator-before-offsets.bin", &[1, 2][..]),
        ("segment-offsets-then-frame.bin", &[1][..]),
        ("segment-locator-then-frame.bin", &[1][..]),
    ] {
        let data = vector(name);
        let read = read_wire(&data, ReadCapacity::default());
        let findings = &read.segments[0].closing_findings;
        let positions: Vec<_> = findings
            .iter()
            .map(|finding| match finding {
                ClosingFinding::Malformed { position, error } => {
                    assert_eq!(error.reason, MalformedReason::UnorderedOrRepeated, "{name}");
                    *position
                }
                _ => panic!("{name}: expected placement finding, got {finding:?}"),
            })
            .collect();
        assert_eq!(positions, expected, "{name}");
    }
    let data = vector("locator-short-form.bin");
    let read = read_wire(&data, ReadCapacity::default());
    assert!(matches!(
        read.segments[0].closing_findings.as_slice(),
        [ClosingFinding::Malformed { position: 2, error }] if error.reason == MalformedReason::NotDeterministic
    ));
}

#[test]
fn commit_prefix_checks_count_and_root_independently_of_transparent_frames() {
    for (name, count_matches, root_matches) in [
        ("commit-valid.bin", true, true),
        ("commit-count-mismatch.bin", false, true),
        ("commit-root-mismatch.bin", true, false),
    ] {
        let data = vector_in("P5", name);
        let read = read_wire(&data, ReadCapacity::default());
        let report = read.segments[0].commits.as_ref().unwrap();
        let valid = count_matches && root_matches;
        assert_eq!(
            report.checks,
            [CommitCheck {
                position: 4,
                ordinary_position: 2,
                count_matches,
                root_matches,
                valid,
            }],
            "{name}"
        );
        assert_eq!(report.last_valid_position, valid.then_some(4), "{name}");
        assert_eq!(report.committed_frames, if valid { 3 } else { 0 }, "{name}");
        assert_eq!(
            report.uncommitted_tail,
            Some(if valid {
                UncommittedTail {
                    position: 5,
                    count: 1,
                }
            } else {
                UncommittedTail {
                    position: 1,
                    count: 4,
                }
            }),
            "{name}"
        );
    }
    let data = vector_in("P5", "commit-canonical-tail.bin");
    let read = read_wire(&data, ReadCapacity::default());
    let report = read.segments[0].commits.as_ref().unwrap();
    assert_eq!(report.committed_frames, 2);
    assert!(report.uncommitted_tail.is_none());
}

#[test]
fn malformed_or_unread_commit_content_checks_no_claims() {
    let bytes = vector_in("P5", "commit-payload-nonempty.bin");
    let read = read_wire(&bytes, ReadCapacity::default());
    let report = read.segments[0].commits.as_ref().unwrap();
    assert_eq!(report.checks, [] as [gmeow_gts::v2::reader::CommitCheck; 0]);
    assert_eq!(
        report.uncommitted_tail,
        Some(UncommittedTail {
            position: 1,
            count: 2
        })
    );

    let bytes = vector_in("P5", "commit-valid.bin");
    let capacity = ReadCapacity {
        stored_bytes_per_frame: 0,
        ..ReadCapacity::default()
    };
    let read = read_wire(&bytes, capacity);
    assert_eq!(
        read.segments[0].commits.as_ref().unwrap().checks,
        [] as [gmeow_gts::v2::reader::CommitCheck; 0]
    );

    let capacity = ReadCapacity {
        decoded_bytes_per_read: 0,
        ..ReadCapacity::default()
    };
    let read = read_wire(&bytes, capacity);
    assert_eq!(
        read.segments[0].commits.as_ref().unwrap().committed_frames,
        3
    );
}

#[test]
fn a_frame_without_an_effective_identifier_creates_no_commit_leaf() {
    let mut writer = SegmentWriter::new(Header::default()).unwrap();
    let offset = writer.as_bytes().len();
    writer.commit().unwrap();
    let mut bytes = writer.into_bytes();
    let malformed = wire::encode(&Value::Array(vec![
        Value::from(2),
        Value::from(8),
        Value::Bool(true),
        Value::Bool(false),
        Value::Array(vec![Value::from(0)]),
        Value::from(0),
        Value::Bytes(vec![0; 32]),
        Value::Array(vec![Value::from(1)]),
        Value::Bytes(Vec::new()),
        Value::from(0),
        Value::Array(Vec::new()),
    ]));
    bytes.splice(offset..offset, malformed);
    let read = read_wire(&bytes, ReadCapacity::default());
    let segment = &read.segments[0];
    assert_eq!(segment.frames[0].link.effective_identifier, None);
    let report = segment.commits.as_ref().unwrap();
    assert_eq!(report.checks[0].ordinary_position, 0);
    assert_eq!(report.last_valid_position, Some(2));
    assert_eq!(report.committed_frames, 1);
    assert!(report.uncommitted_tail.is_none());
}

#[test]
fn a_commit_needs_a_link_even_when_both_claims_hold() {
    let mut writer = SegmentWriter::new(Header::default()).unwrap();
    writer.commit().unwrap();
    let first_identifier_end = writer.as_bytes().len() - 2;
    writer.commit().unwrap();
    let second_identifier_end = writer.as_bytes().len() - 2;
    let bytes = writer.into_bytes();

    let mut healed = bytes.clone();
    healed[first_identifier_end] ^= 1;
    let read = read_wire(&healed, ReadCapacity::default());
    let segment = &read.segments[0];
    assert_eq!(segment.frames[0].link.state, LinkState::Healed);
    assert_eq!(segment.commits.as_ref().unwrap().committed_frames, 2);

    let mut broken = bytes;
    broken[second_identifier_end] ^= 1;
    let read = read_wire(&broken, ReadCapacity::default());
    let segment = &read.segments[0];
    assert_eq!(segment.frames[1].link.state, LinkState::Broken);
    let report = segment.commits.as_ref().unwrap();
    let last = report.checks[1];
    assert!(last.count_matches && last.root_matches);
    assert!(!last.valid);
    assert_eq!(report.last_valid_position, Some(1));
    assert_eq!(
        report.uncommitted_tail,
        Some(UncommittedTail {
            position: 2,
            count: 1
        })
    );
}

/// INVARIANT: each claim of a checked index is compared on its own at the index (P5 4.3): a false
/// `graph_directory` or a false `pack_members` is reported by its own field, and no true claim is
/// reported as false.
#[test]
fn index_wire_claims_are_checked_independently_at_each_index() {
    let claims = |head_matches, root_matches, type_runs_match, directory, members| {
        IndexOutcome::Checked(IndexWireClaims {
            head_matches,
            root_matches,
            type_runs_match,
            graph_directory_matches: Some(directory),
            pack_members_match: Some(members),
        })
    };
    for (name, expected) in [
        (
            "index-each-claim.head.bin",
            claims(false, true, true, true, true),
        ),
        (
            "index-each-claim.range_root.bin",
            claims(true, false, true, true, true),
        ),
        (
            "index-each-claim.type_runs.bin",
            claims(true, true, false, true, true),
        ),
        (
            "index-each-claim.graph_directory.bin",
            claims(true, true, true, false, true),
        ),
        (
            "index-each-claim.pack_members.bin",
            claims(true, true, true, true, false),
        ),
        (
            "index-not-last.structural-claim-false.bin",
            claims(false, true, true, true, true),
        ),
        (
            "index-nonterminal-claims.bin",
            claims(true, true, true, true, true),
        ),
        (
            "index-not-last.digest-claims-false.bin",
            claims(true, true, true, true, true),
        ),
    ] {
        let data = vector_in("P5", name);
        let read = read_wire(&data, ReadCapacity::default());
        let [index] = read.segments[0].indexes.as_slice() else {
            panic!("{name}: expected one checked index");
        };
        assert_eq!(index.outcome, expected, "{name}");
    }
}

/// INVARIANT: a structural index states the claims of an index that need no fold, and a reader of
/// registry version 3 checks each by the rules of an index (P5 4.1a, P5-18b). The closing index is
/// no uncommitted tail and the locator names it (P5 4.2, P5-20).
#[test]
fn a_structural_index_is_checked_by_the_claims_of_an_index() {
    for (part, name, expected) in [
        ("P5", "structural-index-claims-hold.bin", (true, true, true)),
        (
            "P5",
            "structural-index-claims-false.head.bin",
            (false, true, true),
        ),
        (
            "P5",
            "structural-index-claims-false.type-runs.bin",
            (true, true, false),
        ),
        (
            "P5",
            "structural-index-claims-false.range-root.bin",
            (true, false, true),
        ),
        // The same segment closed by either index gives the same wire result (P5-19).
        (
            "P7",
            "idx-structural-index.structural.bin",
            (true, true, true),
        ),
        ("P7", "idx-structural-index.index.bin", (true, true, true)),
    ] {
        let data = vector_in(part, name);
        let read = read_wire(
            &data,
            ReadCapacity {
                registry_version: 3,
                ..ReadCapacity::default()
            },
        );
        let segment = &read.segments[0];
        let [index] = segment.indexes.as_slice() else {
            panic!("{name}: expected one checked index");
        };
        let (head_matches, root_matches, type_runs_match) = expected;
        assert_eq!(
            index.outcome,
            IndexOutcome::Checked(IndexWireClaims {
                head_matches,
                root_matches,
                type_runs_match,
                graph_directory_matches: Some(true),
                pack_members_match: Some(true),
            }),
            "{name}",
        );
        let frame = segment
            .frames
            .iter()
            .find(|frame| frame.position == index.position)
            .expect("the checked frame");
        assert_eq!(
            frame.frame_type,
            Some(if name.ends_with("index.index.bin") {
                15
            } else {
                21
            }),
            "{name}"
        );
        assert_eq!(segment.closing_findings, [], "{name}");
        let tail = &segment
            .commits
            .as_ref()
            .expect("commit report")
            .uncommitted_tail;
        assert_eq!(*tail, None, "{name}");
    }
}

/// INVARIANT: the payload of a structural index is a closed record of four fields, so a payload
/// that also carries `statistics` is `malformed_value` and no claim of it is checked (P5 4.1a).
#[test]
fn a_structural_index_with_statistics_is_malformed() {
    let data = vector_in("P5", "structural-index-statistics-malformed.bin");
    let read = read_wire(
        &data,
        ReadCapacity {
            registry_version: 3,
            ..ReadCapacity::default()
        },
    );
    let segment = &read.segments[0];
    let frame = segment
        .frames
        .iter()
        .find(|frame| frame.frame_type == Some(21))
        .expect("the structural index frame");
    let expected = HeaderError {
        reason: MalformedReason::WrongLength,
        offset: 0,
    };
    assert_eq!(frame.payload.typed_failure, Some(expected));
    assert_eq!(
        segment
            .indexes
            .iter()
            .map(|check| check.outcome)
            .collect::<Vec<_>>(),
        [IndexOutcome::MalformedPayload(expected)],
    );
}

/// INVARIANT: registry versions 1 and 2 are closed. Frame type 21 is no closing index for a
/// reader that holds an earlier version, or for a segment that declares one: the frame is an
/// unknown ordinary frame that counts in the uncommitted tail and that the locator cannot name
/// (P5 4.1a, P7 3.9).
#[test]
fn a_structural_index_is_unknown_below_registry_version_3() {
    let hold = vector_in("P5", "structural-index-claims-hold.bin");
    let declared_one = vector_in("P7", "idx-structural-index.v1-header.bin");
    for (name, data, registry_version) in [
        ("reader 1", &hold, 1),
        ("reader 2", &hold, 2),
        ("segment 1", &declared_one, 3),
    ] {
        let read = read_wire(
            data,
            ReadCapacity {
                registry_version,
                ..ReadCapacity::default()
            },
        );
        let segment = &read.segments[0];
        let position = segment
            .frames
            .iter()
            .position(|frame| frame.frame_type == Some(21))
            .expect("the structural index frame");
        assert_eq!(segment.indexes, [], "{name}");
        assert!(
            matches!(
                segment.closing_findings.as_slice(),
                [ClosingFinding::IndexLocator { .. }]
            ),
            "{name}: {:?}",
            segment.closing_findings
        );
        let tail = segment
            .commits
            .as_ref()
            .expect("commit report")
            .uncommitted_tail;
        assert!(
            tail.is_some_and(
                |tail| tail.count >= 1 && tail.position <= segment.frames[position].position
            ),
            "{name}: {tail:?}"
        );
    }
}

#[test]
fn covering_a_frame_without_a_type_rejects_the_type_runs() {
    for name in [
        "index-covers-frame-of-no-type.long-form-15-typed.bin",
        "index-covers-frame-of-no-type.long-form-15-omitted.bin",
    ] {
        let data = vector_in("P5", name);
        let read = read_wire(&data, ReadCapacity::default());
        let segment = &read.segments[0];
        assert!(segment.frames.iter().any(|frame| {
            frame.frame_type.is_none() && frame.link.effective_identifier.is_some()
        }));
        assert_eq!(
            segment.indexes[0].outcome,
            IndexOutcome::Checked(IndexWireClaims {
                head_matches: true,
                root_matches: true,
                type_runs_match: false,
                graph_directory_matches: Some(true),
                pack_members_match: Some(true),
            }),
            "{name}",
        );
    }
}

/// INVARIANT: an index after a frame that stopped the fold is still checked against the wire
/// prefix, and the claims that read the payloads of covered frames are unverified where a covered
/// frame of a kind they read has not the fold state `folded` (P5 4.3): a well-formed or a false
/// `graph_directory` after the stop is neither confirmed nor reported.
#[test]
fn an_index_after_an_unknown_critical_frame_checks_the_wire_prefix_and_leaves_the_directory_unverified(
) {
    for (name, type_runs_match) in [
        ("index-after-stop.exact.bin", true),
        ("index-after-stop.wrong-type-runs.bin", false),
        ("index-after-stop.graph-directory-false.bin", true),
    ] {
        let data = vector_in("P5", name);
        let read = read_wire(&data, ReadCapacity::default());
        let segment = &read.segments[0];
        assert!(segment
            .frames
            .iter()
            .any(|frame| frame.unknown_type_stops_fold));
        assert_eq!(
            segment.indexes[0].outcome,
            IndexOutcome::Checked(IndexWireClaims {
                head_matches: true,
                root_matches: true,
                type_runs_match,
                graph_directory_matches: None,
                pack_members_match: Some(true),
            }),
            "{name}",
        );
    }
}

#[test]
fn an_index_with_bad_payload_grammar_is_not_compared() {
    let mut writer = SegmentWriter::new(Header::default()).unwrap();
    let content = wire::encode(&Value::Array(vec![
        Value::from(99),
        Value::Bytes(vec![0; 32]),
    ]));
    writer.append(15, &content, &[0x80]).unwrap();
    let data = writer.into_bytes();
    let read = read_wire(&data, ReadCapacity::default());
    let segment = &read.segments[0];
    assert!(matches!(
        segment.frames[0].payload.state,
        PayloadState::Verified(_)
    ));
    assert!(matches!(
        segment.indexes[0].outcome,
        IndexOutcome::MalformedPayload(error) if error.reason == MalformedReason::WrongLength
    ));

    let low = ReadCapacity {
        decoded_bytes_per_frame: 0,
        ..ReadCapacity::default()
    };
    let read = read_wire(&data, low);
    assert_eq!(
        read.segments[0].indexes,
        [] as [gmeow_gts::v2::reader::IndexCheck; 0]
    );
}

#[test]
fn a_scanned_opener_can_establish_the_generation_after_foreign_bytes() {
    let input = vector("resync-first-byte-foreign.whole.bin");
    let result = read_wire(&input, ReadCapacity::default());
    assert_eq!(result.dispatch, Some(Dispatch::SecondGeneration));
    assert_eq!(
        result.prefix_failure,
        Some(FramingFailure {
            reason: FramingReason::UndelimitableInput,
            offset: 0,
            length: 2,
        })
    );
    assert!(result.segments[0].scanned);
    assert_eq!(result.segments[0].items[0].offset, 2);
    assert!(result.stop.is_none());
}

#[test]
fn a_removed_witness_does_not_heal_the_preceding_frame() {
    let ample = vector("resync-heal-witness-removed.ample-whole.bin");
    let result = read_wire(&ample, ReadCapacity::default());
    let [prior, resumed] = result.segments.as_slice() else {
        panic!("expected a recovered segment");
    };
    assert_eq!(prior.frames[1].link.state, LinkState::Broken);
    assert_eq!(prior.head, prior.frames[1].link.effective_identifier);
    assert_eq!(resumed.items[0].offset, 316);

    let low = vector("resync-heal-witness-removed.low-whole.bin");
    let capacity = ReadCapacity {
        decoded_bytes_per_read: 4114,
        ..ReadCapacity::default()
    };
    let result = read_wire(&low, capacity);
    let [segment] = result.segments.as_slice() else {
        panic!("expected refusal to retain the witness");
    };
    assert_eq!(segment.frames[1].link.state, LinkState::Healed);
    assert_eq!(segment.frames[2].link.state, LinkState::Linked);
    assert_eq!(
        segment.resync_refusal,
        Some(ResyncRefusal {
            position: 3,
            offset: 316,
            length: 4096,
            count: 4184,
        })
    );
}

#[test]
fn charges_scan_candidates_after_place_and_before_tail_grammar() {
    let capacity = ReadCapacity {
        decoded_bytes_per_read: 4000,
        ..ReadCapacity::default()
    };
    let input = vector("resync-charge-before-read.whole.bin");
    let result = read_wire(&input, capacity);
    assert_eq!(
        result.segments[0].resync_refusal,
        Some(ResyncRefusal {
            position: 3,
            offset: 210,
            length: 4096,
            count: 4127,
        })
    );
    let foreign = vector("resync-offset-false.whole.bin");
    let result = read_wire(&foreign, capacity);
    assert_eq!(result.segments.len(), 1);
    assert!(result.segments[0].resync_refusal.is_none());
}

#[test]
fn items_held_before_the_scan_decision_count_toward_the_limit() {
    let mut input = vector("resync-candidate-untested-at-limit.ends-at-third.bin");
    let cap = ReadCapacity {
        items_per_read: 3,
        ..ReadCapacity::default()
    };
    let read = read_wire(&input, cap);
    let [prior] = read.segments.as_slice() else {
        panic!("the item limit should exclude the candidate");
    };
    assert_eq!(prior.end_offset, 299);
    assert!(prior.resync_refusal.is_none());
    assert!(read.stop.is_none());
    input.push(0);
    let read = read_wire(&input, cap);
    assert_eq!(read.segments.len(), 1);
    assert_eq!(read.stop, Some(ReadStop::ItemLimit { offset: 299 }));
}

#[test]
fn a_walked_resync_reports_the_byte_cap_where_it_is_reached() {
    let input = vector("resync-too-long.walked.bin");
    let result = read_wire(&input, ReadCapacity::default());
    let segment = result.segments.last().unwrap();
    let Opener::Resync(Err(error)) = segment.opener else {
        panic!("expected an unreadable resync opener");
    };
    assert_eq!(error.reason, MalformedReason::OutOfRange);
    assert_eq!(error.offset, segment.items[0].offset + 4096);

    let input = vector("resync-too-long.exactly-4096.bin");
    let result = read_wire(&input, ReadCapacity::default());
    assert!(matches!(
        result.segments.last().unwrap().opener,
        Opener::Resync(Ok(_))
    ));
}

#[test]
fn a_walked_resync_decides_each_nested_field_at_its_start() {
    let marker = blake3::derive_key("gts2 header", &[0x81, 5]);
    for (size, past, reason, error_offset) in [
        (
            4061_u16,
            &[0x82, 2, 0][..],
            MalformedReason::WrongType,
            4095,
        ),
        (4062, &[0x82, 2, 0], MalformedReason::OutOfRange, 4096),
        (4062, &[0x81, 0], MalformedReason::UnregisteredValue, 4095),
        (4063, &[0x81, 0], MalformedReason::OutOfRange, 4096),
        (
            4061,
            &[0x82, 2, 0x18, 0],
            MalformedReason::NotDeterministic,
            4095,
        ),
    ] {
        let mut input = vec![0x8b, 5, 2, 0x50];
        input.extend_from_slice(&marker[..16]);
        // A later registry and unknown hash permit the long lineage digest.
        input.extend_from_slice(&[2, 9, 0x81, 1, 0x82, 2, 0x82, 0x59]);
        input.extend_from_slice(&size.to_be_bytes());
        input.resize(input.len() + usize::from(size), 0);
        input.extend_from_slice(&[1, 0]);
        input.extend_from_slice(past);
        input.extend_from_slice(&[0x80, 0x40]);

        let read = read_wire(&input, ReadCapacity::default());
        let Opener::Resync(Err(error)) = read.segments[0].opener else {
            panic!("expected an unreadable resync for lineage size {size} and past {past:?}");
        };
        assert_eq!((error.reason, error.offset), (reason, error_offset));
    }
}

fn bare_resync(marker: Vec<u8>, marks: Vec<Value>) -> Vec<u8> {
    let absent = Value::Array(vec![Value::from(1)]);
    wire::encode(&Value::Array(vec![
        Value::from(5),
        Value::from(2),
        Value::Bytes(marker),
        Value::from(1),
        Value::from(1),
        absent.clone(),
        absent.clone(),
        Value::from(0),
        absent,
        Value::Array(marks),
        Value::Bytes(vec![0; 32]),
    ]))
}

#[test]
fn malformed_mark_shape_precedes_a_later_mark_limit() {
    let marker = blake3::derive_key("gts2 header", &[0x81, 5])[..16].to_vec();
    let mut marks = vec![Value::Array(vec![])];
    marks.extend((1..=64).map(|tag| Value::Array(vec![Value::from(tag)])));
    let input = bare_resync(marker, marks);
    let result = read_wire(&input, ReadCapacity::default());
    let Opener::Resync(Err(error)) = result.segments[0].opener else {
        panic!("expected malformed mark");
    };
    assert_eq!(error.reason, MalformedReason::WrongType);
    assert_eq!(input[error.offset], 0x80);
}

#[test]
fn violations_before_a_resync_byte_limit_keep_their_first_offset() {
    let oversized_marker = bare_resync(vec![0; 5000], vec![]);
    let result = read_wire(&oversized_marker, ReadCapacity::default());
    let Opener::Resync(Err(error)) = result.segments[0].opener else {
        panic!("expected malformed marker");
    };
    assert_eq!(error.reason, MalformedReason::OutOfRange);
    assert_eq!(error.offset, 3);

    let marker = blake3::derive_key("gts2 header", &[0x81, 5])[..16].to_vec();
    let text = Value::Text("abcd".repeat(1250));
    let mut input = bare_resync(marker, vec![Value::Array(vec![Value::from(9), text])]);
    let body = input.windows(4).position(|part| part == b"abcd").unwrap();
    input[body] = 0xff;
    let result = read_wire(&input, ReadCapacity::default());
    let Opener::Resync(Err(error)) = result.segments[0].opener else {
        panic!("expected invalid text inside the mark");
    };
    assert_eq!(error.reason, MalformedReason::WrongType);
    assert_eq!(error.offset, body - 3);
}

#[test]
fn checks_payload_independently_of_storage_and_link_state() {
    let input = vector("stored-mismatch.bin");
    let result = read_wire(&input, ReadCapacity::default());
    let frame = &result.segments[0].frames[0];
    assert_eq!(frame.link.state, LinkState::Linked);
    assert_eq!(frame.payload.stored_matches, Some(false));
    assert!(matches!(frame.payload.state, PayloadState::Damaged(_)));

    for (name, damage) in [
        ("payload-decoder-error.bin", PayloadDamage::DecodeFailed),
        ("payload-output-longer.bin", PayloadDamage::CodecConstraint),
        ("zstd-two-frames.bin", PayloadDamage::DecodeFailed),
        ("zstd-trailing-byte.bin", PayloadDamage::DecodeFailed),
    ] {
        let input = vector(name);
        let result = read_wire(&input, ReadCapacity::default());
        let frame = &result.segments[0].frames[0];
        assert_eq!(frame.payload.stored_matches, Some(true));
        assert_eq!(frame.payload.state, PayloadState::Damaged(damage), "{name}");
    }

    let input = vector("payload-unknown-codec.bin");
    let result = read_wire(&input, ReadCapacity::default());
    let frame = &result.segments[0].frames[0];
    assert_eq!(frame.payload.stored_matches, Some(true));
    assert_eq!(
        frame.payload.state,
        PayloadState::Unchecked(PayloadRefusal::UnknownCodec)
    );
}

#[test]
fn a_malformed_payload_head_does_not_hide_the_stored_checksum() {
    let input = vector("zstd-ok.bin");
    let good = read_wire(&input, ReadCapacity::default());
    let good = &good.segments[0].frames[0];
    assert!(matches!(good.payload.state, PayloadState::Verified(_)));
    assert_eq!(good.payload.stored_matches, Some(true));
    let payload = good.envelope.as_ref().unwrap().stored_payload;
    let encoded = wire::encode(&Value::Bytes(payload.to_vec()));
    let offset = input
        .windows(encoded.len())
        .position(|bytes| bytes == encoded)
        .unwrap();
    let mut second_form = vec![0x5b];
    second_form.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    second_form.extend_from_slice(payload);
    let mut chunked = vec![0x5f];
    chunked.extend_from_slice(&encoded);
    chunked.push(0xff);
    for malformed in [second_form, chunked] {
        let mut changed = input.clone();
        changed.splice(offset..offset + encoded.len(), malformed);
        let result = read_wire(&changed, ReadCapacity::default());
        let frame = &result.segments[0].frames[0];
        assert_eq!(frame.link.state, LinkState::Linked);
        assert_eq!(
            frame.envelope.as_ref().unwrap_err().reason,
            MalformedReason::NotDeterministic
        );
        assert_eq!(frame.payload.stored_matches, Some(true));
        assert_eq!(
            frame.payload.state,
            PayloadState::Damaged(PayloadDamage::MalformedFields)
        );
    }
}

#[test]
fn a_total_decoded_refusal_latches_even_for_a_later_empty_payload() {
    let input = vector("payload-total-after-refusal.bin");
    let capacity = ReadCapacity {
        decoded_bytes_per_read: 8,
        ..ReadCapacity::default()
    };
    let result = read_wire(&input, capacity);
    let [first, second, third, commit] = result.segments[0].frames.as_slice() else {
        panic!("expected four frames");
    };
    assert!(matches!(first.payload.state, PayloadState::Verified(_)));
    assert!(matches!(second.payload.state, PayloadState::Verified(_)));
    assert_eq!(
        third.payload.state,
        PayloadState::Unchecked(PayloadRefusal::TotalDecoded(9))
    );
    assert_eq!(
        commit.payload.state,
        PayloadState::Unchecked(PayloadRefusal::TotalDecoded(8))
    );
}

fn unhex(encoded: &str) -> Vec<u8> {
    encoded
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|byte| {
            u8::from_str_radix(std::str::from_utf8(byte).expect("corpus hex"), 16)
                .expect("corpus hex byte")
        })
        .collect()
}

fn items(value: &Value) -> &[Value] {
    value.as_array().expect("corpus array")
}

fn uint(value: &Value) -> u64 {
    u64::try_from(value.as_integer().expect("corpus uint")).expect("corpus uint in range")
}

fn bytes(value: &Value) -> &[u8] {
    value.as_bytes().expect("corpus bytes")
}

/// A signature vector case: its input, the held keys of its recorded read and the recorded
/// outcomes of each signed frame, keyed by the byte offset of the frame.
struct SignatureCase {
    input_file: String,
    input: Vec<u8>,
    held: Vec<HeldKey>,
    trusted: Vec<[u8; 32]>,
    expected: Vec<(usize, Vec<SignatureResult>)>,
    authenticity: Vec<(Authenticity, u64)>,
}

fn recorded_status(code: u64) -> SignatureStatus {
    match code {
        1 => SignatureStatus::Valid,
        2 => SignatureStatus::Invalid,
        3 => SignatureStatus::Unverified,
        _ => panic!("unexpected signature status {code}"),
    }
}

fn recorded_reason(code: u64) -> SignatureReason {
    match code {
        53 => SignatureReason::UnknownSignatureAlgorithm,
        54 => SignatureReason::KeyNotHeld,
        57 => SignatureReason::KeyMismatch,
        58 => SignatureReason::ValueLength,
        59 => SignatureReason::NonCanonicalScalar,
        60 => SignatureReason::SmallOrderKey,
        61 => SignatureReason::SmallOrderNonce,
        62 => SignatureReason::EquationFailed,
        63 => SignatureReason::CompositeClassicalFailed,
        64 => SignatureReason::CompositePostQuantumFailed,
        _ => panic!("unexpected signature reason {code}"),
    }
}

fn recorded_signature(value: &Value) -> SignatureResult {
    let result = items(value);
    SignatureResult {
        status: recorded_status(uint(&result[0])),
        reason: items(&result[1])
            .get(1)
            .map(|code| recorded_reason(uint(code))),
        algorithm: uint(&result[2]),
        key_id: bytes(&result[3]).try_into().expect("key identifier"),
        coverage_first: uint(&result[4]),
        coverage_end: uint(&result[5]),
        authenticated: result[6].as_bool().expect("authenticated"),
    }
}

/// Read the cases of a P6 vector: the held keys come from the `inputs` of the recorded read and
/// the expected outcomes from the frame records of its second-generation file.
fn signature_cases(name: &str) -> Vec<SignatureCase> {
    let (part, name) = name.split_once('/').unwrap_or(("P6", name));
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../vectors/v2")
        .join(part)
        .join(format!("{name}.json"));
    let description: serde_json::Value =
        serde_json::from_slice(&fs::read(&path).expect("read vector description"))
            .expect("vector description is JSON");
    description["cases"]
        .as_array()
        .expect("vector cases")
        .iter()
        .map(|case| {
            let input_file = case["input_file"].as_str().expect("input file").to_owned();
            let recorded: Value = ciborium::from_reader(
                unhex(case["read_result"].as_str().expect("typed read result")).as_slice(),
            )
            .expect("recorded read is CBOR");
            let record = items(&recorded);
            let trusted = items(&items(&record[5])[0])
                .iter()
                .map(|id| {
                    bytes(id)
                        .try_into()
                        .expect("32-byte trusted key identifier")
                })
                .collect();
            let held = items(&items(&record[5])[1])
                .iter()
                .map(|key| {
                    let key = items(key);
                    HeldKey {
                        key_id: bytes(&key[0]).try_into().expect("32-byte key identifier"),
                        algorithm: uint(&key[1]),
                        public_key: bytes(&key[2]).to_vec(),
                    }
                })
                .collect();
            let segments = items(&items(&record[6])[1]);
            let authenticity = segments
                .iter()
                .map(|segment| {
                    let fields = items(segment);
                    let state = match uint(&fields[9]) {
                        1 => Authenticity::Authenticated,
                        2 => Authenticity::PartlyAuthenticated,
                        3 => Authenticity::Unauthenticated,
                        code => panic!("unexpected authenticity code {code}"),
                    };
                    (state, uint(&fields[12]))
                })
                .collect();
            let expected = segments
                .iter()
                .flat_map(|segment| items(&items(segment)[16]))
                .filter(|frame| !items(&items(frame)[7]).is_empty())
                .map(|frame| {
                    let frame = items(frame);
                    let outcomes = items(&frame[7]).iter().map(recorded_signature).collect();
                    (
                        usize::try_from(uint(&frame[1])).expect("frame offset"),
                        outcomes,
                    )
                })
                .collect();
            SignatureCase {
                input: vector_in(part, &input_file),
                input_file,
                held,
                trusted,
                expected,
                authenticity,
            }
        })
        .collect()
}

fn read_signature_case<'a>(
    case: &'a SignatureCase,
    held: &[HeldKey],
) -> gmeow_gts::v2::reader::WireRead<'a> {
    read_wire_with_trust(
        &case.input,
        ReadCapacity::default(),
        &case.trusted,
        held,
        u64::MAX,
        None,
    )
    .expect("the recorded wire read completes")
}

/// The outcomes the reader gives, keyed by frame offset, for the frames that have any.
fn signature_outcomes(
    read: &gmeow_gts::v2::reader::WireRead<'_>,
) -> Vec<(usize, Vec<SignatureResult>)> {
    read.segments
        .iter()
        .flat_map(|segment| {
            segment
                .frames
                .iter()
                .filter(|frame| !frame.signatures.is_empty())
                .map(|frame| {
                    (
                        segment.items[frame.position].offset,
                        frame.signatures.clone(),
                    )
                })
        })
        .collect()
}

fn assert_signature_vectors(names: &[&str]) {
    for name in names {
        for case in signature_cases(name) {
            assert!(
                !case.expected.is_empty(),
                "{} records a signature result",
                case.input_file
            );
            assert_eq!(
                signature_outcomes(&read_signature_case(&case, &case.held)),
                case.expected,
                "{}",
                case.input_file
            );
        }
    }
}

/// P6 6.2 step 6: honest composite signatures are valid, including an ML-DSA half made
/// with hedged signing, which the same verification accepts (P6 5).
#[test]
fn honest_composite_signatures_are_valid() {
    assert_signature_vectors(&["sig-record-valid", "composite-honest", "composite-hedged"]);
}

/// P6 section 7 authenticates counted frames through valid signatures and valid commits,
/// including across a broken or detached link only when a signed commit covers the prefix.
#[test]
fn wire_authenticity_matches_signed_and_unsigned_prefixes() {
    for name in [
        "auth-commit-valid",
        "auth-commit-bad-root",
        "auth-commit-bad-count",
        "auth-commit-malformed",
        "auth-non-commit",
        "auth-broken-middle",
        "auth-empty-segment-index",
        "auth-two-commits-two-signers",
        "auth-transparent-never",
        "auth-untrusted",
        "cov-healed",
        "cov-break-before",
        "cov-broken-signed-frame",
        "sig-commit-after-detached-frame",
        "sig-two-after-detached-frame",
        "P7/read__authenticity__index-excluded",
        "P7/read__authenticity__partly",
        "P7/read__authenticity__none",
        "P7/read__inputs__sets",
    ] {
        for case in signature_cases(name) {
            let read = read_signature_case(&case, &case.held);
            let actual: Vec<_> = read
                .segments
                .iter()
                .map(|segment| (segment.authenticity, segment.authenticated_frames))
                .collect();
            assert_eq!(actual, case.authenticity, "{name}");
            assert_eq!(signature_outcomes(&read), case.expected, "{name}");
            // The valid commit covers the linked frames on both sides of the broken third
            // frame. The later index is outside the signed prefix.
            if name == "auth-broken-middle" {
                assert_eq!(read.segments[0].authenticated_positions, [1, 2, 4]);
            }
        }
    }
}

/// The credit pays for every offered entry, one identifier per distinct key and each
/// eligible signature. Key admission and cancellation precede generation dispatch.
#[test]
fn wire_signature_credit_uses_raw_offers_and_stops_before_verification() {
    let case = signature_cases("composite-honest")
        .pop()
        .expect("honest composite case");
    let capacity = ReadCapacity::default();
    let [key] = case.held.as_slice() else {
        panic!("expected one composite key")
    };
    for (offered, exact) in [
        (vec![key.clone()], 634),
        (vec![key.clone(), key.clone()], 1_396),
    ] {
        let finished = read_wire_with_work(&case.input, capacity, &offered, exact, None)
            .expect("exact credit completes the read");
        // The credit pays for the offers as given, so the usage of the read is the exact
        // credit; every other observation equals the read of the deduplicated keys.
        assert_eq!(finished.usage.cryptographic_units, exact);
        let mut deduplicated =
            read_wire_with_keys(&case.input, capacity, &HeldKeys::new(offered.clone()));
        let mut observed = finished.clone();
        deduplicated.usage = ReadUsage::default();
        observed.usage = ReadUsage::default();
        assert_eq!(observed, deduplicated);
        assert!(finished
            .segments
            .iter()
            .flat_map(|segment| &segment.frames)
            .flat_map(|frame| &frame.signatures)
            .any(|s| s.status == SignatureStatus::Valid));
        assert_eq!(
            read_wire_with_work(&case.input, capacity, &offered, exact - 1, None),
            Err(WireWorkStop::CryptographicBudget(
                SignatureStage::Verification
            ))
        );
    }
    for (trusted, exact) in [(vec![key.key_id], 640), (vec![key.key_id; 2], 658)] {
        let run = |credit| {
            read_wire_with_trust(&case.input, capacity, &trusted, &case.held, credit, None)
        };
        let complete = run(exact).expect("exact trusted and held credit");
        assert_eq!(
            complete.segments[0].authenticity,
            Authenticity::Authenticated
        );
        assert_eq!(
            run(exact - 1),
            Err(WireWorkStop::CryptographicBudget(
                SignatureStage::Verification
            ))
        );
        assert_eq!(
            run(exact - 69),
            Err(WireWorkStop::CryptographicBudget(SignatureStage::KeyInput))
        );
    }
    assert_eq!(
        read_wire_with_work(&[], capacity, &case.held, 0, None),
        Err(WireWorkStop::CryptographicBudget(SignatureStage::KeyInput))
    );
    // Entry and the empty trusted list precede the held scan. Cancellation at
    // that scan takes precedence over its insufficient credit.
    let observations = std::cell::Cell::new(0);
    let cancel_at_scan = || {
        observations.set(observations.get() + 1);
        observations.get() == 3
    };
    assert_eq!(
        read_wire_with_work(&[], capacity, &case.held, 0, Some(&cancel_at_scan)),
        Err(WireWorkStop::Cancelled)
    );
}

/// P6 4.2 and P6-26: the classical half over `M'` is judged before the post-quantum half, and a
/// composite whose both halves fail is `composite_classical_failed`.
#[test]
fn composite_reports_the_classical_half_over_the_representative_before_the_post_quantum_half() {
    assert_signature_vectors(&[
        "composite-both",
        "composite-classical-nonce",
        "composite-classical-scalar",
        "composite-classical-small-order",
        "composite-ed25519-zeroed",
        "composite-halves-two-keys",
        "composite-halves-two-subjects",
        "composite-label-wrong",
        "composite-prehash-wrong",
        "composite-context-nonempty",
        "proc-case-5",
        "proc-case-6",
        "proc-case-7",
        "proc-case-8",
        "proc-case-9",
        "proc-case-10",
        "proc-case-11",
        "proc-case-13",
    ]);
}

/// P6 4.2 and P6-53: the ML-DSA half is `ML-DSA.Verify` with the label as its context, and the
/// four refusals of the hint decoding are `composite_post_quantum_failed`.
#[test]
fn composite_post_quantum_half_is_ml_dsa_verify_with_the_label_context() {
    assert_signature_vectors(&[
        "composite-stripped-half",
        "composite-post-quantum",
        "composite-mldsa-context",
        "composite-hint-count-above-omega",
        "composite-hint-count-decreasing",
        "composite-hint-indices-unordered",
        "composite-hint-padding-nonzero",
        "proc-case-12",
    ]);
}

/// P6 6.2 step 4 and P6-34: a key or value of the wrong length is `value_length` before any
/// check of the algorithm, never a failure of a half.
#[test]
fn a_key_or_value_of_the_wrong_length_is_value_length_before_any_algorithm_check() {
    assert_signature_vectors(&[
        "composite-length-3372",
        "composite-length-3374",
        "composite-key-1983",
        "composite-key-1985",
        "key-length-short",
        "proc-lengths-key-first",
        "proc-length-before-policy",
        "proc-value-length",
        "proc-case-14",
    ]);
}

/// P6 6.2 step 2: a held entry that carries only the Ed25519 half of a composite key does not
/// hold that key, so the composite signature is unverified with `key_not_held`.
#[test]
fn the_classical_half_of_a_composite_key_alone_does_not_hold_the_composite_key() {
    assert_signature_vectors(&["composite-ed25519-key-only"]);
}

/// P6 6.2 steps 1 to 3 and P6-33: an unknown algorithm is unverified, an absent key is
/// `key_not_held`, and a held key that is inconsistent is `key_mismatch`, all before the lengths.
#[test]
fn algorithm_and_held_key_steps_come_before_the_lengths() {
    assert_signature_vectors(&[
        "proc-unknown-algorithm",
        "proc-unknown-algorithm-long",
        "reg-unknown-algorithm-version",
        "proc-key-not-held",
        "key-trusted-not-held",
        "composite-ed25519-key-only",
        "composite-key-mismatch-ed25519",
        "proc-key-mismatch",
        "key-mismatch-algorithm",
        "key-mismatch-bytes",
        "subject-relabel-algorithm",
        "proc-mismatch-before-length",
        "key-mismatch-two-entries",
    ]);
}

/// P6 2 and P6-6: the subject binds the opener of the segment and the effective identifier of the
/// frame, so a signature moved to another frame or segment, relabelled, or made before a link was
/// healed gives the outcome the vector records.
#[test]
fn the_subject_binds_the_opener_and_the_effective_identifier_of_the_frame() {
    assert_signature_vectors(&[
        "subject-healed-frame",
        "subject-other-frame",
        "subject-other-segment",
        "subject-relabel-key",
        "cov-healed",
        "cov-broken-signed-frame",
        "sig-list-independence",
        "sig-same-key-two-values",
    ]);
}

/// P6-3 and P6-31: a signed frame whose envelope is malformed outside its `signatures` field, a
/// commit with malformed content and a frame whose `transparent` is not a bool are ordinary and
/// carry results.
#[test]
fn a_frame_with_a_malformed_envelope_but_signatures_in_grammar_has_results() {
    assert_signature_vectors(&[
        "auth-commit-malformed",
        "parity-transparent-not-bool-signed",
        "proc-opaque-frame",
    ]);
}

/// P6-13 and P6-37: the held keys are a set, so the order and repetition the caller gives change
/// no outcome.
#[test]
fn held_keys_are_a_set_whatever_order_or_repetition_the_caller_gives() {
    for name in [
        "key-held-order",
        "key-mismatch-two-entries",
        "sig-record-valid",
    ] {
        for case in signature_cases(name) {
            let mut scrambled: Vec<HeldKey> = case.held.iter().rev().cloned().collect();
            scrambled.extend(case.held.iter().cloned());
            assert_eq!(
                signature_outcomes(&read_signature_case(&case, &scrambled)),
                case.expected,
                "{}",
                case.input_file
            );
        }
    }
}

/// P6 6.2 precondition and P6-3: no result exists for a frame with a `signatures` field outside
/// the grammar, for a transparent frame, or in a segment whose opener has no identifier.
#[test]
fn frames_without_a_subject_or_in_grammar_carry_no_signature_result() {
    let names = [
        "sig-grammar-not-array",
        "sig-grammar-element-not-array",
        "sig-grammar-two-fields",
        "sig-grammar-four-fields",
        "sig-grammar-algorithm-text",
        "sig-grammar-algorithm-zero",
        "sig-grammar-algorithm-unregistered",
        "sig-grammar-key-id-text",
        "sig-grammar-key-id-short",
        "sig-grammar-value-text",
        "sig-grammar-long-head",
        "sig-list-unordered",
        "sig-list-grammar-first",
        "sig-duplicate-records",
        "sig-transparent-signature",
        "proc-no-hash",
    ];
    for name in names {
        for case in signature_cases(name) {
            assert!(case.expected.is_empty(), "{}", case.input_file);
            assert_eq!(
                signature_outcomes(&read_signature_case(&case, &case.held)),
                [],
                "{}",
                case.input_file
            );
        }
    }
}

#[test]
fn a_known_registry_rejects_a_mixed_list_before_verification() {
    let cases = signature_cases("sig-list-reader-registry");
    let case = &cases[0];
    for registry_version in [1, 2, 3] {
        let capacity = ReadCapacity {
            registry_version,
            ..ReadCapacity::default()
        };
        let run = |credit| read_wire_with_work(&case.input, capacity, &case.held, credit, None);
        if registry_version == 1 {
            assert_eq!(
                run(566),
                Err(WireWorkStop::CryptographicBudget(
                    SignatureStage::Verification
                ))
            );
            assert_eq!(
                signature_outcomes(&run(634).expect("verification credit")),
                case.expected
            );
        } else {
            let read = run(566).expect("only key admission is charged");
            let frame = read.segments[0].frames.last().expect("signed frame");
            assert_eq!(
                frame.envelope.as_ref().unwrap_err().reason,
                MalformedReason::UnregisteredValue
            );
            assert_eq!(frame.signatures, []);
        }
    }
}

#[test]
fn retired_signature_code_is_malformed_even_in_a_newer_registry() {
    for version in ["current", "newer"] {
        let name = format!("registry__signature__code-one.{version}.bin");
        let input = vector_in("P2", &name);
        let read = read_wire(&input, ReadCapacity::default());
        let frame = &read.segments[0].frames[0];
        assert_eq!(
            frame.envelope.as_ref().unwrap_err().reason,
            MalformedReason::UnregisteredValue
        );
        assert_eq!(frame.signatures, []);
    }
}

/// P6 6.2 step 2: a reader given no held keys reports each signature of a frame within the
/// stored-bytes capacity as `key_not_held`.
#[test]
fn a_read_without_keys_reports_key_not_held_within_the_stored_bytes_capacity() {
    let input = vector_in("P6", "sig-record-valid.bin");
    let read = read_wire(&input, ReadCapacity::default());
    let results: Vec<_> = read.segments[0]
        .frames
        .iter()
        .flat_map(|frame| frame.signatures.iter())
        .collect();
    assert_eq!(results.len(), 2);
    assert!(results.iter().all(|result| {
        result.status == SignatureStatus::Unverified
            && result.reason == Some(SignatureReason::KeyNotHeld)
    }));
    let small = ReadCapacity {
        stored_bytes_per_frame: 100,
        ..ReadCapacity::default()
    };
    let read = read_wire(&input, small);
    assert!(read.segments[0]
        .frames
        .iter()
        .all(|frame| frame.signatures.is_empty()));
}

/// P6 6.2 step 2 and P6-26: a composite signature is refused when only one of
/// its component keys is held. Each half is held under its own identifier, so the composite's
/// identifier matches no held key and the signature is `key_not_held`, never `valid`.
#[test]
fn a_composite_with_only_one_component_key_held_is_refused() {
    let case = signature_cases("composite-honest")
        .into_iter()
        .next()
        .expect("composite-honest has a case");
    let composite = case
        .held
        .iter()
        .find(|key| key.algorithm == 2)
        .expect("the composite key is held in the recorded read");
    let (mldsa_half, ed25519_half) = composite.public_key.split_at(1952);
    let only_ed25519 = HeldKey {
        key_id: HeldKey::identifier(1, ed25519_half),
        algorithm: 1,
        public_key: ed25519_half.to_vec(),
    };
    let only_mldsa = HeldKey {
        key_id: HeldKey::identifier(2, mldsa_half),
        algorithm: 2,
        public_key: mldsa_half.to_vec(),
    };
    for held in [only_ed25519, only_mldsa] {
        let outcomes = signature_outcomes(&read_signature_case(&case, &[held]));
        let composite_outcomes: Vec<_> = outcomes
            .iter()
            .flat_map(|(_, outcomes)| outcomes.iter())
            .filter(|outcome| outcome.algorithm == 2)
            .collect();
        assert!(
            !composite_outcomes.is_empty(),
            "the composite signature has a result"
        );
        for outcome in composite_outcomes {
            assert_eq!(outcome.status, SignatureStatus::Unverified);
            assert_eq!(outcome.reason, Some(SignatureReason::KeyNotHeld));
        }
    }
}

/// P5 7.2 step 6 and 7.2A, P1 3.4 step 4: reading resumes at the parity frame after a damaged
/// region and the region is one item, so the frames after it are read and signed results exist.
/// The frame that takes the `anchor` is detached unless the `anchor` is the identifier of the
/// ordinary frame before the region.
#[test]
fn a_parity_frame_after_a_damaged_region_resumes_the_read_and_detaches_by_its_anchor() {
    assert_signature_vectors(&[
        "sig-detached-frame",
        "sig-two-after-detached-frame",
        "sig-commit-after-detached-frame",
        "sig-resumed-frame-anchor-true",
    ]);
    for (name, detached) in [
        ("sig-detached-frame.bin", true),
        ("sig-resumed-frame-anchor-true.bin", false),
    ] {
        let input = vector_in("P6", name);
        let read = read_wire(&input, ReadCapacity::default());
        assert!(read.stop.is_none(), "{name}");
        let [segment] = read.segments.as_slice() else {
            panic!("{name}: expected one segment");
        };
        let [region] = segment.resumptions.as_slice() else {
            panic!("{name}: expected one resumption");
        };
        assert_eq!(region.reason, FramingReason::UndelimitableInput, "{name}");
        assert_eq!(region.length, 1, "{name}");
        let damaged: Vec<_> = segment
            .items
            .iter()
            .enumerate()
            .filter(|(_, item)| item.kind == ItemKind::DamagedRegion)
            .collect();
        assert_eq!(damaged.len(), 1, "{name}");
        assert_eq!(
            (damaged[0].1.offset, damaged[0].0),
            (region.offset, 2),
            "{name}"
        );
        let after: Vec<_> = segment
            .frames
            .iter()
            .filter(|frame| !frame.transparent && frame.position > damaged[0].0)
            .collect();
        assert_eq!(after.len(), 1, "{name}");
        assert_eq!(after[0].detached, detached, "{name}");
    }
}

/// P5 6.6 condition 6 judges an earlier parity frame whatever its own state, and only a frame
/// whose envelope is as the type states can be set aside as a later-version frame. The input is
/// `H T Q P0 <undelimitable byte> P` in a segment of registry version 2, `P0` with a `geometry`
/// of a later version and `P` a frame that passes every test but condition 6 when `P0` has a
/// `first`. An unsigned `P0` has none, so reading resumes at `P`; a `P0` with a signature is
/// damaged by condition 2, has the `first` of `P`, and nothing resumes.
#[test]
fn a_signed_earlier_parity_frame_in_a_later_version_segment_still_counts_for_condition_six() {
    let base = vector_in(
        "P5",
        "parity-condition-six-first-by-case.later-version-geometry.bin",
    );
    let read = read_wire(&base, ReadCapacity::default());
    let end = read.segments[0].items[3].end;
    assert_eq!(base[end - 1], 0x80, "P0 ends with an empty signatures list");
    // One signature record: algorithm 1, a 32-byte key identifier and an empty value.
    let mut signature = vec![0x81, 0x83, 0x01, 0x58, 0x20];
    signature.extend([0; 32]);
    signature.push(0x40);

    let mut unsigned = base[..end].to_vec();
    unsigned.push(0x1c);
    unsigned.extend_from_slice(&base[end..]);
    let mut signed = base[..end - 1].to_vec();
    signed.extend_from_slice(&signature);
    signed.push(0x1c);
    signed.extend_from_slice(&base[end..]);

    let control = read_wire(&unsigned, ReadCapacity::default());
    assert!(control.stop.is_none());
    assert_eq!(
        control.segments[0].resumptions,
        [FramingFailure {
            reason: FramingReason::UndelimitableInput,
            offset: end,
            length: 1,
        }]
    );

    let result = read_wire(&signed, ReadCapacity::default());
    let signed_end = end - 1 + signature.len();
    assert_eq!(result.segments[0].resumptions.len(), 0);
    assert_eq!(
        result.stop,
        Some(ReadStop::Framing(FramingFailure {
            reason: FramingReason::UndelimitableInput,
            offset: signed_end,
            length: signed.len() - signed_end,
        }))
    );
}

/// P5 6.6, the paragraph on a later version, and condition 6: the later-version case has five
/// conditions, and a second-form `signatures` head (`98 00` for the empty list) is not among them
/// (it is a condition 7 failure that the case does not judge). So an earlier parity frame in a
/// segment of a later version, with a `geometry` of a later version, whose envelope fails only
/// there still has no `first` and matches no span, and reading resumes at the next parity frame.
#[test]
fn an_earlier_parity_frame_in_a_later_version_segment_with_a_second_form_signatures_head_still_counts_as_the_later_version_case(
) {
    let base = vector_in(
        "P5",
        "parity-condition-six-first-by-case.later-version-geometry.bin",
    );
    let read = read_wire(&base, ReadCapacity::default());
    let end = read.segments[0].items[3].end;
    assert_eq!(base[end - 1], 0x80, "P0 ends with an empty signatures list");

    let mut second_form = base[..end - 1].to_vec();
    second_form.extend_from_slice(&[0x98, 0x00, 0x1c]);
    second_form.extend_from_slice(&base[end..]);

    let result = read_wire(&second_form, ReadCapacity::default());
    assert!(result.stop.is_none());
    assert_eq!(
        result.segments[0].resumptions,
        [FramingFailure {
            reason: FramingReason::UndelimitableInput,
            offset: end + 1,
            length: 1,
        }]
    );
}

/// P5 6.6, the paragraph on a later version: `storage` is as the type states when it is
/// `stored_plain`, whatever head form encodes it. A second-form storage tag (`81 18 01` for
/// `[1]`) is a condition 7 failure that the later-version case does not judge, so an earlier
/// parity frame in a segment of a later version, with a `geometry` of a later version, whose
/// envelope fails only there still has no `first`, and reading resumes at the next parity frame.
#[test]
fn an_earlier_parity_frame_in_a_later_version_segment_with_a_second_form_storage_tag_still_counts_as_the_later_version_case(
) {
    let base = vector_in(
        "P5",
        "parity-condition-six-first-by-case.later-version-geometry.bin",
    );
    let read = read_wire(&base, ReadCapacity::default());
    let parity = read.segments[0].items[3];
    let frame = &base[parity.offset..parity.end];
    let found: Vec<usize> = frame
        .windows(2)
        .enumerate()
        .filter(|(_, pair)| *pair == [0x81, 0x01])
        .map(|(index, _)| parity.offset + index)
        .collect();
    let [storage] = found.as_slice() else {
        panic!("P0 holds `81 01` once, its storage field: {found:?}");
    };

    let mut second_form = base[..storage + 1].to_vec();
    second_form.push(0x18);
    second_form.extend_from_slice(&base[storage + 1..parity.end]);
    second_form.push(0x1c);
    second_form.extend_from_slice(&base[parity.end..]);

    let result = read_wire(&second_form, ReadCapacity::default());
    assert!(result.stop.is_none());
    assert_eq!(
        result.segments[0].resumptions,
        [FramingFailure {
            reason: FramingReason::UndelimitableInput,
            offset: parity.end + 1,
            length: 1,
        }]
    );
}

/// P5 7.2 step 6 part 3 and P5-38: the first parity candidate that the total decoded length
/// refuses is recorded with the position the next item would have, its offset, the length of its
/// item and the total at the refusal, and no later candidate passes.
#[test]
fn the_total_decoded_length_refusing_a_parity_candidate_is_recorded_on_the_segment() {
    let input = vector_in("P5", "recover-scan-charge.bin");
    let capacity = ReadCapacity {
        decoded_bytes_per_read: 1739,
        ..ReadCapacity::default()
    };
    let read = read_wire(&input, capacity);
    let [segment] = read.segments.as_slice() else {
        panic!("expected one segment");
    };
    assert_eq!(
        segment.parity_refusal,
        Some(ResyncRefusal {
            position: 2,
            offset: 2634,
            length: 501,
            count: 2086,
        })
    );
    assert_eq!(segment.resumptions.len(), 0);
    assert!(matches!(
        read.stop,
        Some(ReadStop::Framing(FramingFailure {
            reason: FramingReason::UndelimitableInput,
            ..
        }))
    ));
}

/// P5 7.2A: an item that is incomplete and followed by a parity resumption point is the damaged
/// region of an `undelimitable_input` finding, not a `torn_tail`.
#[test]
fn an_incomplete_item_before_a_parity_frame_is_a_damaged_region_and_not_a_torn_tail() {
    let input = vector_in(
        "P5",
        "recovery-parity-in-resync-segment.incomplete-item.bin",
    );
    let read = read_wire(&input, ReadCapacity::default());
    assert!(read.stop.is_none());
    let [_, segment] = read.segments.as_slice() else {
        panic!("expected two segments");
    };
    assert_eq!(
        segment.resumptions,
        [FramingFailure {
            reason: FramingReason::UndelimitableInput,
            offset: 274,
            length: 312,
        }]
    );
    assert_eq!(segment.items[1].kind, ItemKind::DamagedRegion);
    assert_ne!(
        segment.framing_failure.map(|failure| failure.reason),
        Some(FramingReason::TornTail)
    );
}

/// The stage 1 judgement of the in-order frame at `position` in the first segment of `name`.
fn in_order_judgement(name: &str, position: usize) -> Option<Judgement> {
    let bytes = vector_in("P5", name);
    let read = read_wire(&bytes, ReadCapacity::default());
    let [segment] = read.segments.as_slice() else {
        panic!("{name}: expected one segment");
    };
    segment
        .frames
        .iter()
        .find(|frame| frame.position == position)
        .and_then(|frame| frame.judgement)
}

/// P5 6.6, condition 3: an in-order parity frame whose `anchor` is not its predecessor is damaged.
/// The base vector, which differs only in those bytes, passes stage 1 with a verified payload.
#[test]
fn an_in_order_parity_frame_with_a_foreign_anchor_is_damaged_and_its_base_is_verified() {
    assert_eq!(
        in_order_judgement("parity-base.bin", 4),
        Some(Judgement::Verified)
    );
    assert_eq!(
        in_order_judgement("parity-damaged-each.3.bin", 4),
        Some(Judgement::Damaged)
    );
}

/// P5 6.6, precedence and capacity: a clean parity frame whose payload is above the reader's
/// capacity is `exceeds_capacity` and not damaged. Its table digest is not judged, because
/// condition 5 is judged only when the payload check ran, so a wrong table does not change that.
#[test]
fn a_clean_above_capacity_parity_frame_is_exceeds_capacity_whatever_its_table_digest() {
    assert_eq!(
        in_order_judgement("parity-above-capacity.bin", 4),
        Some(Judgement::ExceedsCapacity)
    );
    assert_eq!(
        in_order_judgement("parity-above-capacity-wrong-table.bin", 4),
        Some(Judgement::ExceedsCapacity)
    );
}

/// P5 6.6, precedence: damage by a condition that needs no payload (here one of conditions 1, 2,
/// 3, 6 or 7) takes precedence over the capacity report, so the frame is `parity_damaged` and
/// not `exceeds_capacity`.
#[test]
fn damage_that_needs_no_payload_takes_precedence_over_exceeds_capacity() {
    assert_eq!(
        in_order_judgement("parity-above-capacity-and-damaged.bin", 4),
        Some(Judgement::Damaged)
    );
}

/// The `read_result` bytes of the case of P5 expectation file `name` whose input is `input`.
fn expected_read_result(name: &str, input: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../vectors/v2/P5")
        .join(format!("{name}.json"));
    let text = fs::read_to_string(&path).unwrap_or_else(|error| panic!("{error}"));
    let json: serde_json::Value = serde_json::from_str(&text).expect("valid JSON");
    let case = json["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .find(|case| case["input_file"] == input)
        .unwrap_or_else(|| panic!("no case for {input}"));
    let hex = case["read_result"].as_str().expect("read_result hex");
    hex.as_bytes()
        .chunks(2)
        .map(|pair| {
            let digits = std::str::from_utf8(pair).expect("ASCII hex digits");
            u8::from_str_radix(digits, 16).expect("hex byte")
        })
        .collect()
}

/// The parity findings of the single segment of a P5 vector read with the default capacity.
fn parity_findings_of(input: &str) -> Vec<Vec<u8>> {
    let bytes = vector_in("P5", input);
    let read = read_wire(&bytes, ReadCapacity::default());
    let [segment] = read.segments.as_slice() else {
        panic!("{input}: expected one segment");
    };
    parity_findings(segment).expect("encodable findings")
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// The `unprotected_tail` record of the damaged and above-capacity vectors: no span is used, so the
/// tail is the 470 bytes that follow the opener at offset 11 (P5 6.7, P7 section 1).
const TAIL_AFTER_OPENER: [u8; 18] = [
    0x18, 0x24, 0x81, 0x01, 0x81, 0x01, 0x81, 0x01, 0x82, 0x02, 0x0b, 0x82, 0x02, 0x19, 0x01, 0xd6,
    0x81, 0x01,
];

/// P7 section 1: a damaged parity frame encodes one `parity_damaged` finding with its position
/// alone, followed by the segment's `unprotected_tail`, and the expected result of its vector
/// contains both records. A verified base frame encodes no parity finding.
#[test]
fn a_damaged_parity_frame_encodes_parity_damaged_with_its_position_alone() {
    let findings = parity_findings_of("parity-damaged-each.3.bin");
    let expected = [
        0x18, 0x1e, 0x81, 0x01, 0x81, 0x01, 0x82, 0x02, 0x04, 0x81, 0x01, 0x81, 0x01, 0x81, 0x01,
    ];
    assert_eq!(
        findings,
        vec![expected.to_vec(), TAIL_AFTER_OPENER.to_vec()]
    );
    let result = expected_read_result("parity-damaged-each", "parity-damaged-each.3.bin");
    for finding in &findings {
        assert!(contains_bytes(&result, finding), "result lacks a finding");
    }
    assert_eq!(parity_findings_of("parity-base.bin").len(), 0);
}

/// P7 section 1 and P5 6.6: a clean parity frame whose payload is above capacity encodes one
/// `exceeds_capacity` finding with the reason `decoded_size`, its position, its item span and its
/// decoded count, then the segment's tail. The expected result of its vector contains both.
#[test]
fn a_parity_frame_above_capacity_encodes_its_size_refusal_with_its_item_span() {
    let findings = parity_findings_of("parity-above-capacity.bin");
    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0][0], 0x14, "code 20, exceeds_capacity");
    assert_eq!(findings[1], TAIL_AFTER_OPENER.to_vec());
    let result = expected_read_result("parity-above-capacity", "parity-above-capacity.bin");
    for finding in &findings {
        assert!(contains_bytes(&result, finding), "result lacks a finding");
    }
}

/// P5 6.6 precedence: a frame that is damaged by a condition needing no payload gives
/// `parity_damaged` alone, not `exceeds_capacity`, even though its payload is above capacity.
#[test]
fn damage_takes_precedence_over_the_capacity_finding_for_one_frame() {
    let findings = parity_findings_of("parity-above-capacity-and-damaged.bin");
    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0][0], 0x18, "code 30, parity_damaged");
    assert_eq!(findings[0][1], 0x1e);
    assert_eq!(findings[1], TAIL_AFTER_OPENER.to_vec());
}

/// P5 6.6 stage 3 and P5 7.2: an erased data shard that no failing item explains is an unknown
/// that is solved and never written. The vector gives one `parity_mismatch` with reason `data` and
/// count 2, one `parity_unexplained` with count 1, and one `repaired` with count 1, all at the
/// parity frame's position 4, and its expected result contains each record.
#[test]
fn an_unexplained_shard_is_reported_and_the_span_is_repaired_around_it() {
    let findings = parity_findings_of("parity-unexplained.bin");
    let mismatch = [
        0x18, 0x1f, 0x82, 0x02, 0x18, 0x28, 0x81, 0x01, 0x82, 0x02, 0x04, 0x81, 0x01, 0x81, 0x01,
        0x82, 0x02, 0x02,
    ];
    let unexplained = [
        0x18, 0x20, 0x81, 0x01, 0x81, 0x01, 0x82, 0x02, 0x04, 0x81, 0x01, 0x81, 0x01, 0x82, 0x02,
        0x01,
    ];
    let repaired = [
        0x18, 0x23, 0x81, 0x01, 0x81, 0x01, 0x82, 0x02, 0x04, 0x81, 0x01, 0x81, 0x01, 0x82, 0x02,
        0x01,
    ];
    assert_eq!(
        findings,
        vec![mismatch.to_vec(), unexplained.to_vec(), repaired.to_vec()]
    );
    let result = expected_read_result("parity-unexplained", "parity-unexplained.bin");
    for finding in &findings {
        assert!(contains_bytes(&result, finding), "result lacks a finding");
    }
}

/// P5 7.1: a repaired copy is the input with the bytes of the accepted repair written in place. The
/// vector `recover-no-signature` repairs one span of its input, and the expected repaired file is
/// the copy that the reader gives.
#[test]
fn a_repaired_copy_is_the_input_with_the_accepted_repair_written_in_place() {
    let input = vector_in("P5", "recover-no-signature.signature-00-3f.bin");
    let read = read_wire(&input, ReadCapacity::default());
    assert_eq!(
        read.repaired_copy,
        Some(vector_in(
            "P5",
            "recover-no-signature.signature-00-3f.repaired.bin"
        ))
    );
}

/// P5 7.1: an input with no accepted repair has no repaired copy; the reader gives none rather
/// than a copy equal to its input.
#[test]
fn an_input_with_no_accepted_repair_has_no_repaired_copy() {
    let input = vector_in("P5", "parity-base.bin");
    assert_eq!(
        read_wire(&input, ReadCapacity::default()).repaired_copy,
        None
    );
}

/// The input of a corpus case; a case may store it as a zstd frame beside its name.
fn corpus_input(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../vectors/v2/P1")
        .join(name);
    if path.exists() {
        return fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    }
    let stored = vector(&format!("{name}.zst"));
    let mut decoder = structured_zstd::decoding::StreamingDecoder::new(stored.as_slice());
    let mut input = Vec::new();
    std::io::Read::read_to_end(&mut decoder, &mut input)
        .unwrap_or_else(|error| panic!("decode the zstd frame of {name}: {error}"));
    input
}

fn corpus_cases(entry: &str) -> Vec<serde_json::Value> {
    let text = String::from_utf8(vector(entry)).expect("corpus entry is UTF-8");
    let entry: serde_json::Value = serde_json::from_str(&text).expect("corpus entry is JSON");
    entry["cases"].as_array().expect("entry has cases").clone()
}

/// The payload byte at which a typed failure of the corpus vector `entry` stands (P1 section 6.3a).
fn payload_failure_byte(entry: &str) -> usize {
    // The payload byte of the failure: byte 1 for the bindings and suppression
    // vectors, byte 2 for the rows, terms and index vectors, byte 4 for the unregistered code.
    if entry.ends_with("-unregistered-typed-failure.json")
        || entry.ends_with("-v2-graph-tag-typed-failure.json")
        || entry.ends_with("-v3-graph-tag-typed-failure.json")
    {
        4
    } else if entry.ends_with("-v2-later-frame-type-typed-failure.json")
        || entry.ends_with("-v2-term-kind-typed-failure.json")
        || entry.ends_with("-v2-frame-type-typed-failure.json")
    {
        3
    } else if entry.ends_with("-v2-content-order-typed-failure.json") {
        // A failure of the content record is decided before any payload byte.
        0
    } else if entry.ends_with("-rows-typed-failure.json")
        || entry.ends_with("-terms-typed-failure.json")
        || entry.ends_with("-index-typed-failure.json")
    {
        2
    } else {
        1
    }
}

/// P1 6.3a: a reader refuses the first item at depth 1025 at its first byte, whatever the bytes of
/// the item and whatever follows, in a segment of any declared registry version, even at depth
/// 1,000,000. The payload of a frame with a CBOR payload is a root of its own: depth 1025 makes the
/// frame unchecked, depth 1024 verifies it.
#[test]
fn the_nesting_bound_applies_in_every_segment_in_the_wire_and_in_payloads() {
    let mut judged = 0;
    for entry in [
        "nesting-wire.json",
        "nesting-payload.json",
        "nesting-precedence-shallow-typed-failure.json",
        "nesting-precedence-shallow-suppression-typed-failure.json",
        "nesting-precedence-shallow-rows-typed-failure.json",
        "nesting-precedence-shallow-terms-typed-failure.json",
        "nesting-precedence-shallow-index-typed-failure.json",
        "nesting-precedence-shallow-unregistered-typed-failure.json",
        "nesting-precedence-shallow-v2-later-frame-type-typed-failure.json",
        "nesting-precedence-shallow-v2-graph-tag-typed-failure.json",
        "nesting-precedence-shallow-v3-graph-tag-typed-failure.json",
        "nesting-precedence-shallow-v2-term-kind-typed-failure.json",
        "nesting-precedence-shallow-v2-frame-type-typed-failure.json",
        "nesting-precedence-shallow-v2-content-order-typed-failure.json",
        "nesting-precedence-shallow-unsupported-version-depth-refusal.json",
        "ser-deep-list.json",
        "torn-deep.json",
        "delimited-deep.json",
        "undelimitable-deep.json",
    ] {
        for case in corpus_cases(entry) {
            let Some(result) = case.get("result") else {
                continue;
            };
            let label = format!("{entry} {}", case["label"]);
            let input = corpus_input(case["input_file"].as_str().expect("input file"));
            let capacity = ReadCapacity {
                registry_version: case["read"]["registry_version"].as_u64().unwrap_or(1),
                ..ReadCapacity::default()
            };
            let read = read_wire(&input, capacity);
            if let Some(frame) = result.get("frame") {
                let failure_at = payload_failure_byte(entry);
                assert_payload_state(&label, &read, frame, failure_at);
                continue;
            }
            judged += 1;
            let offset_of = |finding: &serde_json::Value| {
                usize::try_from(finding[2]["offset"].as_u64().expect("offset")).expect("offset")
            };
            let length_of = |finding: &serde_json::Value| {
                usize::try_from(finding[2]["length"].as_u64().expect("length")).expect("length")
            };
            match result["file"].as_array().expect("file findings").as_slice() {
                [] => assert_eq!(read.stop, None, "{label}"),
                [finding] => {
                    let (offset, length) = (offset_of(finding), length_of(finding));
                    let expected = match finding[0].as_str().expect("finding code") {
                        "exceeds_capacity" => {
                            assert_eq!(finding[1], "nesting_depth", "{label}");
                            assert_eq!(finding[2]["count"], 1025, "{label}");
                            assert_eq!(length, 1, "{label}");
                            ReadStop::NestingDepth { offset }
                        }
                        reason => ReadStop::Framing(FramingFailure {
                            reason: if reason == "torn_tail" {
                                FramingReason::TornTail
                            } else {
                                FramingReason::UndelimitableInput
                            },
                            offset,
                            length,
                        }),
                    };
                    assert_eq!(read.stop, Some(expected), "{label}");
                }
                other => panic!("{label}: unexpected findings {other:?}"),
            }
            if result["end"] == "not_read" {
                assert!(
                    read.segments
                        .iter()
                        .all(|segment| segment.framing_failure.is_none()),
                    "{label}: a refusal ends the read without a framing failure",
                );
            }
        }
    }
    assert!(
        judged >= 28,
        "the corpus cases were not all judged: {judged}"
    );
}

/// P1 6.3a: the corpus inputs declare registry version 1, and neither that version nor a reader
/// input of version 1 or 2 switches the bound off, in the wire framing or in a decoded payload.
#[test]
fn the_nesting_bound_applies_whatever_registry_version_the_reader_names() {
    let wire = corpus_input("nesting-wire.array-1025-refused-with-tail.bin");
    let payload = corpus_input("nesting-payload.plain-1025-refused.bin");
    for registry_version in [1, 2] {
        let capacity = ReadCapacity {
            registry_version,
            ..ReadCapacity::default()
        };
        assert_eq!(
            read_wire(&wire, capacity).stop,
            Some(ReadStop::NestingDepth { offset: 1035 }),
            "reader version {registry_version}",
        );
        let read = read_wire(&payload, capacity);
        assert_eq!(read.stop, None, "reader version {registry_version}");
        assert!(
            matches!(
                read.segments[0].frames[0].payload.state,
                PayloadState::Deep { .. }
            ),
            "reader version {registry_version}",
        );
    }
}

fn assert_payload_state(
    label: &str,
    read: &gmeow_gts::v2::reader::WireRead<'_>,
    frame: &serde_json::Value,
    failure_at: usize,
) {
    let position =
        usize::try_from(frame["position"].as_u64().expect("position")).expect("position");
    let observed = read
        .segments
        .iter()
        .flat_map(|segment| &segment.frames)
        .find(|candidate| candidate.position == position)
        .unwrap_or_else(|| panic!("{label}: no frame at position {position}"));
    assert_eq!(
        read.stop, None,
        "{label}: the wire read continues after the frame"
    );
    match frame["payload_state"].as_str().expect("payload state") {
        "verified" => assert!(
            matches!(observed.payload.state, PayloadState::Verified(_)),
            "{label}"
        ),
        "unchecked" => assert!(
            matches!(observed.payload.state, PayloadState::Deep { .. }),
            "{label}"
        ),
        other => panic!("{label}: payload state {other}"),
    }
    // A frame with a finding is malformed at that finding and carries no depth finding: a typed
    // failure decided before the refusal point replaces the refusal (P1 6.3a).
    match frame
        .get("finding")
        .filter(|finding| finding[0] == "malformed_value")
    {
        Some(finding) => {
            assert_eq!(frame["opaque"], "malformed", "{label}");
            assert_eq!(frame["no_depth_finding"], true, "{label}");
            let expected = match finding[1].as_str().expect("finding reason") {
                "wrong_length" => MalformedReason::WrongLength,
                "unregistered_value" => MalformedReason::UnregisteredValue,
                "forbidden_combination" => MalformedReason::ForbiddenCombination,
                other => panic!("{label}: finding reason {other}"),
            };
            assert_eq!(finding[2]["position"], frame["position"], "{label}");
            assert_eq!(
                observed.payload.typed_failure,
                Some(HeaderError {
                    reason: expected,
                    offset: failure_at
                }),
                "{label}"
            );
        }
        None => assert_eq!(observed.payload.typed_failure, None, "{label}"),
    }
}

/// INVARIANT: a claim that reads the payloads of covered frames is compared only when every covered
/// frame of the kinds it reads has a verified payload; otherwise the claim is unverified and answers
/// nothing (P5 4.3, VERIFICATION IS PER CLAIM), while the claims that read no payload stay compared.
#[test]
fn a_directory_claim_over_a_damaged_covered_frame_is_unverified() {
    let name = "index-each-claim.graph_directory.bin";
    let mut data = vector_in("P5", name);
    let read = read_wire(&data, ReadCapacity::default());
    let frame = read.segments[0]
        .frames
        .iter()
        .find(|frame| frame.frame_type == Some(2))
        .expect("a covered quads frame");
    let stored = frame.envelope.as_ref().expect("an envelope").stored_payload;
    let last = stored.as_ptr() as usize - data.as_ptr() as usize + stored.len() - 1;
    data[last] ^= 0xff;
    let read = read_wire(&data, ReadCapacity::default());
    let [index] = read.segments[0].indexes.as_slice() else {
        panic!("{name}: expected one checked index");
    };
    assert_eq!(
        index.outcome,
        IndexOutcome::Checked(IndexWireClaims {
            head_matches: true,
            root_matches: true,
            type_runs_match: true,
            graph_directory_matches: None,
            pack_members_match: Some(true),
        })
    );
}

/// The segment integrity and the frame results of the first segment of an encoded read result.
fn segment_outcome(encoded: &[u8]) -> (ciborium::Value, ciborium::Value) {
    let result: ciborium::Value = ciborium::from_reader(encoded).expect("deterministic CBOR");
    let item = |value: &ciborium::Value, at: usize| value.as_array().expect("an array")[at].clone();
    let segment = item(&item(&item(&result, 6), 1), 0);
    (item(&segment, 8), item(&segment, 16))
}

/// The corpus cases, as part, entry and label, in which the content record or the fold decides
/// whether a depth refusal stands.
const CONTENT_PRECEDENCE_CASES: &[(&str, &str, &str)] = &[
    ("P8", "p8-nesting-depth", "payload-1025-after-id-base"),
    (
        "P8",
        "p8-nesting-depth",
        "payload-1025-after-newer-content-value",
    ),
    (
        "P1",
        "nesting-precedence-shallow-v4-id-base-typed-failure",
        "reader-3",
    ),
    (
        "P1",
        "nesting-precedence-shallow-v4-newer-content-order-unsupported-critical",
        "reader-3",
    ),
    (
        "P1",
        "nesting-precedence-shallow-broken-link-typed-failure-depth-refusal",
        "reader-3",
    ),
    (
        "P1",
        "nesting-precedence-shallow-broken-link-content-value-depth-refusal",
        "reader-3",
    ),
    (
        "P1",
        "nesting-precedence-shallow-stopped-fold-typed-failure-depth-refusal",
        "reader-3",
    ),
    (
        "P1",
        "nesting-precedence-shallow-malformed-envelope-depth-refusal",
        "reader-3",
    ),
    ("P1", "nesting-payload", "snapshot-1025-refused"),
    (
        "P1",
        "nesting-precedence-shallow-v4-unknown-cipher-typed-failure",
        "reader-3",
    ),
    (
        "P1",
        "nesting-precedence-shallow-v4-unknown-suite-typed-failure",
        "reader-3",
    ),
    ("P1", "nesting-precedence-damaged-payload", "reader-3"),
    ("P1", "nesting-precedence-trailing-chain", "reader-3"),
    (
        "P1",
        "nesting-precedence-shallow-v4-newer-payload-value-depth-refusal",
        "reader-3",
    ),
    (
        "P1",
        "nesting-precedence-shallow-v2-later-type-depth-refusal",
        "reader-3",
    ),
];

/// P1 6.3a, "Shallow findings": a rule on the values of the content record, and a value of a
/// newer registry version there, stand before a depth refusal, for a clear frame and for a sealed
/// one. The refusal stands where no rule of a part is judged: a broken link, and a frame after the
/// fold of its segment stopped.
#[test]
fn the_depth_refusal_yields_to_the_content_record_only_where_content_is_judged() {
    for &(part, entry, label) in CONTENT_PRECEDENCE_CASES {
        let document: serde_json::Value =
            serde_json::from_slice(&vector_in(part, &format!("{entry}.json"))).expect("JSON");
        let case = document["cases"]
            .as_array()
            .expect("cases")
            .iter()
            .find(|case| case["label"] == label)
            .expect("the case");
        let data = vector_in(part, case["input_file"].as_str().expect("input file"));
        let bytes = |value: &serde_json::Value| -> Vec<u8> {
            let digits = value.as_str().expect("hex").as_bytes();
            digits
                .chunks(2)
                .map(|pair| {
                    let pair = std::str::from_utf8(pair).expect("ASCII");
                    u8::from_str_radix(pair, 16).expect("a hex byte")
                })
                .collect()
        };
        let segment_keys: Vec<SegmentKey> = case["read"]["sealing_input"]["segment_keys"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|key| SegmentKey {
                key_id: bytes(&key["key_id"]).try_into().expect("32 bytes"),
                segment_key: bytes(&key["segment_key"]).try_into().expect("32 bytes"),
            })
            .collect();
        let inputs = KeyInputs {
            sealing: SealingInput {
                segment_keys: &segment_keys,
                recipient_keys: &[],
            },
            ..KeyInputs::default()
        };
        let capacity = ReadCapacity {
            registry_version: 3,
            ..ReadCapacity::default()
        };
        let read = read_wire_with_inputs(&data, capacity, &inputs, u64::MAX, None)
            .expect("a completed read");
        let claim = Claim {
            readers: 2,
            registry_version: 3,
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
        let stored = bytes(&case["read_result"]);
        assert_eq!(
            segment_outcome(&encoded),
            segment_outcome(&stored),
            "{entry} {label}"
        );
    }
}

/// One frame of a crafted segment, its fields in hexadecimal.
struct Crafted<'a> {
    /// The frame type with its two flags.
    kind: &'a str,
    content: &'a str,
    payload: String,
    /// The target of a `stored_reference`, which stores no bytes of its own.
    target: Option<u8>,
    signatures: &'a str,
}

/// A header of `version` and the frames, each linked to the one before it.
fn crafted_segment(version: u8, frames: &[Crafted<'_>]) -> Vec<u8> {
    fn unhex(text: &str) -> Vec<u8> {
        text.as_bytes()
            .chunks(2)
            .map(|pair| {
                let pair = std::str::from_utf8(pair).expect("ASCII");
                u8::from_str_radix(pair, 16).expect("a hex byte")
            })
            .collect()
    }
    fn head(major: u8, argument: usize) -> Vec<u8> {
        let major = major << 5;
        match u16::try_from(argument).expect("a short item") {
            small @ 0..=23 => vec![major | u8::try_from(small).expect("small")],
            byte @ 24..=255 => vec![major | 0x18, u8::try_from(byte).expect("a byte")],
            wide => [vec![major | 0x19], wide.to_be_bytes().to_vec()].concat(),
        }
    }
    let mut data = unhex(&format!("870102{version:02x}01810181018101"));
    let mut head_digest = blake3::derive_key("gts2 header", &data);
    for frame in frames {
        let payload = unhex(&frame.payload);
        let mut identity = [unhex(frame.kind), unhex(frame.content)].concat();
        identity.extend(head(0, payload.len()));
        identity.extend(unhex("5820"));
        identity.extend(blake3::derive_key("gts2 payload", &payload));
        let preimage = [unhex("875820"), head_digest.to_vec(), identity.clone()].concat();
        head_digest = blake3::derive_key("gts2 frame", &preimage);
        data.extend(unhex("8b02"));
        data.extend(identity);
        if let Some(target) = frame.target {
            data.extend([0x82, 0x03, target, 0x40]);
        } else {
            data.extend([0x81, 0x01]);
            data.extend(head(2, payload.len()));
            data.extend(payload);
        }
        data.extend(unhex("5820"));
        data.extend(head_digest);
        data.extend(unhex(frame.signatures));
    }
    data
}

/// The code and reason of each finding, and the payload state, of each frame of the first segment.
fn crafted_outcomes(data: &[u8]) -> Vec<(Vec<(u64, u64)>, u64)> {
    crafted_outcomes_by(data, ReadAccess::Whole)
}

/// `crafted_outcomes` of a read with the access `access`.
fn crafted_outcomes_by(data: &[u8], access: ReadAccess) -> Vec<(Vec<(u64, u64)>, u64)> {
    let capacity = ReadCapacity {
        registry_version: 3,
        access,
        ..ReadCapacity::default()
    };
    let inputs = KeyInputs::default();
    let read =
        read_wire_with_inputs(data, capacity, &inputs, u64::MAX, None).expect("a completed read");
    let claim = Claim {
        readers: 2,
        registry_version: 3,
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
    let number = |value: &ciborium::Value| {
        u64::try_from(value.as_integer().expect("an integer")).expect("unsigned")
    };
    let items = |value: &ciborium::Value| value.as_array().expect("an array").clone();
    items(&segment_outcome(&encoded).1)
        .iter()
        .map(|frame| {
            let frame = items(frame);
            let findings = items(frame.last().expect("findings"))
                .iter()
                .map(|finding| {
                    let finding = items(finding);
                    let reason = items(&finding[1]).get(1).map_or(0, number);
                    (number(&finding[0]), reason)
                })
                // The frames stand past the last commit, which each of them reports.
                .filter(|&(code, _)| code != 17)
                .collect();
            (findings, number(&items(&frame[5])[0]))
        })
        .collect()
}

/// P7 3.7: one judgement serves both accesses, in one order and with one dictionary.
#[test]
fn a_forward_read_judges_a_frame_as_the_whole_read_does() {
    let digest = format!("5820{}", "00".repeat(32));
    let recipe = format!("84{digest}05820900 01").replace(' ', "");
    let terms = format!("8281840181008105 45{}80", "75726e3a61").replace(' ', "");
    let frame = |kind, content, payload: &str| Crafted {
        kind,
        content,
        payload: payload.to_owned(),
        target: None,
        signatures: "80",
    };
    let cases = [
        // The content record of a summary is judged before its payload.
        (3, vec![frame("16f4f4", "820901", "00")], vec![vec![(7, 6)]]),
        // A terms frame that the fold leaves out keeps its ids for the frame after it.
        (
            3,
            vec![
                frame("01f5f4", "8400818201010101", "82818080"),
                frame("01f5f4", "8401818201010101", &terms),
            ],
            vec![vec![(7, 5)], vec![]],
        ),
        // An option tag of a newer registry version makes a frame of unknown type.
        (4, vec![frame("0af5f4", &recipe, "80")], vec![vec![(6, 0)]]),
    ];
    for (version, frames, expected) in cases {
        let data = crafted_segment(version, &frames);
        for access in [ReadAccess::Whole, ReadAccess::Forward] {
            let found: Vec<_> = crafted_outcomes_by(&data, access)
                .into_iter()
                .map(|(findings, _)| findings)
                .collect();
            assert_eq!(found, expected, "{access:?}, version {version}");
        }
    }
}

/// P3 1.4 step 1, P1 6.3a "Shallow findings" and P1-40c, on frames that no corpus case holds.
#[test]
fn a_depth_refusal_keeps_its_place_beside_the_other_rules_of_a_frame() {
    const VERIFIED: u64 = 1;
    const UNCHECKED: u64 = 3;
    let chain = format!("{}00", "81".repeat(1023));
    let shallow_rows = format!("848180{chain}8080");
    let deep_rows = format!("848182 8103{chain}8080").replace(' ', "");
    // One binding whose leaf is a triple nested 510 deep in its object.
    let zeros = format!("5820{}", "00".repeat(32));
    let bindings = format!(
        "8182{}820282{zeros}41628202{zeros}",
        "820383820100820100".repeat(510)
    );
    let digest = format!("5820{}", "00".repeat(32));
    let recipe = format!("84{digest}0582030001");
    let frame = |kind, content, payload: &str| Crafted {
        kind,
        content,
        payload: payload.to_owned(),
        target: None,
        signatures: "80",
    };
    let quads = "02f5f4";
    let stop = frame(quads, "820901", "8481828101018182020181018101");

    // The id base of a terms record is judged before its payload, deep or not.
    for payload in [format!("828180{chain}"), "82818080".to_owned()] {
        let data = crafted_segment(3, &[frame("01f5f4", "8407818201010101", &payload)]);
        assert_eq!(crafted_outcomes(&data), [(vec![(7, 9)], VERIFIED)]);
    }
    // A field rule leaves no content judged: its finding stands beside the refusal.
    let not_critical = frame("02f4f4", "820101", &deep_rows);
    assert_eq!(
        crafted_outcomes(&crafted_segment(4, &[not_critical])),
        [(vec![(7, 10), (20, 100)], UNCHECKED)]
    );
    let signed = Crafted {
        signatures: "8180",
        ..frame(quads, "820101", &shallow_rows)
    };
    let after_stop = crafted_outcomes(&crafted_segment(4, &[stop, signed]));
    assert_eq!(after_stop[1], (vec![(7, 5), (20, 100)], UNCHECKED));
    // A reference to a refused target inherits the state and adds no finding.
    let reference = Crafted {
        target: Some(0),
        ..frame("06f5f4", "8101", &bindings)
    };
    let data = crafted_segment(3, &[frame("06f5f4", "8101", &bindings), reference]);
    assert_eq!(
        crafted_outcomes(&data),
        [(vec![(20, 100)], UNCHECKED), (vec![], UNCHECKED)]
    );
    // A rule on the values of a recipe record stands before the depth.
    let data = crafted_segment(3, &[frame("0af5f4", &recipe, &format!("81{chain}"))]);
    assert_eq!(crafted_outcomes(&data), [(vec![(7, 7)], VERIFIED)]);
}

/// P1 6.3a "Shallow findings": the values of a content record and the items of a payload before a
/// too-deep one are judged, and the refusal of an index in a sealed segment (P8-28) stands before
/// the depth refusal.
#[test]
fn a_rule_decided_before_the_too_deep_item_stands_before_the_refusal() {
    const VERIFIED: u64 = 1;
    let chain = format!("{}00", "81".repeat(1023));
    let zeros = "00".repeat(32);
    let frame = |kind, content, payload: String| Crafted {
        kind,
        content,
        payload,
        target: None,
        signatures: "80",
    };
    let outcome = |version, frame| crafted_outcomes(&crafted_segment(version, &[frame]));

    // A snapshot body is walked as one closed item: the empty map stands before the chain.
    let snapshot = frame("13f4f4", "80", format!("820182a0{chain}"));
    assert_eq!(outcome(3, snapshot), [(vec![(7, 4)], VERIFIED)]);

    // A revision and a scheme above the supported one are values of the content record.
    let name = format!("86008101820158 20{zeros}010901").replace(' ', "");
    for (kind, content, newest) in [
        ("1818f4f4", "8102", (7, 6)),
        ("1819f4f4", name.as_str(), (7, 7)),
    ] {
        let deep = format!("81{chain}");
        assert_eq!(
            outcome(3, frame(kind, content, deep.clone())),
            [(vec![newest], VERIFIED)]
        );
        assert_eq!(
            outcome(4, frame(kind, content, deep)),
            [(vec![(5, 2)], VERIFIED)]
        );
    }

    // The descriptor of an executable is walked up to the chain: the arity of its record and the
    // empty map stand before it.
    for (payload, reason) in [(format!("81{chain}"), 5), (format!("8f{chain}"), 4)] {
        assert_eq!(
            outcome(3, frame("1818f4f4", "8101", payload)),
            [(vec![(7, reason)], VERIFIED)]
        );
    }

    // The flags of a keys frame are a field rule, so its refusal stands beside the finding.
    let flagged = frame("11f5f4", "820100", format!("81{chain}"));
    assert_eq!(outcome(3, flagged), [(vec![(7, 10), (20, 100)], 3)]);

    // An index of a sealed segment, whose type run of a later version leaves nothing decided.
    let keys = frame(
        "11f5f4",
        "820100",
        format!("8281835820{}01408 0", "11".repeat(32)).replace(' ', ""),
    );
    let content = format!("82015820{zeros}");
    let index = frame("0ff4f4", &content, format!("8681821863{chain}80808080"));
    let read = crafted_outcomes(&crafted_segment(4, &[keys, index]));
    assert_eq!(read[1], (vec![(7, 10)], VERIFIED));
}
