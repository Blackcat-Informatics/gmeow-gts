// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! P5 section 4.3 findings for checked closing indexes and the P7 fold state of each index.

use super::{
    count, forward::Context, positioned_finding, Claim, FoldOutcome, FoldState, ReadAccess,
    ResultError, SealedFinding, WireFrame, WireItem, WireSegment, Writer, MALFORMED_VALUE,
    OPAQUE_MALFORMED, OPAQUE_UNKNOWN_FRAME_TYPE,
};
use crate::v2::{
    frame::{INDEX, STRUCTURAL_INDEX, STRUCTURAL_REGISTRY_VERSION},
    index::{IndexOutcome, IndexWireClaims},
    index_claims::CoveredClaims,
    reader::{ClosingFinding, ItemKind, PayloadState},
    sealing::{malformed_code, KEYS, SEALED},
    Decoder, Header, HeaderError, MalformedReason, SEALED_REGISTRY,
};
use crate::wire;

const CLAIM_FAILED: u64 = 18;
const INDEX_HEAD: u64 = 17;
const INDEX_ROOT: u64 = 18;
const INDEX_OFFSETS: u64 = 19;
const INDEX_DIGEST: u64 = 20;
const INDEX_MEMBERS: u64 = 21;
const INDEX_DIRECTORY: u64 = 22;
const INDEX_LOCATOR: u64 = 23;
/// The reason `snapshot_locator` of `index_claim_failed` (P2 9b).
const SNAPSHOT_LOCATOR: u64 = 99;
/// The reasons `unknown_frame_type` and `unknown_item_kind` of `unknown_enumeration_value`, and the
/// subject kinds of a frame type and an item kind (P2, the reason table and the subjects).
const UNKNOWN_FRAME_TYPE: u64 = 2;
const UNKNOWN_ITEM_KIND: u64 = 84;
const FRAME_TYPE_SUBJECT: u64 = 2;
const ITEM_KIND_SUBJECT: u64 = 5;

/// The tag of the encoding of a `record` line (L1, typed lines).
const RECORD_LINE_TAG: u8 = 0x44;

/// An ordinary index in a whole read compares its last two fold-dependent claims against the
/// segment's own labelling. A term node has one nested-term record and a one-element source
/// identifier (P3 6.4). Neither enters the counts in P5 4.1: the lines are the RDF lines of the
/// fold and the records its other record lines. Its projection refuses rows that it cannot
/// resolve.
fn compare_fold(
    segment: &WireSegment<'_>,
    index: &WireFrame<'_>,
    context: &Context,
) -> Result<(bool, bool), ResultError> {
    let Some(FoldOutcome::Labelled(labelled)) = &segment.fold else {
        return Ok((true, true));
    };
    let mut claims = CoveredClaims::default();
    for frame in &segment.frames {
        if frame.position == index.position {
            break;
        }
        if frame.frame_type == Some(2) {
            let (Ok(envelope), PayloadState::Verified(bytes)) =
                (&frame.envelope, &frame.payload.state)
            else {
                return Err(ResultError::Unsupported(
                    "index statistics over unreadable rows",
                ));
            };
            claims.add(2, envelope.content, bytes).map_err(|_error| {
                ResultError::Unsupported("index statistics over malformed rows")
            })?;
        }
    }
    let nested = count(
        labelled
            .nodes
            .keys()
            .filter(|key| key.first() == Some(&0x81))
            .count(),
    )?;
    // A record line of L1 is encoded with the tag `0x44`; every other line is an RDF line.
    let record_lines = count(
        labelled
            .encodings
            .iter()
            .filter(|encoding| encoding.first() == Some(&RECORD_LINE_TAG))
            .count(),
    )?;
    let lines = count(labelled.encodings.len())? - record_lines;
    let records = record_lines
        .checked_sub(nested)
        .ok_or(ResultError::Unsupported("a nested term without a record"))?;
    // The rows that the fold accepts decide `per_predicate`, not the rows as written (P5 4.1).
    claims.predicates.clone_from(&context.accepted);
    let statistics = claims.statistics(lines, records, count(labelled.nodes.len())? - nested);
    let PayloadState::Verified(bytes) = &index.payload.state else {
        return Err(ResultError::Unsupported("an unverified index"));
    };
    let (stated, digest) = fold_fields(bytes)
        .map_err(|_error| ResultError::Unsupported("an index with unreadable fold claims"))?;
    // A fold with a held item has no content digest, and the claim agrees when it is absent.
    let digest_agrees = if context.held {
        digest.is_none()
    } else {
        digest == Some(&labelled.digest)
    };
    Ok((wire::encode(&statistics) == stated, digest_agrees))
}

/// Read the statistics and digest of an already grammar-checked ordinary index.
fn fold_fields(bytes: &[u8]) -> Result<(&[u8], Option<&[u8; 32]>), HeaderError> {
    let mut cursor = Decoder::new(bytes, 0);
    cursor.record(6)?;
    cursor.closed_item()?;
    cursor.closed_item()?;
    let start = cursor.offset;
    cursor.closed_item()?;
    let statistics = &bytes[start..cursor.offset];
    cursor.fixed::<32>()?;
    Ok((statistics, cursor.option(Decoder::fixed::<32>)?))
}

/// R19 reports each reason once, even when several fields disagree. Forward access checks
/// the head and root only (P7 3.7).
fn reasons(
    segment: &WireSegment<'_>,
    frame: &WireFrame<'_>,
    claims: IndexWireClaims,
    whole_prefix: bool,
    access: ReadAccess,
    context: &Context,
) -> Result<Vec<u64>, ResultError> {
    let mut failed = Vec::new();
    if !claims.head_matches {
        failed.push(INDEX_HEAD);
    }
    if !claims.root_matches {
        failed.push(INDEX_ROOT);
    }
    if access == ReadAccess::Whole {
        let mut directory = claims.type_runs_match && claims.graph_directory_matches != Some(false);
        if frame.frame_type == Some(INDEX)
            && whole_prefix
            && segment
                .frames
                .iter()
                .rfind(|last| !last.transparent)
                .is_some_and(|last| last.position == frame.position)
        {
            let (statistics, digest) = compare_fold(segment, frame, context)?;
            directory &= statistics;
            if !digest {
                failed.push(INDEX_DIGEST);
            }
        }
        if claims.pack_members_match == Some(false) {
            failed.push(INDEX_MEMBERS);
        }
        if !directory {
            failed.push(INDEX_DIRECTORY);
        }
    }
    Ok(failed)
}

/// A closing item carries its claim failure at the segment, in item order (P7 R4), as does an item
/// that is not a frame: `malformed_value` when it is malformed, and `unknown_enumeration_value`
/// with `unknown_item_kind` when its kind is newer than the reader's registry (P1 2.2, step 4).
pub(super) fn closing(
    segment: &WireSegment<'_>,
    found: &mut Vec<Vec<u8>>,
) -> Result<(), ResultError> {
    let mut positioned = Vec::new();
    for (position, item) in segment.items.iter().enumerate().skip(1) {
        match item.kind {
            ItemKind::Malformed(reason) => {
                let finding =
                    SealedFinding::at_item(position, MALFORMED_VALUE, malformed_code(reason));
                positioned.push((position, positioned_finding(&finding, item)?));
            }
            ItemKind::Unknown(kind) => positioned.push((
                position,
                unknown_enumeration(position, UNKNOWN_ITEM_KIND, ITEM_KIND_SUBJECT, kind)?,
            )),
            _ => {}
        }
    }
    for finding in &segment.closing_findings {
        let (position, record) = match *finding {
            ClosingFinding::IndexOffsets { position } => (
                position,
                SealedFinding::with_reason(position, CLAIM_FAILED, INDEX_OFFSETS),
            ),
            ClosingFinding::IndexLocator { position } => (
                position,
                SealedFinding::with_reason(position, CLAIM_FAILED, INDEX_LOCATOR),
            ),
            // The step R13 gives this one ([`content`]).
            ClosingFinding::SnapshotLocator { .. } => continue,
            ClosingFinding::Malformed { position, error } => (
                position,
                SealedFinding::at_item(position, MALFORMED_VALUE, malformed_code(error.reason)),
            ),
        };
        let item = segment
            .items
            .get(position)
            .ok_or(ResultError::Unsupported("a missing closing item"))?;
        positioned.push((position, positioned_finding(&record, item)?));
    }
    positioned.sort();
    found.extend(positioned.into_iter().map(|(_, record)| record));
    Ok(())
}

/// Whether the segment holds a `keys` or a `sealed` frame, which forbids its closing indexes
/// (P8-28). The type of a frame is its element 1 alone, so the reader's registry version decides
/// whether it knows the type, whatever version the segment states. Adds the findings of the segment from the steps CONTENT and COMMITS
/// (P7 R11 and R13): a canonical claim beside such a frame, and a snapshot locator that disagrees
/// with the close.
pub(super) fn content(
    segment: &WireSegment<'_>,
    header: &Header<'_>,
    claim: &Claim,
    context: &mut Context,
    found: &mut Vec<Vec<u8>>,
) -> Result<bool, ResultError> {
    let sealed = claim.registry_version >= SEALED_REGISTRY
        && segment
            .frames
            .iter()
            .any(|frame| matches!(frame.frame_type, Some(KEYS | SEALED)));
    if let (true, Some(_), Some(item)) = (sealed, header.canonical, segment.items.first()) {
        context.integrity = 3;
        let reason = malformed_code(MalformedReason::ForbiddenCombination);
        let finding = SealedFinding::at_item(0, MALFORMED_VALUE, reason);
        found.push(positioned_finding(&finding, item)?);
    }
    for finding in &segment.closing_findings {
        if let ClosingFinding::SnapshotLocator { position } = *finding {
            let item = segment
                .items
                .get(position)
                .ok_or(ResultError::Unsupported("a missing closing item"))?;
            let finding = SealedFinding::with_reason(position, CLAIM_FAILED, SNAPSHOT_LOCATOR);
            found.push(positioned_finding(&finding, item)?);
        }
    }
    Ok(sealed)
}

/// The finding `unknown_enumeration_value` at `position` with `reason`, whose subject is the
/// unknown `value` of the enumeration that the subject kind `subject` names (P2-46):
/// `[2, frame_type]` or `[5, item_kind]`. A reader of an earlier
/// registry meets a later noncritical frame type or a later item kind at R4; the subject of a frame
/// type is the type itself, including when the frame closes a newer segment.
fn unknown_enumeration(
    position: usize,
    reason: u64,
    subject: u64,
    value: u64,
) -> Result<Vec<u8>, ResultError> {
    let mut writer = Writer::default();
    writer.array(7)?;
    writer.uint(5); // unknown_enumeration_value
    writer.option_uint(Some(reason));
    writer.present();
    writer.array(2)?;
    writer.uint(subject);
    writer.uint(value);
    writer.option_uint(Some(count(position)?));
    for _ in 0..3 {
        writer.absent();
    }
    Ok(writer.0)
}

pub(super) fn judge(
    segment: &WireSegment<'_>,
    frame: &WireFrame<'_>,
    item: &WireItem,
    place: super::Place<'_>,
    found: &mut Vec<(u8, Vec<u8>)>,
    context: &Context,
) -> Result<FoldState, ResultError> {
    let position = frame.position;
    if frame.frame_type == Some(STRUCTURAL_INDEX) && place.registry < STRUCTURAL_REGISTRY_VERSION {
        found.push((
            4,
            unknown_enumeration(
                position,
                UNKNOWN_FRAME_TYPE,
                FRAME_TYPE_SUBJECT,
                STRUCTURAL_INDEX,
            )?,
        ));
        return Ok(FoldState::Opaque(3));
    }
    let check = segment
        .indexes
        .binary_search_by_key(&position, |index| index.position)
        .map_err(|_error| ResultError::Unsupported("a closing index without a check"))?;
    match segment.indexes[check].outcome {
        IndexOutcome::Checked(claims) => {
            for reason in reasons(
                segment,
                frame,
                claims,
                place.whole_prefix,
                place.access,
                context,
            )? {
                let finding = SealedFinding::with_reason(position, CLAIM_FAILED, reason);
                found.push((19, positioned_finding(&finding, item)?));
            }
            Ok(FoldState::NotContent)
        }
        IndexOutcome::MalformedPayload(error) => {
            let finding =
                SealedFinding::at_item(position, MALFORMED_VALUE, malformed_code(error.reason));
            found.push((11, positioned_finding(&finding, item)?));
            Ok(FoldState::Opaque(OPAQUE_MALFORMED))
        }
        // An index is never critical, so an unknown value of its payload makes it a noncritical
        // frame of unknown type (P1 3.3, P2-62).
        IndexOutcome::UnknownEnumeration { .. } => {
            let kind = frame.frame_type.unwrap_or(INDEX);
            found.push((
                11,
                unknown_enumeration(position, UNKNOWN_FRAME_TYPE, FRAME_TYPE_SUBJECT, kind)?,
            ));
            Ok(FoldState::Opaque(OPAQUE_UNKNOWN_FRAME_TYPE))
        }
    }
}
