// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Closing-item claims and committed prefixes (P1 §§2.5–2.6, P5 §§1–2).

use super::{
    frame::{is_closing_index, COMMIT},
    index::{index_bytes, IndexCheck, IndexPrefix},
    publication,
    range::{decode_claim, Digest, Range, RangeFull},
    reader::{ItemKind, LinkState, Opener, WireFrame, WireItem},
    Decoder, HeaderError, MalformedReason,
};

/// A closing item disagrees with the grammar, placement, or observed sequence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClosingFinding {
    /// The header of the frame at a closing position is malformed.
    Malformed {
        /// The position of the malformed frame.
        position: usize,
        /// The malformation of the header.
        error: HeaderError,
    },
    /// The index offsets recorded at a position do not hold.
    IndexOffsets {
        /// The position of the index frame.
        position: usize,
    },
    /// The index locator recorded at a position does not hold.
    IndexLocator {
        /// The position of the index frame.
        position: usize,
    },
    /// The publication close that a snapshot locator claims is contradicted (P1 2.6a).
    SnapshotLocator {
        /// The position of the snapshot locator.
        position: usize,
    },
}

fn offsets(
    data: &[u8],
    item: WireItem,
    mut visit: impl FnMut(u64, u64),
) -> Result<u64, HeaderError> {
    let mut cursor = Decoder::new(&data[..item.end], item.offset);
    cursor.record(2)?;
    cursor.uint()?;
    let count = cursor.head(4)?;
    for ordinal in 0..count {
        visit(ordinal, cursor.uint()?);
    }
    Ok(count)
}

/// The distance of a `locator` or a `snapshot_locator`, whose records are alike (P1 2.6 and 2.6a).
#[expect(
    clippy::map_err_ignore,
    reason = "the conversion error carries no detail, so the typed error replaces it"
)]
fn locator(data: &[u8], item: WireItem) -> Result<u64, HeaderError> {
    let mut cursor = Decoder::new(&data[..item.end], item.offset);
    cursor.record(2)?;
    cursor.uint()?;
    if data.get(cursor.offset) != Some(&0x1b) {
        let error = cursor.error(MalformedReason::NotDeterministic);
        cursor.uint()?;
        return Err(error);
    }
    // The locator is the exception to the shortest-head rule.
    cursor.take(1)?;
    let distance = cursor
        .take(8)?
        .try_into()
        .map_err(|_| cursor.error(MalformedReason::WrongLength))?;
    Ok(u64::from_be_bytes(distance))
}

pub(super) fn check_closing_grammar(data: &[u8], item: WireItem) -> Result<(), HeaderError> {
    if item.kind == ItemKind::Offsets {
        offsets(data, item, |_, _| {}).map(|_| ())
    } else {
        locator(data, item).map(|_| ())
    }
}

pub(super) fn check_closing(
    data: &[u8],
    items: &[WireItem],
    frames: &[WireFrame<'_>],
    opener: &Opener<'_>,
    known: u64,
) -> Vec<ClosingFinding> {
    let mut findings = Vec::new();
    let mut offsets_seen = false;
    let mut locator_seen = false;
    let mut snapshot_seen = false;
    let last_index = items
        .last()
        .filter(|item| item.kind == ItemKind::Locator)
        .and_then(|_| {
            frames
                .iter()
                .rfind(|frame| is_closing_index(frame.frame_type, known))
        })
        .and_then(|frame| items.get(frame.position))
        .map(|item| item.offset as u64);
    for (position, &item) in items.iter().enumerate() {
        let rest = &items[position + 1..];
        let misplaced = match item.kind {
            ItemKind::Offsets => {
                let place_holds =
                    rest.is_empty() || matches!(rest, [next] if next.kind == ItemKind::Locator);
                let misplaced = offsets_seen || locator_seen || snapshot_seen || !place_holds;
                offsets_seen = true;
                misplaced
            }
            ItemKind::Locator => {
                let misplaced = locator_seen || snapshot_seen || !rest.is_empty();
                locator_seen = true;
                misplaced
            }
            ItemKind::SnapshotLocator => {
                let earlier = offsets_seen || locator_seen || snapshot_seen;
                snapshot_seen = true;
                position != 3 || !rest.is_empty() || earlier
            }
            _ => continue,
        };
        if misplaced {
            findings.push(ClosingFinding::Malformed {
                position,
                error: HeaderError {
                    reason: MalformedReason::UnorderedOrRepeated,
                    offset: item.offset,
                },
            });
            continue;
        }
        let (check, mismatch) = if item.kind == ItemKind::SnapshotLocator {
            (
                locator(data, item).map(|distance| {
                    !publication::contradicted(data, items, frames, opener, distance)
                }),
                ClosingFinding::SnapshotLocator { position },
            )
        } else if item.kind == ItemKind::Offsets {
            let mut holds = true;
            let count = offsets(data, item, |ordinal, length| {
                holds &= usize::try_from(ordinal)
                    .ok()
                    .and_then(|ordinal| items[..position].get(ordinal))
                    .is_some_and(|covered| (covered.end - covered.offset) as u64 == length);
            });
            (
                count.map(|count| holds && count == position as u64),
                ClosingFinding::IndexOffsets { position },
            )
        } else {
            let check = locator(data, item).map(|distance| {
                distance != 0
                    && (item.offset as u64)
                        .checked_sub(distance)
                        .is_some_and(|candidate| Some(candidate) == last_index)
            });
            (check, ClosingFinding::IndexLocator { position })
        };
        match check {
            Ok(true) => {}
            Ok(false) => findings.push(mismatch),
            Err(error) => findings.push(ClosingFinding::Malformed { position, error }),
        }
    }
    findings
}

/// The claims a commit makes about its observed prefix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CommitCheck {
    /// The position of the commit frame that was checked.
    pub position: usize,
    /// Number of preceding ordinary frames with effective identifiers.
    pub ordinary_position: u64,
    /// Whether the commit's frame count matches the frames it covers.
    pub count_matches: bool,
    /// Whether the commit's root matches the frames it covers.
    pub root_matches: bool,
    /// Whether every claim of the commit holds.
    pub valid: bool,
}

/// Ordinary frames after the last valid commit, excluding index frames and, from registry
/// version 3, structural index frames.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UncommittedTail {
    /// The position where the uncommitted tail begins.
    pub position: usize,
    /// The number of frames in the uncommitted tail.
    pub count: u64,
}

/// The commit checks of a segment and the frames they leave uncommitted.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CommitReport {
    /// The checks of each commit, in file order.
    pub checks: Vec<CommitCheck>,
    /// The position of the last commit that holds, if any.
    pub last_valid_position: Option<usize>,
    /// The number of frames covered by a commit that holds.
    pub committed_frames: u64,
    /// The frames after the last commit that holds, if any.
    pub uncommitted_tail: Option<UncommittedTail>,
}

/// Failure to construct the range of an already decoded segment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommitReadError {
    /// The content of a commit frame is malformed.
    Content {
        /// The position of the malformed commit frame.
        position: usize,
        /// The malformation of the commit content.
        error: HeaderError,
    },
    /// The segment has too many frames to commit.
    RangeFull,
}

fn commit_content<'a>(frame: &WireFrame<'a>, stored_limit: u64) -> Option<&'a [u8]> {
    let frame = frame.envelope.as_ref().ok()?;
    (frame.frame_type == COMMIT && frame.content.len() as u64 <= stored_limit)
        .then_some(frame.content)
}

/// Check the commits and index frames of a segment declared at `registry` and read at the
/// registry version `reader` that the reader implements, which holds the lower of the two for it.
pub(super) fn check_prefixes(
    opener: &Digest,
    frames: &[WireFrame<'_>],
    stored_limit: u64,
    registry: u64,
    reader: u64,
) -> Result<(CommitReport, Vec<IndexCheck>), CommitReadError> {
    let known = registry.min(reader);
    let mut report = CommitReport::default();
    let mut indexes = Vec::new();
    let last_commit = frames
        .iter()
        .rposition(|frame| commit_content(frame, stored_limit).is_some());
    let last_index = frames
        .iter()
        .rposition(|frame| index_bytes(frame, known).is_some());
    // The same range covers both kinds of claim. Frames after them need no leaf.
    let last_claim = last_commit.max(last_index);
    let mut prefix = last_index.map(|_| IndexPrefix::new(registry, reader, *opener));
    let mut range = Range::new(opener);
    for (index, frame) in frames.iter().enumerate() {
        let position = frame.position;
        if let Some(content) = commit_content(frame, stored_limit) {
            let (count, root) = decode_claim(content)
                .map_err(|error| CommitReadError::Content { position, error })?;
            let ordinary_position = range.ordinary_count();
            let count_matches = count == ordinary_position;
            let root_matches = *root == range.root();
            let valid = count_matches && root_matches && frame.link.state != LinkState::Broken;
            report.checks.push(CommitCheck {
                position,
                ordinary_position,
                count_matches,
                root_matches,
                valid,
            });
            if valid {
                report.last_valid_position = Some(position);
                report.committed_frames = ordinary_position + 1;
                report.uncommitted_tail = None;
            }
        }
        if let Some(prefix) = &mut prefix {
            if let Some(index) = index_bytes(frame, known) {
                let check = prefix
                    .check(position, &index, &range)
                    .map_err(|error| CommitReadError::Content { position, error })?;
                indexes.extend(check);
            }
            if last_index.is_some_and(|last| index < last) {
                prefix.observe(frame);
            }
        }
        if let Some(identifier) = frame.link.effective_identifier {
            if last_claim.is_some_and(|last| index < last) {
                range
                    .append(&identifier)
                    .map_err(|RangeFull| CommitReadError::RangeFull)?;
            }
            if !is_closing_index(frame.frame_type, known)
                && report.last_valid_position != Some(position)
            {
                report
                    .uncommitted_tail
                    .get_or_insert(UncommittedTail { position, count: 0 })
                    .count += 1;
            }
        }
    }
    Ok((report, indexes))
}
