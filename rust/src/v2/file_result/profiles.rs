// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The step PROFILE CHECKS of a segment whose readable header declares a profile (P7 `R21` and
//! section 6): the checks of a profile that the claim implements and the access schedules, or the
//! one finding `profile_not_checked`.

mod bundle;
mod container;
mod dist;
mod evidence;
mod files;
mod graph;
mod rollset;

pub(super) use bundle::Outer;

use std::collections::BTreeMap;

use super::{
    count,
    forward::{BlobRebuild, Totals},
    framing, Claim, ReadAccess, ResultError, WireSegment, Writer, PROFILE_NOT_CHECKED,
};
use crate::v2::{
    fold::fold_projection,
    frame::PARITY,
    parity::{Record, SPAN},
    parity_repair::ParityCode,
    rdf::RdfProjection,
    reader::{ItemKind, WireRead},
};

/// The code of the finding `profile_violation` (P2, section 6.1).
const PROFILE_VIOLATION: u64 = 46;
/// The profile `stream` and the number of its checks (PF-stream section 1).
const STREAM: u64 = 3;
const STREAM_CHECKS: u64 = 2;
/// The commit cadence `Ns` of PF-stream section 2.
const COMMIT_CADENCE: u64 = 200;
/// The profiles `dist` and `evidence` (PF-dist and PF-evidence section 1).
const DIST: u64 = 1;
const EVIDENCE: u64 = 2;
/// The profiles `bundle`, `files` and `rollset` (PF-bundle, PF-files and PF-rollset section 1).
const BUNDLE: u64 = 4;
const FILES: u64 = 5;
const ROLLSET: u64 = 7;
/// The profile `container` (PF-container section 1).
const CONTAINER: u64 = 6;

/// What the checks over the fold of the whole file read: the default graph and the bindings of its
/// visible dataset, its blob set, what the read decided about the bytes of each blob and about the
/// graph states of its commits, and the read itself, with what a nested read of PF-bundle takes of
/// it when it is an outer read.
struct Whole<'w> {
    graph: graph::Graph<'w>,
    projection: &'w RdfProjection,
    blobs: &'w BTreeMap<[u8; 32], BlobRebuild>,
    totals: &'w Totals,
    read: &'w WireRead<'w>,
    outer: Option<&'w Outer<'w>>,
}

/// The checks `1` to the claimed number of a profile over the whole file, as each failing check
/// and the count of its finding, in ascending order of check.
type WholeFileChecks = fn(&Whole<'_>, u64) -> Result<Vec<(u64, u64)>, ResultError>;

/// The profiles whose checks judge the fold of the whole file, with the number of checks each
/// defines and the checks themselves.
const WHOLE_FILE: [(u64, u64, WholeFileChecks); 4] = [
    (BUNDLE, bundle::CHECKS, bundle::violations),
    (CONTAINER, container::CHECKS, container::violations),
    (FILES, files::CHECKS, |whole, checks| {
        Ok(files::violations(whole, checks))
    }),
    (ROLLSET, rollset::CHECKS, |whole, checks| {
        Ok(rollset::violations(whole, checks))
    }),
];

/// The findings of the step PROFILE CHECKS for one segment.
#[derive(Debug, Default)]
pub(super) struct Checked {
    /// The findings without a `position`, which stand in the segment's list (P7 1.4, rule 2).
    pub(super) segment: Vec<Vec<u8>>,
    /// The findings with the `position` of a frame, which stand in that frame's list (P7 1.4,
    /// rule 1), each with that position.
    pub(super) frames: Vec<(usize, Vec<u8>)>,
}

/// The finding `profile_not_checked` for the declared profile `profile`: its subject is
/// `[4, profile, absent]` and no other field is present (P2-47).
fn not_checked(profile: u64) -> Result<Vec<u8>, ResultError> {
    let mut writer = Writer::default();
    writer.array(7)?;
    writer.uint(PROFILE_NOT_CHECKED);
    writer.absent();
    writer.present();
    writer.array(3)?;
    writer.uint(4);
    writer.uint(profile);
    writer.absent();
    for _ in 0..4 {
        writer.absent();
    }
    Ok(writer.0)
}

/// The finding `profile_violation` of the check `check` of `profile`: the subject
/// `[4, profile, present(check)]`, the `reason` absent, and the `position` and `count` that the
/// check states (P7 section 6, item 4).
pub(super) fn violation(
    profile: u64,
    check: u64,
    position: Option<usize>,
    found: Option<u64>,
) -> Result<Vec<u8>, ResultError> {
    let mut writer = Writer::default();
    writer.array(7)?;
    writer.uint(PROFILE_VIOLATION);
    writer.absent();
    writer.present();
    writer.array(3)?;
    writer.uint(4);
    writer.uint(profile);
    writer.option_uint(Some(check));
    writer.option_uint(position.map(count).transpose()?);
    writer.absent();
    writer.absent();
    writer.option_uint(found);
    Ok(writer.0)
}

/// What the checks of one segment read of its header and its file.
#[derive(Clone, Copy, Debug)]
pub(super) struct SegmentFile {
    /// The value of the header's `canonical`, when it is `present`.
    pub(super) canonical: Option<u64>,
    /// The number of segments of the file.
    pub(super) segments: usize,
    /// The segment is the first of the file.
    pub(super) first: bool,
    /// The lineage of the segment is checked (P1, CHECKED LINEAGE).
    pub(super) lineage_checked: bool,
}

/// The number of checks of `profile` that a read with the access `access` runs under `claim`, or
/// `None` when it runs none: a profile outside the claim, and under `forward` every profile but
/// `stream` (P7 section 6, items 2 and 3, and P7-31).
fn scheduled(profile: u64, claim: &Claim, access: ReadAccess) -> Option<u64> {
    let checks = claim
        .profiles
        .iter()
        .find_map(|&(held, checks)| (held == profile).then_some(checks))?;
    (access == ReadAccess::Whole || profile == STREAM).then_some(checks)
}

/// The step PROFILE CHECKS of a segment whose readable header declares `profile` (P7 `R21`). A
/// profile that the read does not schedule gives the one finding `profile_not_checked`; a scheduled
/// profile runs its checks `1` to the claimed number.
///
/// # Errors
///
/// Returns [`ResultError::Unsupported`] for a scheduled profile whose checks this encoder does not
/// run, or for a claimed number of checks above those the profile defines.
pub(super) fn segment(
    profile: u64,
    claim: &Claim,
    access: ReadAccess,
    segment: &WireSegment<'_>,
    file: SegmentFile,
) -> Result<Checked, ResultError> {
    let Some(checks) = scheduled(profile, claim, access) else {
        return Ok(Checked {
            segment: vec![not_checked(profile)?],
            frames: Vec::new(),
        });
    };
    let checked = checks_of(profile, checks, segment, file)?;
    // A finding with a `position` stands in the list of its frame (P7 1.4, rule 1).
    if checked.frames.iter().any(|(position, _)| {
        segment
            .frames
            .iter()
            .all(|frame| frame.position != *position)
    }) {
        return Err(ResultError::Unsupported(
            "a profile finding at an item that is not a frame",
        ));
    }
    Ok(checked)
}

/// The violation of check `1` of PF-dist, `dist_not_canonical`, for a claimed segment whose
/// canonical check gives its structure or its labelling level the state `failed` (PF-dist section
/// 5), when its header declares `profile` PF-dist and the read runs that check; `None` otherwise.
/// The check of a segment whose claim is absent runs in [`segment`].
///
/// # Errors
///
/// Returns [`ResultError::OutOfRange`] when a field of the finding does not fit in 64 bits.
pub(super) fn not_canonical(
    profile: Option<u64>,
    claim: &Claim,
    access: ReadAccess,
) -> Result<Option<Vec<u8>>, ResultError> {
    if profile != Some(DIST) || scheduled(DIST, claim, access).is_none_or(|checks| checks < 1) {
        return Ok(None);
    }
    violation(DIST, 1, None, None).map(Some)
}

/// The checks `1` to `checks` of `profile` on `segment` alone.
fn checks_of(
    profile: u64,
    checks: u64,
    segment: &WireSegment<'_>,
    file: SegmentFile,
) -> Result<Checked, ResultError> {
    match profile {
        STREAM if checks <= STREAM_CHECKS => stream(segment, checks),
        DIST if checks <= dist::CHECKS => dist::checks(
            segment,
            file.canonical == Some(crate::v2::CANONICAL_FORM),
            file.segments,
            checks,
        ),
        EVIDENCE if checks <= evidence::CHECKS => {
            evidence::checks(segment, file.first, file.lineage_checked, checks)
        }
        // Check 14 of PF-container runs for each segment that declares the profile; the others
        // run over the whole file in [`whole_file`].
        CONTAINER if checks <= container::CHECKS => Ok(Checked {
            segment: if checks >= container::CANONICAL_CLAIM && file.canonical.is_some() {
                vec![violation(
                    CONTAINER,
                    container::CANONICAL_CLAIM,
                    None,
                    None,
                )?]
            } else {
                Vec::new()
            },
            frames: Vec::new(),
        }),
        STREAM | DIST | EVIDENCE | CONTAINER => Err(ResultError::Unsupported(
            "a claim of more checks than the profile defines",
        )),
        // The checks over the whole file run in [`whole_file`].
        _ if WHOLE_FILE.iter().any(|&(held, ..)| held == profile) => Ok(Checked::default()),
        _ => Err(ResultError::Unsupported(
            "a header that declares a profile whose checks this encoder does not run",
        )),
    }
}

/// The checks over the fold of the whole file of each profile that the read schedules, run once
/// after the closing phase of every segment: their findings, by the ordinal of the segment whose
/// list holds them, the LAST SEGMENT THAT DECLARES THE PROFILE (P7 `R21`; P7 section 6, item 4).
/// Each failing check is one `profile_violation` with its `count`.
///
/// # Errors
///
/// Returns [`ResultError::Unsupported`] for a claim of more checks than the profile defines and
/// for a fold of the file that is not formed, and [`ResultError::Nested`] for a nested read of
/// PF-bundle that ends without a result. `outer` is what a nested read takes of an outer read, and
/// `None` for a nested read, which makes no nested read of its own.
pub(super) fn whole_file(
    read: &WireRead<'_>,
    claim: &Claim,
    access: ReadAccess,
    totals: &Totals,
    untrusted: u64,
    outer: Option<&Outer<'_>>,
) -> Result<BTreeMap<usize, Vec<Vec<u8>>>, ResultError> {
    let mut reported: BTreeMap<usize, Vec<Vec<u8>>> = BTreeMap::new();
    // PF-evidence check 7: the folded `suppress` frames of the file that are not authenticated
    // (PF-evidence section 5), the count that the visibility state also gives (P3 9.4).
    if scheduled(EVIDENCE, claim, access)
        .is_some_and(|checks| checks >= evidence::SUPPRESS_UNAUTHENTICATED)
        && untrusted > 0
    {
        if let Some(reporting) = reporting_segment(read, EVIDENCE) {
            reported.entry(reporting).or_default().push(violation(
                EVIDENCE,
                evidence::SUPPRESS_UNAUTHENTICATED,
                None,
                Some(untrusted),
            )?);
        }
    }
    let mut projection: Option<RdfProjection> = None;
    for (profile, defined, violations) in WHOLE_FILE {
        let Some(checks) = scheduled(profile, claim, access) else {
            continue;
        };
        let Some(reporting) = reporting_segment(read, profile) else {
            continue;
        };
        if checks > defined {
            return Err(ResultError::Unsupported(
                "a claim of more checks than the profile defines",
            ));
        }
        let projection = match projection {
            Some(ref held) => held,
            None => projection.insert(file_fold(read)?),
        };
        let whole = Whole {
            graph: graph::Graph::new(projection),
            projection,
            blobs: &totals.blobs,
            totals,
            read,
            outer,
        };
        let found = violations(&whole, checks)?
            .into_iter()
            .map(|(check, failed)| violation(profile, check, None, Some(failed)))
            .collect::<Result<Vec<_>, _>>()?;
        reported.entry(reporting).or_default().extend(found);
    }
    Ok(reported)
}

/// The fold of the whole file: the folds of every segment whose opener is readable (P7 `R18`).
fn file_fold(read: &WireRead<'_>) -> Result<RdfProjection, ResultError> {
    let readable = read
        .segments
        .iter()
        .enumerate()
        .filter(|(_, segment)| segment.opener.state().1.is_some());
    fold_projection(readable, read.reader_registry, read.formed_bytes_per_read).map_err(|_error| {
        ResultError::Unsupported("a profile check over a fold that is not formed")
    })
}

/// The LAST SEGMENT THAT DECLARES `profile`: the last segment of the file whose header outcome is
/// `readable` and whose header `profile` is `present` with it (P7 `R21`).
fn reporting_segment(read: &WireRead<'_>, profile: u64) -> Option<usize> {
    read.segments.iter().rposition(|segment| {
        segment.opener.state().1.is_some()
            && framing::header(segment).is_some_and(|header| header.profile == Some(profile))
    })
}

/// Each commit interval of `segment` of more than `cadence` frames, as the position of its frame
/// that is `cadence + 1`-th in it and the number of its frames (PF-stream and PF-evidence section
/// 4): a maximal run of consecutive ordinary frames none of which is a valid commit. Transparent
/// frames and frames without an effective identifier neither belong to a run nor end one.
fn commit_intervals(segment: &WireSegment<'_>, cadence: u64) -> Vec<(usize, u64)> {
    let valid: Vec<usize> = segment.commits.as_ref().map_or_else(
        |_error| Vec::new(),
        |commits| {
            commits
                .checks
                .iter()
                .filter(|check| check.valid)
                .map(|check| check.position)
                .collect()
        },
    );
    let mut found = Vec::new();
    let mut run = 0_u64;
    let mut first_over = 0;
    for frame in segment
        .frames
        .iter()
        .filter(|frame| !frame.transparent && frame.link.effective_identifier.is_some())
    {
        if valid.contains(&frame.position) {
            if run > cadence {
                found.push((first_over, run));
            }
            run = 0;
        } else {
            run += 1;
            if run == cadence + 1 {
                first_over = frame.position;
            }
        }
    }
    if run > cadence {
        found.push((first_over, run));
    }
    found
}

/// The checks of PF-stream (section 5) on one segment: `stream_commit_interval` at the
/// `Ns + 1`-th frame of each commit interval of more than `Ns` frames, with the number of its
/// frames, and `stream_parity_missing` at each item that reaches a due span without its parity
/// frame at its place, with the number of such spans (PF-stream-8 and PF-stream-9).
fn stream(segment: &WireSegment<'_>, checks: u64) -> Result<Checked, ResultError> {
    if segment.commits.is_err() {
        return Err(ResultError::Unsupported(
            "a segment whose commits cannot be read",
        ));
    }
    let mut found = Vec::new();
    if checks >= 1 {
        for (position, frames) in commit_intervals(segment, COMMIT_CADENCE) {
            found.push((
                position,
                violation(STREAM, 1, Some(position), Some(frames))?,
            ));
        }
    }
    let last_ordinary = segment
        .frames
        .iter()
        .rev()
        .find(|frame| !frame.transparent)
        .map_or(0, |frame| frame.position);
    if checks >= 2 {
        parity_missing(segment, last_ordinary, &mut found)?;
    }
    Ok(Checked {
        segment: Vec::new(),
        frames: found,
    })
}

/// `stream_parity_missing` (PF-stream section 5, check 2): every item before the last ordinary
/// frame of the segment that reaches a full span of the stream is followed, at the place that P5
/// "The stream and the spans" gives, by a parity frame of that span that is not `parity_damaged`.
/// Transparent frames, `offsets` and `locator` items are not in the stream.
fn parity_missing(
    segment: &WireSegment<'_>,
    last_ordinary: usize,
    found: &mut Vec<(usize, Vec<u8>)>,
) -> Result<(), ResultError> {
    let damaged: Vec<usize> = segment
        .parity_findings
        .iter()
        .filter(|finding| finding.code == ParityCode::ParityDamaged)
        .filter_map(|finding| finding.position)
        .collect();
    let frames = &segment.frames;
    let mut cursor = 0;
    let mut size = 0_u64;
    for (position, item) in segment.items.iter().enumerate() {
        if position >= last_ordinary {
            break;
        }
        if let Some(frame) = frames
            .get(cursor)
            .filter(|frame| frame.position == position)
        {
            cursor += 1;
            if frame.transparent {
                continue;
            }
        }
        if matches!(
            item.kind,
            ItemKind::Offsets | ItemKind::Locator | ItemKind::SnapshotLocator
        ) {
            continue;
        }
        let first_span = size / SPAN;
        size += count(item.end - item.offset)?;
        let reached = size / SPAN - first_span;
        if reached == 0 {
            continue;
        }
        let mut missing = reached;
        for candidate in frames.get(cursor..).unwrap_or_default() {
            let distance = count(candidate.position - position)?;
            if distance > reached {
                break;
            }
            if candidate.frame_type != Some(PARITY) || damaged.contains(&candidate.position) {
                continue;
            }
            let Some(record) = candidate
                .envelope
                .as_ref()
                .ok()
                .and_then(|envelope| Record::read(envelope.content))
            else {
                continue;
            };
            let expected = (first_span + distance - 1) * SPAN;
            if record.first == expected && record.end == expected + SPAN {
                missing = missing.saturating_sub(1);
            }
        }
        if missing > 0 {
            found.push((
                position,
                violation(STREAM, 2, Some(position), Some(missing))?,
            ));
        }
    }
    Ok(())
}
