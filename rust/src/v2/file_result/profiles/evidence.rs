// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The checks of PF-evidence (section 5): checks `1` to `6` and `8` on one segment, and check `7`
//! over the whole file.

use super::{commit_intervals, violation, Checked, EVIDENCE};
use crate::v2::{
    file_result::{ResultError, COMMIT},
    reader::WireSegment,
};

/// The number of checks that PF-evidence defines.
pub(super) const CHECKS: u64 = 8;
/// The check over the whole file, `evidence_suppress_unauthenticated`.
pub(super) const SUPPRESS_UNAUTHENTICATED: u64 = 7;
/// The commit cadence `Ne` (PF-evidence section 2).
const COMMIT_CADENCE: u64 = 1024;
/// The pinned algorithm `mldsa65_ed25519` (PF-evidence section 2).
const PINNED: u64 = 2;

/// The checks `1` to `6` and `8` that are at or below `checks` on `segment`, whose lineage is
/// checked when `lineage_checked` (`P1`, CHECKED LINEAGE) and which is the first of its file when
/// `first`.
///
/// # Errors
///
/// Returns [`ResultError::Unsupported`] for a segment whose commits cannot be read and for a
/// `commit` frame whose envelope is malformed, whose `signatures` field may be the malformed one
/// that checks `4` and `5` do not judge.
pub(super) fn checks(
    segment: &WireSegment<'_>,
    first: bool,
    lineage_checked: bool,
    checks: u64,
) -> Result<Checked, ResultError> {
    let Ok(commits) = &segment.commits else {
        return Err(ResultError::Unsupported(
            "a segment whose commits cannot be read",
        ));
    };
    let mut checked = Checked::default();
    let mut add = |check: u64, position: Option<usize>, count: Option<u64>| {
        if check > checks {
            return Ok(());
        }
        let found = violation(EVIDENCE, check, position, count)?;
        match position {
            Some(position) => checked.frames.push((position, found)),
            None => checked.segment.push(found),
        }
        Ok::<(), ResultError>(())
    };
    if !first && !lineage_checked {
        add(1, None, None)?;
    }
    for (position, frames) in commit_intervals(segment, COMMIT_CADENCE) {
        add(2, Some(position), Some(frames))?;
    }
    if let Some(tail) = commits.uncommitted_tail {
        add(3, Some(tail.position), Some(tail.count))?;
    }
    for frame in segment.frames.iter().filter(|frame| !frame.transparent) {
        let pinned = frame
            .signatures
            .iter()
            .filter(|result| result.algorithm == PINNED);
        if frame.frame_type == Some(COMMIT) {
            if frame.envelope.is_err() {
                return Err(ResultError::Unsupported(
                    "a PF-evidence commit whose envelope is malformed",
                ));
            }
            let mut any = false;
            let mut authenticated = false;
            for result in pinned {
                any = true;
                authenticated |= result.authenticated;
            }
            if !any {
                add(4, Some(frame.position), None)?;
            } else if !authenticated {
                add(5, Some(frame.position), None)?;
            }
        }
        let other = frame
            .signatures
            .iter()
            .filter(|result| result.algorithm != PINNED)
            .count();
        if other > 0 {
            add(6, Some(frame.position), Some(super::count(other)?))?;
        }
    }
    if commits.last_valid_position.is_none() {
        add(8, None, None)?;
    }
    Ok(checked)
}
