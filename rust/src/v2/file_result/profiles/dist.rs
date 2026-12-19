// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The checks of PF-dist (section 5) on one segment.

use super::{violation, Checked, DIST};
use crate::v2::{
    file_result::{count, ResultError},
    reader::WireSegment,
    sealing::{KEYS, SEALED},
};

/// The number of checks that PF-dist defines.
pub(super) const CHECKS: u64 = 5;
/// The decoded ceiling `Cd` and the stored ceiling `Cs` (PF-dist section 2).
const DECODED_CEILING: u64 = 1 << 26;
const STORED_CEILING: u64 = 1 << 26;

/// The checks `1` to `checks` of PF-dist on `segment`, a segment of a file of `segments` segments
/// whose header claims the canonical form when `claimed`.
///
/// Check `1` fails when the claim is absent: a canonical check of this encoder that would give
/// its structure or labelling level the state `failed` refuses the read before any result is
/// written. Checks `3` to `5` read the envelope of each frame that has a type.
///
/// # Errors
///
/// Returns [`ResultError::Unsupported`] for a frame with a type whose envelope is malformed, whose
/// lengths checks `3` and `4` would read from its raw fields.
pub(super) fn checks(
    segment: &WireSegment<'_>,
    claimed: bool,
    segments: usize,
    checks: u64,
) -> Result<Checked, ResultError> {
    let mut checked = Checked::default();
    if checks >= 1 && !claimed {
        checked.segment.push(violation(DIST, 1, None, None)?);
    }
    if checks >= 2 && segments > 1 {
        checked
            .segment
            .push(violation(DIST, 2, None, Some(count(segments)?))?);
    }
    if checks < 3 {
        return Ok(checked);
    }
    for frame in &segment.frames {
        let Some(frame_type) = frame.frame_type else {
            continue;
        };
        let Ok(envelope) = &frame.envelope else {
            return Err(ResultError::Unsupported(
                "a PF-dist size check of a frame whose envelope is malformed",
            ));
        };
        let position = frame.position;
        if envelope.decoded_length > DECODED_CEILING {
            let found = violation(DIST, 3, Some(position), Some(envelope.decoded_length))?;
            checked.frames.push((position, found));
        }
        if checks >= 4 {
            let stored = [
                envelope.stored_payload.len(),
                envelope.content.len(),
                envelope.encoded_signatures_size,
            ]
            .into_iter()
            .map(count)
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .find(|&length| length > STORED_CEILING);
            if let Some(length) = stored {
                checked
                    .frames
                    .push((position, violation(DIST, 4, Some(position), Some(length))?));
            }
        }
        if checks >= 5 && matches!(frame_type, KEYS | SEALED) {
            checked
                .frames
                .push((position, violation(DIST, 5, Some(position), None)?));
        }
    }
    Ok(checked)
}
