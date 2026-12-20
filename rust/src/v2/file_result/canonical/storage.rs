// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The storage level of the canonical check (P7 4.3 steps 13 to 15 and 4.4): the stored bytes of a
//! claimed segment against the canonical bytes that the reference encoder gives.
//!

use std::collections::HashMap;

use super::{ResultError, Segment};
use crate::v2::{
    frame::{COMMIT, INDEX, PARITY},
    payload::PayloadState,
    reader::{ItemKind, WireFrame},
    reference_encoder::{ReferenceEncoder, NO_SIGNATURES},
    writer::close_stored,
};

/// Whether every stored form of the segment equals its canonical bytes (P7-19, P7-20): each frame
/// other than `parity` by the storage choice of P7 4.2 with its identity fields and identifier as
/// stored and the `signatures` list of the last `commit` frame as stored, the `parity` frames of
/// P5, the `offsets` item and the locator. A frame whose payload is not `verified` has no decoded
/// payload to encode, so the level `differs`.
///
/// # Errors
///
/// [`ResultError::Unsupported`] when this build does not link the reference encoder.
pub(super) fn verified(segment: &Segment<'_, '_>) -> Result<bool, ResultError> {
    let mut encoder = ReferenceEncoder::new().map_err(|error| ResultError::Unsupported(error.0))?;
    let items = &segment.wire.items;
    let Some(opener) = segment.wire.opener.state().1 else {
        return Ok(false);
    };
    let Some(first) = items.first().filter(|item| item.kind == ItemKind::Header) else {
        return Ok(false);
    };
    let frames: HashMap<usize, &WireFrame<'_>> = segment
        .frames
        .iter()
        .map(|frame| (frame.position, frame))
        .collect();
    let last_commit = segment
        .frames
        .iter()
        .filter(|frame| {
            frame
                .envelope
                .as_ref()
                .is_ok_and(|e| e.frame_type == COMMIT)
        })
        .map(|frame| frame.position)
        .max();
    let mut rebuilt = segment.input[first.offset..first.end].to_vec();
    let header_len = rebuilt.len();
    let mut head_identifier = None;
    let mut closing_type = None;
    for (position, item) in items.iter().enumerate().skip(1) {
        match item.kind {
            ItemKind::Offsets | ItemKind::Locator => continue,
            ItemKind::Frame => {}
            _ => return Ok(false),
        }
        let Some(Ok(envelope)) = frames.get(&position).map(|frame| &frame.envelope) else {
            return Ok(false);
        };
        if envelope.frame_type == PARITY {
            continue;
        }
        let PayloadState::Verified(decoded) = &frames[&position].payload.state else {
            return Ok(false);
        };
        let signatures = if Some(position) == last_commit {
            &segment.input[item.end - envelope.encoded_signatures_size..item.end]
        } else {
            &NO_SIGNATURES[..]
        };
        encoder
            .append_frame(envelope, decoded, signatures, &mut rebuilt)
            .map_err(|error| ResultError::Unsupported(error.0))?;
        head_identifier = Some(*envelope.identifier);
        closing_type = Some(envelope.frame_type);
    }
    let (Some(head_identifier), Some(INDEX)) = (head_identifier, closing_type) else {
        return Ok(false);
    };
    let Ok(canonical) = close_stored(
        &rebuilt,
        header_len,
        segment.header.registry_version,
        &opener,
        &head_identifier,
    ) else {
        return Ok(false);
    };
    Ok(items
        .last()
        .is_some_and(|last| segment.input[first.offset..last.end] == canonical[..]))
}
