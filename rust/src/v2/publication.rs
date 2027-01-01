// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The publication close that a snapshot locator claims (P1 2.6a; P10 section 5, QD-2, QD-3 and
//! QD-5): the minimal header of registry version 3, one plain unsigned root of role 1, one plain
//! unsigned commit and the locator.

use ciborium::value::Value;

use super::{
    frame::{encode_plain_frame_with_identifier, Storage, COMMIT, SNAPSHOT},
    payload::PayloadState,
    range::{Digest, Range},
    reader::{ItemKind, LinkState, Opener, WireFrame, WireItem},
    Decoder, Header, HeaderError, MalformedReason,
};
use crate::wire;

/// The registry version of the header of a publication segment.
const PUBLICATION_REGISTRY: u64 = 3;
/// The largest extent of a publication segment before its locator, in bytes (QD-3).
const CLOSE_LIMIT: usize = 418;
/// The largest encoded and decoded length of a directory page, and the largest decoded length of a
/// manifest that a root names, in bytes (QD-3).
const PAGE_LIMIT: u64 = 4096;

/// Whether a check of the close contradicts the claim of the snapshot locator that is the fourth
/// item of `items` and states `distance` (P1 2.6a, step 3). A payload that the capacity of the read
/// leaves unchecked supplies no evidence, and every other check still runs.
pub(super) fn contradicted(
    data: &[u8],
    items: &[WireItem],
    frames: &[WireFrame<'_>],
    opener: &Opener<'_>,
    distance: u64,
) -> bool {
    holds(data, items, frames, opener, distance).is_none()
}

/// `Some` when no check of the close fails.
fn holds(
    data: &[u8],
    items: &[WireItem],
    frames: &[WireFrame<'_>],
    opener: &Opener<'_>,
    distance: u64,
) -> Option<()> {
    let ([first, root, commit, locator], [frame, _]) = (items, frames) else {
        return None;
    };
    let extent = locator.offset.checked_sub(first.offset)?;
    let Opener::Header(Ok(header)) = opener else {
        return None;
    };
    let minimal = Header {
        registry_version: PUBLICATION_REGISTRY,
        ..Header::default()
    };
    if u64::try_from(extent) != Ok(distance) || extent > CLOSE_LIMIT || header.header != minimal {
        return None;
    }
    let root_identifier = root_holds(root, frame)?;
    let mut range = Range::new(&header.identifier?);
    range.append(&root_identifier).ok()?;
    let content = wire::encode(&Value::Array(vec![
        Value::from(range.ordinary_count()),
        Value::Bytes(range.root().to_vec()),
    ]));
    let (expected, _) =
        encode_plain_frame_with_identifier(&root_identifier, COMMIT, &content, &[]).ok()?;
    (commit.kind == ItemKind::Frame && data.get(commit.offset..commit.end) == Some(&expected[..]))
        .then_some(())
}

/// The identifier of the root `frame` at `item` when no check of it fails.
fn root_holds(item: &WireItem, frame: &WireFrame<'_>) -> Option<Digest> {
    let envelope = frame.envelope.as_ref().ok()?;
    // The flags and the empty content record of a snapshot are rules of its envelope (P1 3.2).
    if envelope.frame_type != SNAPSHOT
        || frame.link.state != LinkState::Linked
        || envelope.storage != Storage::Plain
        || !envelope.signatures.is_empty()
    {
        return None;
    }
    match &frame.payload.state {
        PayloadState::Verified(payload) => {
            root_payload(payload, u64::try_from(item.offset).ok()?).ok()?;
        }
        PayloadState::Unchecked(_) | PayloadState::Deep { .. } => {}
        PayloadState::Damaged(_) => return None,
    }
    frame.link.effective_identifier
}

/// Read the root payload `[1, [1, default: option(binding), directory: located]]` of the root frame
/// that begins at `origin` (QD-2 and QD-3).
fn root_payload(payload: &[u8], origin: u64) -> Result<(), HeaderError> {
    let mut cursor = Decoder::new(payload, 0);
    cursor.record(2)?;
    cursor.code(1)?;
    cursor.record(3)?;
    cursor.code(1)?;
    cursor.option(|cursor| {
        cursor.record(4)?;
        cursor.fixed::<32>()?;
        cursor.code(2)?;
        located(cursor, origin, u64::MAX, PAGE_LIMIT)?;
        cursor.option(|cursor| located(cursor, origin, u64::MAX, u64::MAX))?;
        Ok(())
    })?;
    located(&mut cursor, origin, PAGE_LIMIT, PAGE_LIMIT)?;
    cursor.end()
}

/// Read `[payload_digest, back, encoded_length, decoded_length]` with
/// `0 < encoded_length <= back <= origin` (QD-2) and the two lengths within their limits.
fn located(
    cursor: &mut Decoder<'_>,
    origin: u64,
    encoded_limit: u64,
    decoded_limit: u64,
) -> Result<(), HeaderError> {
    let refused = cursor.error(MalformedReason::OutOfRange);
    cursor.record(4)?;
    cursor.fixed::<32>()?;
    let (back, encoded, decoded) = (cursor.uint()?, cursor.positive()?, cursor.uint()?);
    if encoded > back || back > origin || encoded > encoded_limit || decoded > decoded_limit {
        return Err(refused);
    }
    Ok(())
}
