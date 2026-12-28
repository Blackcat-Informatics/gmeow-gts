// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The nesting bound in the two roots inside a seal (P8 7.2, DEPTH).
//!
//! The sealed inner record and the decoded inner payload are roots of their own. An item deeper
//! than the bound in either refuses the sealed frame for its depth, unless a typed failure of a
//! shallower item is decided by the bytes before that item: the failure then stands (P1 6.3a,
//! "Shallow findings"). The judges here read only those bytes.

use super::{
    code::{malformed_code, PADDING},
    crypto::padme,
};
use crate::v2::{
    framing::{item_end, nesting_refusal, walk_item, Stop, CBOR_PAYLOAD_TYPES, NESTING_LIMIT},
    payload::judge_cbor,
    sparse::{decode_bindings, decode_suppression},
    typed_judge::{holds_newer_value, id_base_differs},
    Decoder, HeaderError, MalformedReason,
};

/// The `sealed_inner_type` codes that carry a record or a frame type of its own.
const INNER_EXTERNAL: u64 = 8;
const INNER_PACK: u64 = 9;
const INNER_SEALED_MEMBERS: u64 = 10;
/// The inner type of a sealed snapshot, and the registry version that registers it (P8 6.8).
const INNER_SNAPSHOT: u64 = 11;
const SNAPSHOT_REGISTRY: u64 = 3;
/// The frame types whose content record shape an inner type takes.
const FRAME_TERMS: u64 = 1;
const FRAME_ROWS: u64 = 2;
const FRAME_BINDINGS: u64 = 6;
const FRAME_SUPPRESS: u64 = 7;
const FRAME_EXTERNAL: u64 = 12;
const FRAME_PACK: u64 = 13;

/// The registry versions that judge an inner root: the segment's and the reader's.
#[derive(Clone, Copy)]
pub(super) struct Versions {
    pub(super) segment: u64,
    pub(super) reader: u64,
}

/// The offset of the first item of the inner record of `padded` that is deeper than the bound.
pub(super) fn record_refusal(padded: &[u8]) -> Option<usize> {
    match walk_item(padded, 0, Some(NESTING_LIMIT)) {
        Err(Stop::Depth(offset)) => Some(offset),
        Ok(_) | Err(Stop::Delimit(_)) => None,
    }
}

/// The reason of the first failure of `sealed_inner` that `prefix` decides, where `prefix` holds
/// every byte of the inner record before its first item deeper than the bound.
pub(super) fn record_failure(prefix: &[u8], versions: Versions) -> Option<u64> {
    decided(walk_record(prefix, versions), prefix.len())
}

/// The reason of a failure at an offset before `length`; a failure at `length` is a read of bytes
/// that the walk does not hold and decides nothing.
fn decided(walked: Result<(), HeaderError>, length: usize) -> Option<u64> {
    walked
        .err()
        .filter(|error| error.offset < length)
        .map(|error| malformed_code(error.reason))
}

fn walk_record(prefix: &[u8], versions: Versions) -> Result<(), HeaderError> {
    let newer = versions.segment > versions.reader;
    let mut walk = Decoder::new(prefix, 0);
    walk.record(6)?;
    let unregistered = walk.error(MalformedReason::UnregisteredValue);
    let inner_type = walk.uint()?;
    let known = (1..=INNER_SEALED_MEMBERS).contains(&inner_type);
    if inner_type == 0 || !known && !newer {
        return Err(unregistered);
    }
    let start = walk.offset;
    if known {
        let shape = match inner_type {
            INNER_EXTERNAL => FRAME_EXTERNAL,
            INNER_PACK => FRAME_PACK,
            INNER_SEALED_MEMBERS => FRAME_ROWS,
            other => other,
        };
        // The values of `inner_content` that step 10 judges give no finding here: a refusal of
        // the record is the result of step 8.
        walk.frame_content(shape, true)?;
    } else {
        // The content of an unknown type is judged by the closed grammar alone (P8-32).
        walk.closed_item()?;
    }
    let Ok(end) = item_end(prefix, start) else {
        return Ok(());
    };
    walk.offset = end;
    let out_of_range = walk.error(MalformedReason::OutOfRange);
    let length = walk.uint()?;
    let digest_length = walk.error(MalformedReason::WrongLength);
    let digest = walk.byte_string(None)?;
    // The record's fields are typed before its storage is judged, as the judgement of a whole
    // record does: the payload that follows a delimitable storage has to be a byte string.
    if let Ok(end) = item_end(prefix, walk.offset) {
        Decoder::new(prefix, end).byte_string(None)?;
    }
    if digest.len() != 32 {
        return Err(digest_length);
    }
    let arity_error = walk.error(MalformedReason::WrongLength);
    let arity = walk.head(4)?;
    if arity == 0 {
        return Err(arity_error);
    }
    let unregistered = walk.error(MalformedReason::UnregisteredValue);
    match (walk.uint()?, arity) {
        (1, 1) => {}
        (2, 2) => {
            let unregistered = walk.error(MalformedReason::UnregisteredValue);
            let codec = walk.uint()?;
            if codec == 0 || codec > 1 && !newer {
                return Err(unregistered);
            }
        }
        (1 | 2, _) => return Err(arity_error),
        // A storage that this reader does not hold: no rule judges its other elements, and
        // the record still has to hold its payload.
        (tag, _) if tag > 2 && newer => {
            for _ in 1..arity {
                walk.closed_item()?;
            }
            walk.byte_string(None)?;
            return if inner_type == INNER_EXTERNAL && length != 0 {
                Err(out_of_range)
            } else {
                Ok(())
            };
        }
        _ => return Err(unregistered),
    }
    walk.byte_string(None).map(|_| ())
}

/// The stored payload of an inner record whose type only a later registry version holds.
pub(super) struct NewerRecord<'a> {
    pub(super) codec: Option<u64>,
    pub(super) decoded_length: u64,
    pub(super) digest: [u8; 32],
    pub(super) payload: &'a [u8],
}

/// The inner record of `padded` when its type is unknown to the reader and its segment is above
/// the reader's version: steps 8 and 9 judge it and step 10 gives `unsupported_critical` (P8-33).
/// `None` for any other record. The walk is iterative, so content at the bound costs no stack.
///
/// # Errors
///
/// Returns the reason of the first violation of step 8.
pub(super) fn newer_record(
    padded: &[u8],
    versions: Versions,
) -> Option<Result<NewerRecord<'_>, u64>> {
    if versions.segment <= versions.reader {
        return None;
    }
    let mut walk = Decoder::new(padded, 0);
    walk.record(6).ok()?;
    let inner_type = walk.uint().ok()?;
    let snapshot = inner_type == INNER_SNAPSHOT && versions.reader >= SNAPSHOT_REGISTRY;
    if inner_type <= INNER_SEALED_MEMBERS || snapshot {
        return None;
    }
    Some(read_newer(padded, versions))
}

fn read_newer(padded: &[u8], versions: Versions) -> Result<NewerRecord<'_>, u64> {
    let (record, end) = newer_fields(padded, versions).map_err(|e| malformed_code(e.reason))?;
    if padded.len() - end != padme(end) - end || padded[end..].iter().any(|byte| *byte != 0) {
        return Err(PADDING);
    }
    Ok(record)
}

/// The fields of the record and the length of its item.
fn newer_fields(
    padded: &[u8],
    versions: Versions,
) -> Result<(NewerRecord<'_>, usize), HeaderError> {
    walk_record(padded, versions)?;
    let mut walk = Decoder::new(padded, 0);
    let truncated = walk.error(MalformedReason::WrongLength);
    let end = item_end(padded, 0).map_err(|_cause| truncated)?;
    walk.record(6)?;
    walk.uint()?;
    walk.closed_item()?;
    let decoded_length = walk.uint()?;
    let digest = *walk.fixed::<32>()?;
    let arity = walk.head(4)?;
    let codec = match walk.uint()? {
        1 => None,
        2 => Some(walk.uint()?),
        // A storage that this reader does not hold gives `unknown_codec` at step 9, as a codec
        // that it does not hold does.
        _ => {
            for _ in 1..arity {
                walk.closed_item()?;
            }
            Some(u64::MAX)
        }
    };
    let payload = walk.byte_string(None)?;
    let record = NewerRecord {
        codec,
        decoded_length,
        digest,
        payload,
    };
    Ok((record, end))
}

/// The payload of a sealed member index as far as `walk` holds it (P8 8.3).
fn walk_members(walk: &mut Decoder<'_>) -> Result<(), HeaderError> {
    for _ in 0..walk.head(4)? {
        walk.record(3)?;
        walk.fixed::<32>()?;
        walk.uint()?;
        walk.uint()?;
    }
    Ok(())
}

/// The reason of the failure that a clear `bindings` or `suppress` frame with the content record
/// `content` and the decoded payload `payload` has, for an inner frame of that type in a segment
/// that the reader's version covers (P8 7.2 step 10).
pub(super) fn record_payload_failure(
    inner_type: u64,
    content: &[u8],
    payload: &[u8],
    versions: Versions,
) -> Option<u64> {
    if !matches!(inner_type, FRAME_BINDINGS | FRAME_SUPPRESS) {
        return None;
    }
    let typed = judge_cbor(
        inner_type,
        payload,
        content,
        versions.segment,
        versions.reader,
    )
    .1;
    let decoded = || {
        if versions.segment > versions.reader {
            return None;
        }
        if inner_type == FRAME_BINDINGS {
            decode_bindings(content, payload).err()
        } else {
            decode_suppression(content, payload).err()
        }
    };
    typed
        .or_else(decoded)
        .map(|error| malformed_code(error.reason))
}

/// What the bound makes of the decoded payload of an inner record.
pub(super) enum PayloadDepth {
    /// The payload holds no item deeper than the bound, or is not CBOR.
    Within,
    /// A typed failure decided before the first too-deep item, with its reason.
    Failure(u64),
    /// No typed failure precedes the first too-deep item: the frame is refused for its depth.
    Refused,
    /// The content record holds a value of a newer registry version, which stands before the
    /// depth.
    Newer,
}

/// Judge the depth of the decoded payload of the inner type `inner_type` with the content record
/// `content`.
pub(super) fn payload_depth(
    inner_type: u64,
    content: &[u8],
    payload: &[u8],
    next_id: u128,
    versions: Versions,
) -> PayloadDepth {
    let frame_type = match inner_type {
        INNER_SEALED_MEMBERS => None,
        INNER_EXTERNAL => return PayloadDepth::Within,
        INNER_PACK => Some(FRAME_PACK),
        other if CBOR_PAYLOAD_TYPES.contains(&other) => Some(other),
        _ => return PayloadDepth::Within,
    };
    let Some(frame_type) = frame_type else {
        // A sealed member index is no frame type and has no clear form.
        let Some(offset) = nesting_refusal(payload, NESTING_LIMIT) else {
            return PayloadDepth::Within;
        };
        let walked = walk_members(&mut Decoder::new(&payload[..offset], 0));
        return decided(walked, offset).map_or(PayloadDepth::Refused, PayloadDepth::Failure);
    };
    let (nesting, failure) = judge_cbor(
        frame_type,
        payload,
        content,
        versions.segment,
        versions.reader,
    );
    if nesting.is_none() {
        return PayloadDepth::Within;
    }
    // The finding or the refusal that a clear frame of the inner type has: the shape of its
    // content record first, then the typed grammar, then the depth.
    let shape = Decoder::new(content, 0)
        .frame_content(frame_type, true)
        .err();
    let base = u64::try_from(next_id).unwrap_or(u64::MAX);
    // An id base that is not the expected one is the first rule on the values of a `terms`
    // record and stands before the payload and the depth: the content phase judges the frame.
    if shape.is_none() && frame_type == FRAME_TERMS && id_base_differs(content, base) {
        return PayloadDepth::Within;
    }
    if holds_newer_value(frame_type, content, versions.segment, versions.reader) {
        return PayloadDepth::Newer;
    }
    shape.or(failure).map_or(PayloadDepth::Refused, |error| {
        PayloadDepth::Failure(malformed_code(error.reason))
    })
}
