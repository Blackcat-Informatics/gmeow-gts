// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The sealed inner record and steps 8 to 10 of the opening (P8 6.5, 6.6, 7.2 and 8.3).
//!
//! The padded plaintext of an opened sealed frame holds one `sealed_inner` record. Its shape, its
//! padding and the field rules of its type are judged at step 8, its payload at step 9 as the
//! container judges the payload of a clear frame, and the rules of its type that read the payload
//! at step 10. Only the types whose step 10 is judged here (`pack` and `sealed_members`) carry
//! more than their content and payload.

use ciborium::value::Value;

use super::{
    code::{
        malformed_code, DECODED_LENGTH, DECODED_SIZE, DECODE_FAILED, INCONSISTENT_COUNTS,
        NOT_DETERMINISTIC, OUT_OF_RANGE, PAYLOAD_DIGEST, TOTAL_DECODED, UNORDERED_OR_REPEATED,
        WRONG_LENGTH, WRONG_TYPE,
    },
    depth::{judge_payload, read_members, read_record, InnerType, Judged, Record, Versions},
};
use crate::{
    v2::{
        attachments::{decode_pack, unit_digest, BLOB, PACK},
        payload::{check_inner, PayloadBudget, PayloadDamage, PayloadRefusal, PayloadState},
        HeaderError, MalformedReason,
    },
    wire,
};

/// The chunk or blob member of a sealed pack (P4 4): the unit that it holds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Unit {
    /// The zero-based index of the member in the directory of the pack.
    pub member: u64,
    /// The unit digest that the member states.
    pub digest: [u8; 32],
    /// Whether the member is a `blob` member (a `chunk` member otherwise).
    pub blob: bool,
    /// Whether the bytes of the member disagree with its digest (P4-24).
    pub damaged: bool,
}

/// The members of a sealed pack that the fold counts (P8-62).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackUnits {
    /// The `chunk` and `blob` members, in directory order.
    pub units: Vec<Unit>,
    /// The unit digests that the entries of the `recipe` and `value` members name, which make
    /// those units referenced (P4-41). The walk of a whole read charges and rebuilds the
    /// declarations themselves at the sealed frame (P8-63).
    pub named: Vec<[u8; 32]>,
}

/// One entry of a sealed member index: a unit, the ordinal of its pack and its member index (P8
/// 8.3).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemberEntry {
    /// The unit digest.
    pub digest: [u8; 32],
    /// The ordinal of the pack that holds the member.
    pub ordinal: u64,
    /// The zero-based index of the member in the directory of the pack.
    pub member: u64,
}

/// A sealed member index whose content and payload satisfy P8-43.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemberIndex {
    /// The ordinal of the previous member index, or `0`.
    pub first: u64,
    /// The entries, in the order P8-43 requires.
    pub entries: Vec<MemberEntry>,
}

/// What an inner frame holds beyond its content record and decoded payload.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InnerDetail {
    /// Nothing that this reader judges beyond the fold of its type.
    Plain,
    /// A sealed pack whose shape satisfies P4-21 and P4-22.
    Pack(PackUnits),
    /// A sealed member index; `None` when its content or payload breaks P8-43.
    Members(Option<MemberIndex>),
}

/// The inner frame of an opened sealed frame (P8 6.7): the frame of the type that `inner_type`
/// names, with the content record and the decoded payload of the inner record. The fold reads it
/// as it reads a clear frame of that type at the position of the sealed frame.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InnerFrame {
    /// The code of the frame type of the inner frame (P8 3.2), `None` for a sealed member index,
    /// which is no frame type.
    pub frame_type: Option<u64>,
    /// The deterministic encoding of the content record.
    pub content: Vec<u8>,
    /// The decoded payload.
    pub payload: Vec<u8>,
    /// What the inner frame holds beyond its content and payload.
    pub detail: InnerDetail,
    /// The reason of the `malformed_value` that a rule of step 10 gives the inner frame, which is
    /// then not folded and whose sealed frame is opaque with `malformed`.
    pub unfolded: Option<u64>,
}

/// How the judgement of an inner record ended short of a folded inner frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum InnerStop {
    /// A rule of step 8 is broken, with the reason that P1 gives.
    Malformed(u64),
    /// The codec constraint of the compressed inner payload is broken (step 9).
    CodecConstraint,
    /// The inner payload is damaged, with the reason of the first failing step of the check.
    Damaged(u64),
    /// The inner payload is above the capacity of the reader (step 9).
    Capacity {
        /// The reason that step 1 of the check gives.
        reason: u64,
        /// The count that the finding states.
        count: u64,
    },
    /// The codec of the inner payload, or its storage tag, is one that this reader does not hold
    /// (step 9).
    UnknownCodec(u64),
    /// The inner type is one that only a later registry version holds, and steps 8 and 9 pass
    /// (step 10, P8-33).
    UnsupportedCritical,
    /// The inner record or the decoded inner payload holds an item deeper than the nesting
    /// bound that no typed failure precedes (DEPTH).
    NestingDepth,
}

/// The limits that the judgement of an inner payload is made against.
pub(super) struct InnerLimits<'a> {
    /// The decoded size that one frame may have.
    pub(super) decoded_bytes_per_frame: u64,
    /// The decoded total of the read, charged by each inner payload in reader order.
    pub(super) budget: &'a mut PayloadBudget,
    /// The ordinal of the sealed frame.
    pub(super) ordinal: u64,
    /// The registry versions of the segment and of the reader.
    pub(super) versions: Versions,
    /// The id base that a `terms` frame at this position has to state.
    pub(super) next_id: u128,
}

/// Decode the first item of `bytes` as the deterministic item that it must be: its value and its
/// length, or the reason that P1 gives for the first violation.
pub(super) fn first_item(bytes: &[u8]) -> Result<(Value, usize), u64> {
    let mut rest = bytes;
    let value: Value = ciborium::from_reader(&mut rest).map_err(|error| match error {
        ciborium::de::Error::Io(_) => WRONG_LENGTH,
        _ => WRONG_TYPE,
    })?;
    let length = bytes.len() - rest.len();
    if wire::encode(&value) == bytes[..length] {
        Ok((value, length))
    } else {
        Err(NOT_DETERMINISTIC)
    }
}

pub(super) fn uint(value: &Value) -> Option<u64> {
    match value {
        Value::Integer(integer) => u64::try_from(*integer).ok(),
        _ => None,
    }
}

/// Judge the padded plaintext `padded` of an opened sealed frame (P8 6.5, 6.6, 7.2 steps 8 to
/// 10) and make its inner frame.
///
/// # Errors
///
/// Returns the [`InnerStop`] of the first rule of step 8 or 9 that the inner record breaks, or
/// [`InnerStop::NestingDepth`] when the nesting bound refuses one of its two roots.
pub(super) fn judge(padded: &[u8], mut limits: InnerLimits<'_>) -> Result<InnerFrame, InnerStop> {
    let record = read_record(padded, limits.versions)?;
    let decoded = inner_payload(&record, &mut limits)?;
    let judged = judge_payload(&record, &decoded, limits.next_id, limits.versions);
    let frame = inner_frame(record.inner_type, record.content.to_vec(), decoded);
    match judged {
        Judged::Passed => fold_rules(frame, limits.ordinal, limits.versions),
        Judged::Failure(reason) => Ok(InnerFrame {
            unfolded: Some(reason),
            ..frame
        }),
        Judged::Refused => Err(InnerStop::NestingDepth),
        Judged::Newer => Err(InnerStop::UnsupportedCritical),
    }
}

/// Check the inner payload by steps 1 to 7 of the payload check of P1 (P8 7.2 step 9).
fn inner_payload(record: &Record<'_>, limits: &mut InnerLimits<'_>) -> Result<Vec<u8>, InnerStop> {
    let decoded_length = record.decoded_length;
    if decoded_length > limits.decoded_bytes_per_frame {
        return Err(InnerStop::Capacity {
            reason: DECODED_SIZE,
            count: decoded_length,
        });
    }
    if let Err(total) = limits.budget.charge(decoded_length) {
        return Err(InnerStop::Capacity {
            reason: TOTAL_DECODED,
            count: total,
        });
    }
    let unknown_codec = InnerStop::UnknownCodec(record.codec.unwrap_or_default());
    if !record.known_storage {
        return Err(unknown_codec);
    }
    match check_inner(record.codec, record.payload, decoded_length, record.digest) {
        PayloadState::Verified(decoded) => Ok(decoded.into_owned()),
        PayloadState::Damaged(PayloadDamage::CodecConstraint) => Err(InnerStop::CodecConstraint),
        // The check of an inner payload names no CBOR frame type, so it gives no depth state:
        // `judge` applies the nesting bound to the decoded bytes (DEPTH).
        PayloadState::Damaged(PayloadDamage::DecodeFailed)
        | PayloadState::Deep { .. }
        | PayloadState::Unchecked(PayloadRefusal::NestingDepth(_)) => {
            Err(InnerStop::Damaged(DECODE_FAILED))
        }
        PayloadState::Damaged(PayloadDamage::DecodedLength) => {
            Err(InnerStop::Damaged(DECODED_LENGTH))
        }
        // An inner payload has no `stored_reference`, so the lookup damage cannot arise.
        PayloadState::Damaged(
            PayloadDamage::PayloadDigest
            | PayloadDamage::MalformedFields
            | PayloadDamage::ReferenceTarget,
        ) => Err(InnerStop::Damaged(PAYLOAD_DIGEST)),
        PayloadState::Unchecked(PayloadRefusal::UnknownCodec) => Err(unknown_codec),
        PayloadState::Unchecked(
            PayloadRefusal::StoredSize(count)
            | PayloadRefusal::DecodedSize(count)
            | PayloadRefusal::TotalDecoded(count),
        ) => Err(InnerStop::Capacity {
            reason: DECODED_SIZE,
            count,
        }),
    }
}

/// The inner frame of the inner type `inner_type` before the rules of step 10.
fn inner_frame(inner_type: InnerType, content: Vec<u8>, payload: Vec<u8>) -> InnerFrame {
    let (frame_type, detail) = match inner_type {
        InnerType::Frame(kind) => (Some(kind), InnerDetail::Plain),
        InnerType::Members | InnerType::Unknown => (None, InnerDetail::Members(None)),
    };
    InnerFrame {
        frame_type,
        content,
        payload,
        detail,
        unfolded: None,
    }
}

/// Apply the rules of step 10 that this reader judges here: the shape of a pack (P4-21 and P4-22)
/// and of a sealed member index (P8-43).
///
/// # Errors
///
/// Returns [`InnerStop::UnsupportedCritical`] for a pack whose first failure is a member kind that
/// only a later registry version holds (P8-33).
fn fold_rules(
    mut frame: InnerFrame,
    ordinal: u64,
    versions: Versions,
) -> Result<InnerFrame, InnerStop> {
    let judged = match frame.frame_type {
        Some(PACK) => match pack_units(&frame.content, &frame.payload) {
            // The typed grammar has judged every code that no later version can hold (P2-63).
            Err(error)
                if versions.newer() && error.reason == MalformedReason::UnregisteredValue =>
            {
                return Err(InnerStop::UnsupportedCritical);
            }
            units => units
                .map(InnerDetail::Pack)
                .map_err(|error| malformed_code(error.reason)),
        },
        None => member_index(&frame.content, &frame.payload, ordinal)
            .map(|index| InnerDetail::Members(Some(index))),
        _ => return Ok(frame),
    };
    match judged {
        Ok(detail) => frame.detail = detail,
        Err(reason) => frame.unfolded = Some(reason),
    }
    Ok(frame)
}

/// The members of the pack of `content` and `payload` (P4-21 and P4-22), or its first failure.
fn pack_units(content: &[u8], payload: &[u8]) -> Result<PackUnits, HeaderError> {
    let members = decode_pack(content, payload)?;
    let mut units = Vec::new();
    let mut named = Vec::new();
    for (index, member) in (0_u64..).zip(&members) {
        if member.kind <= BLOB {
            units.push(Unit {
                member: index,
                digest: member.reference.digest,
                blob: member.kind == BLOB,
                damaged: unit_digest(member.bytes) != member.reference.digest,
            });
        } else {
            named.extend(member.entries.iter().map(|entry| entry.digest));
        }
    }
    Ok(PackUnits { units, named })
}

/// Judge the content and the decoded payload of a sealed member index against P8-43.
fn member_index(content: &[u8], payload: &[u8], ordinal: u64) -> Result<MemberIndex, u64> {
    let ((first, count), entries) =
        read_members(content, payload).map_err(|error| malformed_code(error.reason))?;
    if u64::try_from(entries.len()) != Ok(count) {
        return Err(INCONSISTENT_COUNTS);
    }
    if first >= ordinal {
        return Err(OUT_OF_RANGE);
    }
    let ordered = entries.windows(2).all(|pair| {
        (pair[0].digest, pair[0].ordinal, pair[0].member)
            < (pair[1].digest, pair[1].ordinal, pair[1].member)
    });
    if !ordered {
        return Err(UNORDERED_OR_REPEATED);
    }
    Ok(MemberIndex { first, entries })
}
