// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The sealed inner record and steps 8 to 10 of the opening (P8 6.5, 6.6, 7.2 and 8.3).
//!
//! The padded plaintext of an opened sealed frame holds one `sealed_inner` record. Its shape, its
//! padding and the field rules of its type are judged at step 8, its payload at step 9 as the
//! container judges the payload of a clear frame, and the rules of its type that read the payload
//! at step 10. Only the types whose step 10 is judged here (`pack` and `sealed_members`) carry
//! more than their content and payload.

use super::{
    code::{
        malformed_code, DECODED_LENGTH, DECODED_SIZE, DECODE_FAILED, INCONSISTENT_COUNTS,
        OUT_OF_RANGE, PAYLOAD_DIGEST, TOTAL_DECODED, UNORDERED_OR_REPEATED,
    },
    depth::{read_members, read_record, InnerType, Record, Versions},
};
use crate::v2::{
    attachments::{decode_pack, unit_digest, BLOB, PACK},
    framing::CBOR_PAYLOAD_TYPES,
    payload::{
        check_inner, judge_cbor, PayloadBudget, PayloadDamage, PayloadRefusal, PayloadState,
    },
    typed_judge::{id_base_differs, later_value, TERMS},
    HeaderError,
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
    /// The first typed failure of the content values of a row frame or of the decoded payload, which
    /// the judgement of the inner frame reports as for a clear frame.
    pub(in crate::v2) typed_failure: Option<HeaderError>,
}

/// An inner frame that exists, since steps 8 and 9 passed, and is not read (P8 6.7): its payload is
/// refused for its depth, or it holds a value that the reader does not know. The ids of a `terms`
/// frame stay reserved (P3 2.1), it is the nearest earlier frame of its type, and the sealed frame is
/// resolved (P8-62).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::v2) struct UnreadInner {
    /// The frame type of the inner frame, `None` for an inner type that the reader does not know.
    pub(in crate::v2) frame_type: Option<u64>,
    /// The content record of the inner frame.
    pub(in crate::v2) content: Vec<u8>,
}

/// How the judgement of an inner record ended short of a folded inner frame.
#[derive(Clone, Debug, Eq, PartialEq)]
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
    /// The inner record holds an item deeper than the nesting bound that no violation precedes
    /// (DEPTH).
    NestingDepth,
    /// The decoded payload of this inner frame holds an item deeper than the nesting bound that no
    /// typed failure precedes (DEPTH).
    DeepPayload(UnreadInner),
    /// The codec of the inner payload, or the tag of its storage, is this one, which the reader does
    /// not hold (step 9).
    UnknownCodec(u64),
    /// The inner type, or a member kind of a pack, is one that the reader does not know, in a segment
    /// of a later registry version than the reader's (P8-33, step 10).
    UnknownValue(UnreadInner),
}

/// The limits that the judgement of an inner payload is made against.
pub(super) struct InnerLimits<'a> {
    /// The registry versions of the segment and of the reader.
    pub(super) versions: Versions,
    /// The id base that a `terms` frame at this position has to state.
    pub(super) next_id: u128,
    /// The decoded size that one frame may have.
    pub(super) decoded_bytes_per_frame: u64,
    /// The decoded total of the read, charged by each inner payload in reader order.
    pub(super) budget: &'a mut PayloadBudget,
    /// The ordinal of the sealed frame.
    pub(super) ordinal: u64,
}

/// Judge the padded plaintext `padded` of an opened sealed frame (P8 6.5, 6.6, 7.2 steps 8 to
/// 10) and make its inner frame.
///
/// # Errors
///
/// Returns the [`InnerStop`] of the first rule of step 8 or 9 that the inner record breaks, of an
/// item that the nesting bound refuses in one of its two roots, or of a value that the reader does
/// not know at step 10.
pub(super) fn judge(padded: &[u8], mut limits: InnerLimits<'_>) -> Result<InnerFrame, InnerStop> {
    let record = read_record(padded, limits.versions)?;
    let payload = inner_payload(&record, &mut limits)?;
    fold_rules(&record, payload, &limits)
}

/// The inner frame of `record`, of the type `frame_type`, that is not read.
fn unread(record: &Record<'_>, frame_type: Option<u64>) -> UnreadInner {
    UnreadInner {
        frame_type,
        content: record.content.to_vec(),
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
        // `fold_rules` applies the nesting bound to the decoded bytes (DEPTH).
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

/// The inner frame of `record` with the decoded payload `payload`, with the rules of step 10 that
/// are judged here: the shape of a pack (P4-21 and P4-22) and of a sealed member index (P8-43), and
/// the typed failure of any other payload. A `terms` frame with another `id_base` than the expected
/// one is left to the fold, which gives that failure before any other (P3 1.4).
///
/// # Errors
///
/// Returns the [`InnerStop`] of an item deeper than the nesting bound with no failure before it, or
/// of an inner type or a member kind that the reader does not know.
fn fold_rules(
    record: &Record<'_>,
    payload: Vec<u8>,
    limits: &InnerLimits<'_>,
) -> Result<InnerFrame, InnerStop> {
    let kind = match record.inner_type {
        InnerType::Frame(kind) => Some(kind),
        InnerType::Members => None,
        InnerType::Unknown => return Err(InnerStop::UnknownValue(unread(record, None))),
    };
    let versions = limits.versions;
    let (deep, failure) = kind
        .filter(|kind| CBOR_PAYLOAD_TYPES.contains(kind))
        .map_or((None, None), |kind| {
            judge_cbor(
                kind,
                &payload,
                record.content,
                versions.segment,
                versions.reader,
            )
        });
    let other_base = kind == Some(TERMS) && id_base_differs(record.content, limits.next_id);
    if deep.is_some() && failure.is_none() && !other_base {
        return Err(InnerStop::DeepPayload(unread(record, kind)));
    }
    let mut frame = InnerFrame {
        frame_type: kind,
        content: record.content.to_vec(),
        payload,
        detail: InnerDetail::Plain,
        unfolded: None,
        typed_failure: None,
    };
    match kind {
        Some(PACK) => {
            match failure.map_or_else(|| pack_units(&frame.content, &frame.payload), Err) {
                Ok(units) => frame.detail = InnerDetail::Pack(units),
                Err(error)
                    if versions.newer()
                        && later_value(PACK, &frame.content, &frame.payload, error) =>
                {
                    return Err(InnerStop::UnknownValue(unread(record, kind)))
                }
                Err(error) => frame.unfolded = Some(malformed_code(error.reason)),
            }
        }
        Some(_) => frame.typed_failure = failure,
        None => match member_index(&frame.content, &frame.payload, limits.ordinal) {
            Ok(index) => frame.detail = InnerDetail::Members(Some(index)),
            Err(reason) => {
                frame.detail = InnerDetail::Members(None);
                frame.unfolded = Some(reason);
            }
        },
    }
    Ok(frame)
}

/// The members of the pack of `content` and `payload`, or its first failure (P4-21 and P4-22).
fn pack_units(content: &[u8], payload: &[u8]) -> Result<PackUnits, HeaderError> {
    let members = decode_pack(content, payload)?;
    let mut units = Vec::new();
    let mut named = Vec::new();
    for (index, member) in (0..).zip(&members) {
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
