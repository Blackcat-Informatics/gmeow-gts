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
        malformed_code, DECODED_LENGTH, DECODED_SIZE, DECODE_FAILED, FORBIDDEN_COMBINATION,
        INCONSISTENT_COUNTS, NESTING_DEPTH, NOT_DETERMINISTIC, OUT_OF_RANGE, PADDING,
        PAYLOAD_DIGEST, TOTAL_DECODED, UNORDERED_OR_REPEATED, WRONG_LENGTH, WRONG_TYPE,
    },
    crypto::padme,
};
use crate::{
    v2::{
        attachments::{decode_pack, unit_digest, BLOB},
        frame::SNAPSHOT,
        framing::{
            nesting_refusal, NESTING_LIMIT, NESTING_REFUSED_DEPTH, NESTING_REGISTRY_VERSION,
        },
        payload::{check_inner, PayloadBudget, PayloadDamage, PayloadRefusal, PayloadState},
        typed_judge::{later_value, typed_failure},
        Decoder, HeaderError, MalformedReason,
    },
    wire,
};

/// The `sealed_inner_type` `external`, `pack` and `sealed_members` (P8 3.2).
const INNER_EXTERNAL: u64 = 8;
const INNER_PACK: u64 = 9;
const INNER_SEALED_MEMBERS: u64 = 10;
/// The `sealed_inner_type` `snapshot`, which registry version 3 adds (P8 6.8).
const INNER_SNAPSHOT: u64 = 11;
/// The storage tag `stored_reference` of registry version 3, which no seal holds (P1-40b).
const STORED_REFERENCE: u64 = 3;
/// The frame types of the inner types `external` and `pack` (P8 3.2, P1 3.1).
const FRAME_EXTERNAL: u64 = 12;
const FRAME_PACK: u64 = 13;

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
    /// The decoded payload of this inner frame holds an item deeper than the nesting bound.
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
    /// The registry version of the segment.
    pub(super) registry: u64,
    /// The registry version that the reader implements.
    pub(super) reader: u64,
    /// The decoded size that one frame may have.
    pub(super) decoded_bytes_per_frame: u64,
    /// The decoded total of the read, charged by each inner payload in reader order.
    pub(super) budget: &'a mut PayloadBudget,
    /// The ordinal of the sealed frame.
    pub(super) ordinal: u64,
}

/// Decode the first item of `bytes`, whose record `grammar` reads field by field, as the
/// deterministic item that it must be: its value and its length, or the reason that P1 1.4 gives
/// for the first violation in the order of the bytes.
pub(super) fn first_item(
    bytes: &[u8],
    grammar: impl FnOnce(&mut Decoder<'_>) -> Result<(), HeaderError>,
) -> Result<(Value, usize), u64> {
    grammar(&mut Decoder::new(bytes, 0)).map_err(|error| malformed_code(error.reason))?;
    let mut rest = bytes;
    let value: Value = ciborium::from_reader(&mut rest).map_err(|_error| WRONG_TYPE)?;
    let length = bytes.len() - rest.len();
    if wire::encode(&value) == bytes[..length] {
        Ok((value, length))
    } else {
        Err(NOT_DETERMINISTIC)
    }
}

/// A record of two unsigned integers: the content record of a `keys` frame and of a sealed member
/// index (P8 4.2 and 8.3).
pub(super) fn pair(cursor: &mut Decoder<'_>) -> Result<(), HeaderError> {
    cursor.record(2)?;
    cursor.uint()?;
    cursor.uint().map(|_| ())
}

/// The record `sealed_inner` (P8 6.6), read in the order of its bytes.
struct Record<'a> {
    inner_type: u64,
    /// Whether the reader holds the inner type.
    held: bool,
    content: &'a [u8],
    decoded_length: u64,
    payload_digest: &'a [u8; 32],
    /// The codec of `stored_compressed`, or a storage tag that the reader does not hold; `None` for
    /// `stored_plain`.
    codec: Option<u64>,
    /// The storage is `stored_compressed`.
    compressed: bool,
    payload: &'a [u8],
    /// The length of the record.
    end: usize,
}

impl<'a> Record<'a> {
    /// Judge the first item of `padded` against `sealed_inner` (P8-32). The first violation in the
    /// order of the bytes decides.
    fn read(padded: &'a [u8], registry: u64, reader: u64) -> Result<Self, HeaderError> {
        let mut cursor = Decoder::new(padded, 0);
        cursor.record(6)?;
        let (inner_type, held) = inner_type(&mut cursor, registry, reader)?;
        let start = cursor.offset;
        match inner_type {
            _ if !held => cursor.closed_item()?,
            INNER_SEALED_MEMBERS => pair(&mut cursor)?,
            INNER_SNAPSHOT => cursor.record(0)?,
            other => cursor.frame_content(frame_type(other), true)?,
        }
        let content = &padded[start..cursor.offset];
        let decoded_length = cursor.uint()?;
        let payload_digest = cursor.fixed::<32>()?;
        let (codec, compressed) = sealed_storage(&mut cursor, registry, reader)?;
        let payload = cursor.byte_string(None)?;
        Ok(Self {
            inner_type,
            held,
            content,
            decoded_length,
            payload_digest,
            codec,
            compressed,
            payload,
            end: cursor.offset,
        })
    }

    /// The inner frame of the type `frame_type` that is not read.
    fn unread(&self, frame_type: Option<u64>) -> UnreadInner {
        UnreadInner {
            frame_type,
            content: self.content.to_vec(),
        }
    }
}

/// The frame type whose content record and payload the inner type `inner_type` names (P8 3.2), for
/// every inner type but `sealed_members`.
const fn frame_type(inner_type: u64) -> u64 {
    match inner_type {
        INNER_EXTERNAL => FRAME_EXTERNAL,
        INNER_PACK => FRAME_PACK,
        INNER_SNAPSHOT => SNAPSHOT,
        other => other,
    }
}

/// The last `sealed_inner_type` of the registry version `version`.
const fn last_inner_type(version: u64) -> u64 {
    if version >= 3 {
        INNER_SNAPSHOT
    } else {
        INNER_SEALED_MEMBERS
    }
}

/// The `inner_type` of a segment of version `registry`, and whether the reader of version `reader`
/// holds it. A type that the segment's version does not hold is `forbidden_combination` when the
/// reader holds it and `unregistered_value` otherwise, unless the segment is above the reader
/// (P2-57, P2-60 and P2-63).
fn inner_type(
    cursor: &mut Decoder<'_>,
    registry: u64,
    reader: u64,
) -> Result<(u64, bool), HeaderError> {
    let mut error = cursor.error(MalformedReason::UnregisteredValue);
    let value = cursor.uint()?;
    let held = (1..=last_inner_type(reader)).contains(&value);
    if value == 0 || (registry <= reader && value > last_inner_type(registry)) {
        if held {
            error.reason = MalformedReason::ForbiddenCombination;
        }
        return Err(error);
    }
    Ok((value, held))
}

/// The field `sealed_storage` (P8 6.6): its codec, or its tag when the reader does not hold it, and
/// whether it is `stored_compressed`. The tag is judged before the length that it decides.
fn sealed_storage(
    cursor: &mut Decoder<'_>,
    registry: u64,
    reader: u64,
) -> Result<(Option<u64>, bool), HeaderError> {
    let length = cursor.error(MalformedReason::WrongLength);
    let size = cursor.head(4)?;
    if size == 0 {
        return Err(length);
    }
    let last = |held| if registry > reader { u64::MAX } else { held };
    let mut tag_error = cursor.error(MalformedReason::ForbiddenCombination);
    let tag = cursor.uint()?;
    match tag {
        1 if size == 1 => Ok((None, false)),
        2 if size == 2 => Ok((Some(cursor.code(last(1))?), true)),
        1 | 2 => Err(length),
        STORED_REFERENCE if reader >= 3 => Err(tag_error),
        1.. if registry > reader => {
            for _ in 1..size {
                cursor.closed_item()?;
            }
            Ok((Some(tag), false))
        }
        _ => {
            tag_error.reason = MalformedReason::UnregisteredValue;
            Err(tag_error)
        }
    }
}

/// The payload of a sealed member index: a list of `[digest, ordinal, member]` (P8 8.3).
fn member_entries(cursor: &mut Decoder<'_>) -> Result<(), HeaderError> {
    for _ in 0..cursor.head(4)? {
        cursor.record(3)?;
        cursor.fixed::<32>()?;
        cursor.uint()?;
        cursor.uint()?;
    }
    Ok(())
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
/// Returns the [`InnerStop`] of the first rule of step 8 or 9 that the inner record breaks, or that
/// of a value that the reader does not know at step 10.
pub(super) fn judge(padded: &[u8], mut limits: InnerLimits<'_>) -> Result<InnerFrame, InnerStop> {
    let record = inner_record(padded, &limits)?;
    let end = record.end;
    if padded.len() - end != padme(end) - end || padded[end..].iter().any(|byte| *byte != 0) {
        return Err(InnerStop::Malformed(PADDING));
    }
    // The field rules of the inner type that read the fields of the envelope alone (step 8).
    if record.inner_type == INNER_EXTERNAL && record.decoded_length != 0 {
        return Err(InnerStop::Malformed(OUT_OF_RANGE));
    }
    // Only a reader that holds the inner type 11 applies the rule on its storage (P8-66).
    let snapshot = record.held && record.inner_type == INNER_SNAPSHOT;
    if record.compressed && (snapshot || record.decoded_length == 0) {
        return Err(InnerStop::Malformed(FORBIDDEN_COMBINATION));
    }
    let payload = inner_payload(&record, &mut limits)?;
    if !record.held {
        return Err(InnerStop::UnknownValue(record.unread(None)));
    }
    fold_rules(&record, payload, &limits)
}

/// The inner record of `padded` (P8-32). It is a root of its own for the nesting bound: an item
/// deeper than the bound is refused unless a violation stands before it (P8 7.2, DEPTH).
fn inner_record<'a>(padded: &'a [u8], limits: &InnerLimits<'_>) -> Result<Record<'a>, InnerStop> {
    let deep = limits.nesting_refusal(padded);
    match Record::read(padded, limits.registry, limits.reader) {
        Ok(record) if deep.is_none_or(|refused| refused >= record.end) => Ok(record),
        Err(error) if deep.is_none_or(|refused| error.offset < refused) => {
            Err(InnerStop::Malformed(malformed_code(error.reason)))
        }
        _ => Err(TOO_DEEP),
    }
}

/// The refusal of an item of the inner record deeper than the nesting bound.
const TOO_DEEP: InnerStop = InnerStop::Capacity {
    reason: NESTING_DEPTH,
    count: NESTING_REFUSED_DEPTH,
};

impl InnerLimits<'_> {
    /// The offset of the first item of `root` that is deeper than the bound, which a reader of
    /// registry version 3 or later applies.
    fn nesting_refusal(&self, root: &[u8]) -> Option<usize> {
        (self.reader >= NESTING_REGISTRY_VERSION)
            .then(|| nesting_refusal(root, NESTING_LIMIT))
            .flatten()
    }
}

/// Check the inner payload by steps 1 to 7 of the payload check of P1 (P8 7.2 step 9).
fn inner_payload(record: &Record<'_>, limits: &mut InnerLimits<'_>) -> Result<Vec<u8>, InnerStop> {
    let (codec, decoded_length) = (record.codec, record.decoded_length);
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
    match check_inner(codec, record.payload, decoded_length, record.payload_digest) {
        PayloadState::Verified(decoded) => Ok(decoded.into_owned()),
        PayloadState::Damaged(PayloadDamage::CodecConstraint) => Err(InnerStop::CodecConstraint),
        // An inner payload names no CBOR frame type to the check, so no nesting bound applies to it.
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
        PayloadState::Unchecked(PayloadRefusal::UnknownCodec) => {
            Err(InnerStop::UnknownCodec(codec.unwrap_or_default()))
        }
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
/// the typed failure of any other payload.
///
/// # Errors
///
/// Returns the [`InnerStop`] of an item deeper than the nesting bound with no failure before it, or
/// of a member kind that the reader does not know.
fn fold_rules(
    record: &Record<'_>,
    payload: Vec<u8>,
    limits: &InnerLimits<'_>,
) -> Result<InnerFrame, InnerStop> {
    let kind = (record.inner_type != INNER_SEALED_MEMBERS).then(|| frame_type(record.inner_type));
    let deep = limits.nesting_refusal(&payload);
    let failure = kind.and_then(|kind| {
        let cutoff = deep.unwrap_or(payload.len());
        let (registry, reader) = (limits.registry, limits.reader);
        typed_failure(
            kind,
            &payload,
            Some(record.content),
            cutoff,
            registry,
            reader,
        )
    });
    if let (Some(kind), Some(_), None) = (kind, deep, failure) {
        return Err(InnerStop::DeepPayload(record.unread(Some(kind))));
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
        Some(FRAME_PACK) => {
            match failure.map_or_else(|| pack_units(&frame.content, &frame.payload), Err) {
                Ok(units) => frame.detail = InnerDetail::Pack(units),
                Err(error)
                    if limits.registry > limits.reader
                        && later_value(FRAME_PACK, &frame.content, &frame.payload, error) =>
                {
                    return Err(InnerStop::UnknownValue(record.unread(kind)))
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

/// The member entry of one item of the payload of a sealed member index (P8 8.3).
fn member_entry(item: &Value) -> Result<MemberEntry, u64> {
    let Value::Array(fields) = item else {
        return Err(WRONG_TYPE);
    };
    let [digest, ordinal, member] = fields.as_slice() else {
        return Err(WRONG_LENGTH);
    };
    let Value::Bytes(digest) = digest else {
        return Err(WRONG_TYPE);
    };
    let (Some(ordinal), Some(member)) = (uint(ordinal), uint(member)) else {
        return Err(WRONG_TYPE);
    };
    Ok(MemberEntry {
        digest: digest
            .as_slice()
            .try_into()
            .map_err(|_cause| WRONG_LENGTH)?,
        ordinal,
        member,
    })
}

/// Judge the content and the decoded payload of a sealed member index against P8-43.
fn member_index(content: &[u8], payload: &[u8], ordinal: u64) -> Result<MemberIndex, u64> {
    let (Value::Array(fields), _) = first_item(content, pair)? else {
        return Err(WRONG_TYPE);
    };
    let [first, count] = fields.as_slice() else {
        return Err(WRONG_LENGTH);
    };
    let (Some(first), Some(count)) = (uint(first), uint(count)) else {
        return Err(WRONG_TYPE);
    };
    let (list, length) = first_item(payload, member_entries)?;
    if length != payload.len() {
        return Err(WRONG_LENGTH);
    }
    let Value::Array(items) = list else {
        return Err(WRONG_TYPE);
    };
    let entries = items
        .iter()
        .map(member_entry)
        .collect::<Result<Vec<_>, _>>()?;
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
