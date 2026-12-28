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
        NOT_DETERMINISTIC, OUT_OF_RANGE, PADDING, PAYLOAD_DIGEST, TOTAL_DECODED,
        UNORDERED_OR_REPEATED, UNREGISTERED_VALUE, WRONG_LENGTH, WRONG_TYPE,
    },
    crypto::padme,
    depth::{
        newer_record, payload_depth, record_failure, record_payload_failure, record_refusal,
        PayloadDepth, Versions,
    },
};
use crate::{
    v2::{
        attachments::{decode_pack, unit_digest, BLOB},
        framing::item_end,
        payload::{check_inner, PayloadBudget, PayloadDamage, PayloadRefusal, PayloadState},
    },
    wire,
};

/// The `sealed_inner_type` `external`, `pack` and `sealed_members` (P8 3.2).
const INNER_EXTERNAL: u64 = 8;
const INNER_PACK: u64 = 9;
const INNER_SEALED_MEMBERS: u64 = 10;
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
    /// The codec of the inner payload is not one that this reader holds (step 9).
    UnknownCodec,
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

/// The codec of a `sealed_storage` (P8 6.6): `None` for `stored_plain`, the codec of
/// `stored_compressed`, or the reason of the first violation of its grammar.
fn sealed_storage(value: &Value) -> Result<Option<u64>, u64> {
    let Value::Array(fields) = value else {
        return Err(WRONG_TYPE);
    };
    let Some(tag) = fields.first().and_then(uint) else {
        return Err(WRONG_TYPE);
    };
    match (tag, fields.len()) {
        (1, 1) => Ok(None),
        (2, 2) => uint(&fields[1]).map(Some).ok_or(WRONG_TYPE),
        (1 | 2, _) => Err(WRONG_LENGTH),
        _ => Err(UNREGISTERED_VALUE),
    }
}

/// The deterministic encoding of the content record of an inner record: its second field.
fn inner_content(padded: &[u8]) -> Option<Vec<u8>> {
    let start = item_end(padded, 1).ok()?;
    let end = item_end(padded, start).ok()?;
    Some(padded[start..end].to_vec())
}

/// Judge the padded plaintext `padded` of an opened sealed frame (P8 6.5, 6.6, 7.2 steps 8 to
/// 10) and make its inner frame.
///
/// # Errors
///
/// Returns the [`InnerStop`] of the first rule of step 8 or 9 that the inner record breaks, or
/// [`InnerStop::NestingDepth`] when the nesting bound refuses one of its two roots.
pub(super) fn judge(padded: &[u8], mut limits: InnerLimits<'_>) -> Result<InnerFrame, InnerStop> {
    if let Some(offset) = record_refusal(padded) {
        return Err(record_failure(&padded[..offset], limits.versions)
            .map_or(InnerStop::NestingDepth, InnerStop::Malformed));
    }
    if let Some(newer) = newer_record(padded, limits.versions) {
        let newer = newer.map_err(InnerStop::Malformed)?;
        inner_payload(
            newer.codec,
            newer.payload,
            newer.decoded_length,
            &newer.digest,
            &mut limits,
        )?;
        return Err(InnerStop::UnsupportedCritical);
    }
    let (item, end) = first_item(padded).map_err(InnerStop::Malformed)?;
    let Value::Array(fields) = &item else {
        return Err(InnerStop::Malformed(WRONG_TYPE));
    };
    let [inner_type, _content, decoded_length, payload_digest, storage, payload] =
        fields.as_slice()
    else {
        return Err(InnerStop::Malformed(WRONG_LENGTH));
    };
    let inner_type = uint(inner_type).ok_or(InnerStop::Malformed(WRONG_TYPE))?;
    if !(1..=INNER_SEALED_MEMBERS).contains(&inner_type) {
        return Err(InnerStop::Malformed(UNREGISTERED_VALUE));
    }
    let decoded_length = uint(decoded_length).ok_or(InnerStop::Malformed(WRONG_TYPE))?;
    let (Value::Bytes(payload_digest), Value::Bytes(payload)) = (payload_digest, payload) else {
        return Err(InnerStop::Malformed(WRONG_TYPE));
    };
    let payload_digest: [u8; 32] = payload_digest
        .as_slice()
        .try_into()
        .map_err(|_cause| InnerStop::Malformed(WRONG_LENGTH))?;
    let codec = sealed_storage(storage).map_err(InnerStop::Malformed)?;
    if padded.len() - end != padme(end) - end || padded[end..].iter().any(|byte| *byte != 0) {
        return Err(InnerStop::Malformed(PADDING));
    }
    if inner_type == INNER_EXTERNAL && decoded_length != 0 {
        return Err(InnerStop::Malformed(OUT_OF_RANGE));
    }
    let ordinal = limits.ordinal;
    let decoded = inner_payload(codec, payload, decoded_length, &payload_digest, &mut limits)?;
    let content = inner_content(padded).ok_or(InnerStop::Malformed(WRONG_LENGTH))?;
    match payload_depth(
        inner_type,
        &content,
        &decoded,
        limits.next_id,
        limits.versions,
    ) {
        PayloadDepth::Within => {
            match record_payload_failure(inner_type, &content, &decoded, limits.versions) {
                Some(reason) => Ok(InnerFrame {
                    unfolded: Some(reason),
                    ..inner_frame(inner_type, content, decoded)
                }),
                None => Ok(fold_rules(inner_type, content, decoded, ordinal)),
            }
        }
        PayloadDepth::Failure(reason) => Ok(InnerFrame {
            unfolded: Some(reason),
            ..inner_frame(inner_type, content, decoded)
        }),
        PayloadDepth::Refused => Err(InnerStop::NestingDepth),
        PayloadDepth::Newer => Err(InnerStop::UnsupportedCritical),
    }
}

/// Check the inner payload by steps 1 to 7 of the payload check of P1 (P8 7.2 step 9).
fn inner_payload(
    codec: Option<u64>,
    stored: &[u8],
    decoded_length: u64,
    payload_digest: &[u8; 32],
    limits: &mut InnerLimits<'_>,
) -> Result<Vec<u8>, InnerStop> {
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
    match check_inner(codec, stored, decoded_length, payload_digest) {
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
        PayloadState::Unchecked(PayloadRefusal::UnknownCodec) => Err(InnerStop::UnknownCodec),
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
fn inner_frame(inner_type: u64, content: Vec<u8>, payload: Vec<u8>) -> InnerFrame {
    let (frame_type, detail) = match inner_type {
        INNER_SEALED_MEMBERS => (None, InnerDetail::Members(None)),
        INNER_PACK => (Some(FRAME_PACK), InnerDetail::Plain),
        INNER_EXTERNAL => (Some(FRAME_EXTERNAL), InnerDetail::Plain),
        other => (Some(other), InnerDetail::Plain),
    };
    InnerFrame {
        frame_type,
        content,
        payload,
        detail,
        unfolded: None,
    }
}

/// The inner frame of the inner type `inner_type`, with the rules of step 10 that this reader
/// judges: the shape of a pack (P4-21 and P4-22) and of a sealed member index (P8-43).
fn fold_rules(inner_type: u64, content: Vec<u8>, payload: Vec<u8>, ordinal: u64) -> InnerFrame {
    let mut frame = inner_frame(inner_type, content, payload);
    let judged = match inner_type {
        INNER_PACK => pack_units(&frame.content, &frame.payload).map(InnerDetail::Pack),
        INNER_SEALED_MEMBERS => member_index(&frame.content, &frame.payload, ordinal)
            .map(|index| InnerDetail::Members(Some(index))),
        _ => return frame,
    };
    match judged {
        Ok(detail) => frame.detail = detail,
        Err(reason) => frame.unfolded = Some(reason),
    }
    frame
}

/// The members of the pack of `content` and `payload` (P4-21 and P4-22), or the reason of its
/// `malformed_value`.
fn pack_units(content: &[u8], payload: &[u8]) -> Result<PackUnits, u64> {
    let members = decode_pack(content, payload).map_err(|error| malformed_code(error.reason))?;
    let mut units = Vec::new();
    let mut named = Vec::new();
    for (index, member) in members.iter().enumerate() {
        if member.kind <= BLOB {
            units.push(Unit {
                member: u64::try_from(index).map_err(|_cause| OUT_OF_RANGE)?,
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
    let (Value::Array(fields), _) = first_item(content)? else {
        return Err(WRONG_TYPE);
    };
    let [first, count] = fields.as_slice() else {
        return Err(WRONG_LENGTH);
    };
    let (Some(first), Some(count)) = (uint(first), uint(count)) else {
        return Err(WRONG_TYPE);
    };
    let (list, length) = first_item(payload)?;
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

#[cfg(test)]
mod tests {
    use super::{judge, InnerLimits, InnerStop, Versions};
    use crate::v2::{
        frame::payload_digest,
        payload::{PayloadBudget, ReadCapacity},
        sealing::{
            code::{INCONSISTENT_COUNTS, OUT_OF_RANGE, UNREGISTERED_VALUE, WRONG_TYPE},
            crypto::padme,
        },
    };

    /// `count` one-element arrays around the integer zero.
    fn nested(count: usize) -> Vec<u8> {
        let mut item = vec![0x81; count];
        item.push(0);
        item
    }

    /// The padded plaintext of an inner record of `inner_type` with a stored-plain payload.
    fn plaintext(inner_type: u8, content: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut record = vec![0x86, inner_type];
        record.extend_from_slice(content);
        record.extend(crate::wire::encode(&ciborium::value::Value::from(
            payload.len() as u64,
        )));
        record.extend([0x58, 0x20]);
        record.extend(payload_digest(payload));
        record.extend([0x81, 0x01]);
        record.extend(crate::wire::encode(&ciborium::value::Value::Bytes(
            payload.to_vec(),
        )));
        record.resize(padme(record.len()), 0);
        record
    }

    /// The stop or the step 10 reason of a plaintext read by a reader of registry version 2.
    fn judged(padded: &[u8], segment: u64) -> Result<Option<u64>, InnerStop> {
        let mut budget = PayloadBudget::new(ReadCapacity::default());
        let limits = InnerLimits {
            decoded_bytes_per_frame: 1 << 20,
            budget: &mut budget,
            ordinal: 1,
            versions: Versions { segment, reader: 2 },
            next_id: 0,
        };
        judge(padded, limits).map(|frame| frame.unfolded)
    }

    /// INVARIANT: an inner record with a too-deep item is refused for its depth when no typed
    /// failure precedes that item (P8 7.2, DEPTH): here the content of a type that a reader of
    /// version 2 does not hold, in a segment of version 3.
    #[test]
    fn a_deep_inner_record_is_refused_for_depth() {
        let padded = plaintext(12, &nested(1100), &[0x80]);
        assert_eq!(judged(&padded, 3), Err(InnerStop::NestingDepth));
    }

    /// INVARIANT: a type that only a later registry version holds passes steps 8 and 9 and is
    /// `unsupported_critical`, with its content at the nesting bound (P8-33).
    #[test]
    fn a_newer_inner_type_within_the_bound_is_unsupported_critical() {
        // The content is at depth 2, so 1022 arrays put its integer at depth 1024.
        let padded = plaintext(12, &nested(1022), &[0x80]);
        assert_eq!(judged(&padded, 3), Err(InnerStop::UnsupportedCritical));
    }

    /// INVARIANT: the fields of an inner record are typed before its storage is judged, deep or
    /// not: here a payload that is no byte string, after a storage that the reader does not hold
    /// (P8-32).
    #[test]
    fn a_record_payload_is_typed_before_an_unknown_storage() {
        // Storage tag 9 in segments of the reader's version and of a later one.
        for segment in [2, 3] {
            for payload in [nested(1), nested(1100)] {
                let mut record = vec![0x86, 0x02, 0x82, 0x01, 0x01, 0x00, 0x58, 0x20];
                record.extend([0; 32]);
                record.extend([0x81, 0x09]);
                record.extend(payload);
                record.resize(padme(record.len()), 0);
                assert_eq!(
                    judged(&record, segment),
                    Err(InnerStop::Malformed(WRONG_TYPE)),
                    "segment version {segment}"
                );
            }
        }
    }

    /// INVARIANT: an inner record frame is judged by the checks of a clear frame of its type:
    /// here a `bindings` payload with fewer bindings than its content counts.
    #[test]
    fn an_inner_record_payload_is_judged_as_a_clear_frame_is() {
        assert_eq!(
            judged(&plaintext(6, &[0x81, 0x02], &[0x80]), 2),
            Ok(Some(INCONSISTENT_COUNTS))
        );
    }

    /// INVARIANT: a suppression whose leaf nests past the bound through triples in the inner
    /// payload is refused for its depth (P8 7.2, DEPTH).
    #[test]
    fn a_deep_inner_payload_is_refused_for_depth() {
        let mut payload = vec![0x81, 0x82, 0x01];
        payload.extend([0x82, 0x03, 0x83].repeat(600));
        let padded = plaintext(7, &[0x81, 0x01], &payload);
        assert_eq!(judged(&padded, 2), Err(InnerStop::NestingDepth));
    }

    /// INVARIANT: a value of `inner_content` that step 10 judges stands before the depth refusal
    /// of the decoded payload (P8 7.2, DEPTH): here the member count zero of a pack.
    #[test]
    fn a_content_value_failure_stands_before_a_deep_inner_payload() {
        assert_eq!(
            judged(&plaintext(9, &[0x82, 0x00, 0x00], &nested(1100)), 2),
            Ok(Some(OUT_OF_RANGE))
        );
    }

    /// INVARIANT: the `id_base` of a `terms` record is judged before its order code, so a wrong
    /// one stands before a code of a later version and the frame is not refused for depth (P3 1.4).
    #[test]
    fn the_id_base_of_a_deep_inner_terms_frame_stands_before_a_newer_order() {
        // `id_base` 7 where no id is reserved, and the order code 9 of a later version.
        let content = [0x84, 0x07, 0x81, 0x82, 0x01, 0x01, 0x09, 0x01];
        let mut payload = vec![0x82, 0x81, 0x82, 0x18, 0x63];
        payload.extend(nested(1100));
        assert_eq!(judged(&plaintext(1, &content, &payload), 4), Ok(None));
    }

    /// INVARIANT: a reader of version 3 knows the sealed snapshot, so in a segment of a later
    /// version it is no unknown type that stops the fold (P8 6.8, P8-33).
    #[test]
    fn a_sealed_snapshot_is_no_unknown_type_to_a_reader_of_version_3() {
        let padded = plaintext(11, &[0x80], &[0x82, 0x01, 0x80]);
        let mut budget = PayloadBudget::new(ReadCapacity::default());
        let limits = InnerLimits {
            decoded_bytes_per_frame: 1 << 20,
            budget: &mut budget,
            ordinal: 1,
            versions: Versions {
                segment: 4,
                reader: 3,
            },
            next_id: 0,
        };
        assert_ne!(
            judge(&padded, limits).map(|frame| frame.unfolded),
            Err(InnerStop::UnsupportedCritical)
        );
    }

    /// INVARIANT: a typed failure decided before the first too-deep item stands in place of the
    /// depth refusal, in the inner record, the inner payload and a member index (P1 6.3a,
    /// "Shallow findings").
    #[test]
    fn a_shallow_typed_failure_stands_before_a_deep_inner_item() {
        let mut content = vec![0x81];
        content.extend(nested(1100));
        assert_eq!(
            judged(&plaintext(6, &content, &[0x80]), 2),
            Err(InnerStop::Malformed(WRONG_TYPE)),
            "bindings content"
        );
        // One binding whose leaf has the unregistered tag 9.
        let mut payload = vec![0x81, 0x82, 0x82, 0x09];
        payload.extend(nested(1100));
        assert_eq!(
            judged(&plaintext(6, &[0x81, 0x01], &payload), 2),
            Ok(Some(UNREGISTERED_VALUE)),
            "bindings payload"
        );
        assert_eq!(
            judged(&plaintext(10, &[0x82, 0x00, 0x00], &nested(1100)), 2),
            Ok(Some(crate::v2::sealing::code::WRONG_LENGTH)),
            "member index payload"
        );
    }
}
