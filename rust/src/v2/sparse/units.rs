// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! A query for the units of one digest (P7 section 3.9, THE FRAMES OF THE TARGET and FETCH for the
//! target `unit`).

use super::{
    answer::{AnswerItem, ItemValue, QueryTarget, RangeReason},
    bytes::Fault,
    frames::{read_content_strings, RangeFrame},
    index::MemberClaim,
    Proc,
};
use crate::v2::{
    attachments::{decode_attachment, decode_pack, unit_digest, BLOB, CHUNK, PACK},
    framing::read_head,
};

/// The unit digest, the first element of the `content` record of a `chunk` or `blob` frame, from the
/// head that has been read.
fn content_digest(proc: &Proc<'_, '_>, frame: &RangeFrame) -> Option<[u8; 32]> {
    let content = proc
        .r
        .view(frame.starts[4], frame.content_end - frame.starts[4]);
    let array = read_head(&content, 0).ok()?;
    if array.major != 4 || array.argument == Some(0) {
        return None;
    }
    let bytes = read_head(&content, array.end).ok()?;
    if bytes.major != 2 || bytes.argument != Some(32) || !bytes.shortest {
        return None;
    }
    content.get(bytes.end..bytes.end + 32)?.try_into().ok()
}

/// Answer a query for the units of the target digest.
pub(super) fn fetch(proc: &mut Proc<'_, '_>) -> Result<Vec<AnswerItem>, Fault> {
    let QueryTarget::Unit(digest) = &proc.query.target else {
        return Ok(Vec::new());
    };
    let target: [u8; 32] = digest
        .as_slice()
        .try_into()
        .map_err(|_| Fault::Stop(RangeReason::Query))?;
    let claims = Fault::Stop(RangeReason::IndexClaims);
    let (frame_count, members) = proc.index.as_ref().map_or((0, Vec::new()), |index| {
        (index.frame_count, index.members.clone())
    });
    let mut named = Vec::new();
    for claim in members.into_iter().filter(|claim| claim.digest == target) {
        let kind = proc
            .index
            .as_ref()
            .and_then(|index| index.type_of(claim.ordinary_position));
        if claim.ordinary_position >= frame_count || kind != Some(PACK) {
            return Err(claims);
        }
        named.push(claim);
    }
    let mut frames = Vec::new();
    for kind in [CHUNK, BLOB] {
        let positions = proc
            .index
            .as_ref()
            .map_or_else(Vec::new, |index| index.frames_of_type(kind));
        for k in positions {
            let item = proc.item_of(k)?;
            let frame = proc.covered_head(item, kind, &mut read_content_strings)?;
            if content_digest(proc, &frame) == Some(target) {
                frames.push(k);
            }
        }
    }
    frames.extend(named.iter().map(|claim| claim.ordinary_position));
    frames.sort_unstable();
    frames.dedup();
    let mut items = Vec::new();
    for k in frames {
        let item = proc.item_of(k)?;
        let kind = proc.type_at(k)?;
        let verified = proc.read_covered(item, kind)?;
        items.extend(units_of(item, &verified, &target, &named, k)?);
    }
    Ok(items)
}

/// Verify the units of the digest in one fetched frame and return their items.
fn units_of(
    item: usize,
    frame: &super::frames::Verified,
    target: &[u8; 32],
    named: &[MemberClaim],
    k: u64,
) -> Result<Vec<AnswerItem>, Fault> {
    let payload = Fault::Stop(RangeReason::Payload);
    let contradiction = Fault::Stop(RangeReason::Contradiction);
    let position = item as u64;
    if frame.frame_type != PACK {
        let member = decode_attachment(frame.frame_type, &frame.content, &frame.decoded)
            .map_err(|_| payload)?;
        if member.reference.digest != *target || unit_digest(&frame.decoded) != *target {
            return Err(payload);
        }
        return Ok(vec![AnswerItem {
            position,
            member: None,
            index: 0,
            by_reference: false,
            visibility: None,
            value: ItemValue::Unit(frame.decoded.clone()),
        }]);
    }
    let members = decode_pack(&frame.content, &frame.decoded).map_err(|_| payload)?;
    let mut claimed = Vec::new();
    for claim in named.iter().filter(|claim| claim.ordinary_position == k) {
        let member = usize::try_from(claim.member_index)
            .ok()
            .and_then(|index| members.get(index))
            .ok_or(contradiction)?;
        if !matches!(member.kind, CHUNK | BLOB) || member.reference.digest != *target {
            return Err(contradiction);
        }
        claimed.push(claim.member_index);
    }
    for (index, member) in members.iter().enumerate() {
        if matches!(member.kind, CHUNK | BLOB)
            && member.reference.digest == *target
            && !claimed.contains(&(index as u64))
        {
            return Err(contradiction);
        }
    }
    let mut items = Vec::new();
    for index in claimed {
        let member = &members[usize::try_from(index).map_err(|_| contradiction)?];
        if unit_digest(member.bytes) != *target {
            return Err(payload);
        }
        items.push(AnswerItem {
            position,
            member: Some(index),
            index: 0,
            by_reference: false,
            visibility: None,
            value: ItemValue::Unit(member.bytes.to_vec()),
        });
    }
    items.sort_by_key(|item| item.member);
    Ok(items)
}
