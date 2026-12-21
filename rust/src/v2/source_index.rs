// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The source indexes of P5 4.7: the grammar of a `source_index` content record and payload, which
//! `R11` admits (P5-23g), and the claim that `R19` compares (P5-23h).

use std::collections::{BTreeMap, BTreeSet};

use super::{summary::ClaimVerdict, Decoder, HeaderError, MalformedReason};

/// The last `source_index_family`, `source_index_revision` and `summary_law` codes (P2 9b).
const LAST_FAMILY: u64 = 6;
const LAST_REVISION: u64 = 1;
const LAST_LAW: u64 = 2;
/// The family whose keys hold an ordered value of 17 bytes (P5 4.7, Revision 1 keys).
pub(super) const TYPED_VALUE: u64 = 6;
const KEY_BYTES: usize = 32;
const TYPED_KEY_BYTES: usize = 17;

/// The claim of one admitted `source_index` and its verdict after the comparison of `R19`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SourceIndexClaim {
    /// The ordinal of the segment that holds the index.
    pub segment: usize,
    /// The position of the index frame in its segment.
    pub position: usize,
    /// The `source_index_family` of the index.
    pub family: u64,
    /// The verdict of the claim that the postings are exactly those of the covered records.
    pub verdict: ClaimVerdict,
}

/// The postings of a `source_index` by the ordinary position of the frame: the set of its keys
/// with the ordinals of the source records that they name.
pub(super) type Postings = BTreeMap<u64, BTreeSet<(Vec<u8>, u64)>>;

/// The content record of a `source_index`: the family and the covered interval (P5-23g).
#[derive(Clone, Copy, Debug)]
pub(super) struct Content {
    pub(super) family: u64,
    pub(super) first: u64,
    pub(super) count: u64,
}

/// Check the content record of a `source_index` in field order: the codes of the family, the
/// revision and the law, then the interval against `ordinary`, the ordinary position of the
/// index (P5-23g).
///
/// # Errors
///
/// Returns `unregistered_value` for a code outside the registry and `out_of_range` for a zero
/// length or an interval that ends after the index.
pub(super) fn check_content(content: &[u8], ordinary: u64) -> Result<Content, HeaderError> {
    let mut cursor = Decoder::new(content, 0);
    cursor.record(5)?;
    let family = cursor.code(LAST_FAMILY)?;
    cursor.code(LAST_REVISION)?;
    cursor.code(LAST_LAW)?;
    let first = cursor.uint()?;
    let count = cursor.uint()?;
    if count == 0 || first > ordinary || count > ordinary - first {
        return Err(HeaderError {
            reason: MalformedReason::OutOfRange,
            offset: 0,
        });
    }
    Ok(Content {
        family,
        first,
        count,
    })
}

/// The length of the deterministic encoding of the unsigned integer `value`.
const fn uint_length(value: u64) -> u64 {
    match value {
        0..=23 => 1,
        24..=255 => 2,
        256..=65_535 => 3,
        65_536..=4_294_967_295 => 5,
        _ => 9,
    }
}

/// The ordinals of one group from the differences that follow `base` (P5-23g, "sparse"): each
/// difference is positive, and a list is written only when it is not longer than the bitmap.
fn sparse(cursor: &mut Decoder<'_>, base: u64) -> Result<Vec<u64>, HeaderError> {
    let count = cursor.list_len()?;
    let mut size = uint_length(count as u64);
    let mut ordinals = vec![base];
    let mut last = base;
    for _ in 0..count {
        let unordered = cursor.error(MalformedReason::UnorderedOrRepeated);
        let refused = cursor.error(MalformedReason::OutOfRange);
        let difference = cursor.uint()?;
        if difference == 0 {
            return Err(unordered);
        }
        last = last.checked_add(difference).ok_or(refused)?;
        size += uint_length(difference);
        ordinals.push(last);
    }
    let bytes = (last - base) / 8 + 1;
    if uint_length(bytes) + bytes < size {
        return Err(cursor.error(MalformedReason::NotDeterministic));
    }
    Ok(ordinals)
}

/// The ordinals of one group from its bitmap (P5-23g, "dense"): bit `j` of the bytes names
/// `base + j`; the bitmap holds bit zero and ends in a nonzero byte, and is written only when it
/// is shorter than the size.
fn dense(cursor: &mut Decoder<'_>, base: u64) -> Result<Vec<u64>, HeaderError> {
    let undetermined = cursor.error(MalformedReason::NotDeterministic);
    let bitmap = cursor.byte_string(None)?;
    if bitmap.first().is_none_or(|first| first & 1 == 0) || bitmap.last() == Some(&0) {
        return Err(undetermined);
    }
    let refused = cursor.error(MalformedReason::OutOfRange);
    let mut ordinals = Vec::new();
    let mut size = 0;
    let mut last = base;
    for (at, byte) in bitmap.iter().enumerate() {
        for bit in 0..8_u64 {
            if byte & (1 << bit) == 0 {
                continue;
            }
            let ordinal = base.checked_add(at as u64 * 8 + bit).ok_or(refused)?;
            if !ordinals.is_empty() {
                size += uint_length(ordinal - last);
            }
            last = ordinal;
            ordinals.push(ordinal);
        }
    }
    size += uint_length(ordinals.len() as u64 - 1);
    if uint_length(bitmap.len() as u64) + bitmap.len() as u64 >= size {
        return Err(undetermined);
    }
    Ok(ordinals)
}

/// Check the decoded payload of a `source_index` of `family` that covers `count` ordinary positions
/// from `first` (P5-23g): groups in strictly increasing order of key then position, each position
/// inside the interval, each group a base and its ordinals in the one representation that is
/// shorter.
///
/// # Errors
///
/// Returns `wrong_length` for a key of another length, `out_of_range` for a position outside the
/// interval or an ordinal beyond 64 bits, `unordered_or_repeated` for the order of the groups or a
/// zero difference, and `not_deterministic` for a representation that is not the one written.
pub(super) fn check_payload(
    payload: &[u8],
    family: u64,
    first: u64,
    count: u64,
) -> Result<Postings, HeaderError> {
    let mut cursor = Decoder::new(payload, 0);
    let mut postings = Postings::new();
    let mut previous: Option<(&[u8], u64)> = None;
    let key_bytes = if family == TYPED_VALUE {
        TYPED_KEY_BYTES
    } else {
        KEY_BYTES
    };
    for _ in 0..cursor.list_len()? {
        cursor.record(5)?;
        let key = cursor.byte_string(Some(key_bytes))?;
        let refused = cursor.error(MalformedReason::OutOfRange);
        let unordered = cursor.error(MalformedReason::UnorderedOrRepeated);
        let position = cursor.uint()?;
        if position < first || position - first >= count {
            return Err(refused);
        }
        if previous.is_some_and(|(last, at)| (last, at) >= (key, position)) {
            return Err(unordered);
        }
        previous = Some((key, position));
        let base = cursor.uint()?;
        let ordinals = if cursor.boolean()? {
            dense(&mut cursor, base)?
        } else {
            sparse(&mut cursor, base)?
        };
        let keys = postings.entry(position).or_default();
        keys.extend(ordinals.into_iter().map(|ordinal| (key.to_vec(), ordinal)));
    }
    cursor.end()?;
    Ok(postings)
}
