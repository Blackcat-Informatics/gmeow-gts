// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The segment summaries of P5 4.5: the grammar of a `summary` payload, the membership filter that
//! it carries and the verdict of each claim after the comparison of `R19` (P5-23c).

use sha2::{Digest, Sha256};

use super::{
    rdf::{read_value, ValueKey},
    Decoder, HeaderError, MalformedReason,
};

/// The largest decoded payload of a `summary`, in bytes (P5 4.5).
const PAYLOAD_LIMIT: usize = 65_536;
const MIN_FILTER_BITS: u64 = 8;
const MAX_FILTER_BITS: u64 = 524_288;
const MAX_HASHES: u64 = 8;
const SEED_BYTES: usize = 8;
/// The `summary_kind` codes `value_range` and `membership`, and the last `summary_law` code.
const VALUE_RANGE: u64 = 1;
const LAST_KIND: u64 = 2;
/// The number of fields of an entry: its kind, its law and its body.
const ENTRY_FIELDS: u64 = 3;
const LAST_LAW: u64 = 2;
/// The last `value_kind` that a range bounds: `bool`, `uint`, `int` and `time` (P5 4.5).
const LAST_RANGE_KIND: u8 = 4;

/// The verdict of one claim of a summary after the comparison of `R19` (P5-23c).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClaimVerdict {
    /// The comparison held. The claim speaks for the covered frames of its summary.
    Verified,
    /// The comparison was unavailable. The claim answers nothing and gives no finding.
    Unverified,
    /// The comparison failed. The claim is used for nothing and gives `index_claim_failed`.
    Contradicted,
}

/// The claims of one admitted summary and their verdicts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SummaryClaims {
    /// The ordinal of the segment that holds the summary.
    pub segment: usize,
    /// The position of the summary frame in its segment.
    pub position: usize,
    /// The verdict of the `value_range` claim, or `None` when the summary states none.
    pub range: Option<ClaimVerdict>,
    /// The verdict of the `membership` claim, or `None` when the summary states none.
    pub membership: Option<ClaimVerdict>,
}

/// The `value_range` entry of a summary: the predicate term id, the common `value_kind` of the
/// bounds and the least and greatest value (P5 4.5, item 1).
#[derive(Clone, Debug)]
pub(super) struct ValueRange {
    pub(super) predicate: u64,
    pub(super) kind: u8,
    pub(super) low: ValueKey,
    pub(super) high: ValueKey,
}

/// The `membership` entry of a summary: the filter over the digests of term occurrences.
#[derive(Clone, Copy, Debug)]
pub(super) struct Filter<'a> {
    hashes: u64,
    seed: &'a [u8],
    bits: &'a [u8],
}

impl Filter<'_> {
    /// Test the digest `digest` with the positions of P5-23b: positive exactly when every selected
    /// bit is set.
    pub(super) fn contains(&self, digest: &[u8; 32]) -> bool {
        // INVARIANT: the grammar bounds the filter to 65536 bytes, so its bit count fits in `u64`.
        let modulus = self.bits.len() as u64 * 8;
        (0..self.hashes).all(|index| {
            let mut hash = Sha256::new();
            hash.update([u8::try_from(index).unwrap_or(u8::MAX)]);
            hash.update(self.seed);
            hash.update(digest);
            // The 32 output bytes are one unsigned big-endian integer taken modulo `bits`.
            let position = hash.finalize().iter().fold(0_u64, |rest, &byte| {
                ((rest << 8) | u64::from(byte)) % modulus
            });
            let byte = self.bits[usize::try_from(position / 8).unwrap_or(usize::MAX)];
            byte & (1 << (position % 8)) != 0
        })
    }
}

/// The entries of a `summary` payload.
#[derive(Debug, Default)]
pub(super) struct Payload<'a> {
    pub(super) range: Option<ValueRange>,
    pub(super) membership: Option<Filter<'a>>,
}

/// The `value_range` fields: the predicate, the datatype of the bounds and the two endpoints.
fn range(cursor: &mut Decoder<'_>) -> Result<ValueRange, HeaderError> {
    let predicate = cursor.uint()?;
    let datatype = cursor.text()?;
    let forbidden = cursor.error(MalformedReason::ForbiddenCombination);
    let (_, low_datatype, low) = read_value(cursor)?;
    if low.kind() > LAST_RANGE_KIND || low_datatype != datatype {
        return Err(forbidden);
    }
    let forbidden = cursor.error(MalformedReason::ForbiddenCombination);
    let decreasing = cursor.error(MalformedReason::OutOfRange);
    let (_, _, high) = read_value(cursor)?;
    if high.kind() != low.kind() {
        return Err(forbidden);
    }
    if high < low {
        return Err(decreasing);
    }
    Ok(ValueRange {
        predicate,
        kind: low.kind(),
        low,
        high,
    })
}

/// The `membership` fields: the bit count, the hash count, the seed and the filter.
fn filter<'a>(cursor: &mut Decoder<'a>) -> Result<Filter<'a>, HeaderError> {
    let refused = cursor.error(MalformedReason::OutOfRange);
    let bits = cursor.uint()?;
    if !(MIN_FILTER_BITS..=MAX_FILTER_BITS).contains(&bits) || bits % 8 != 0 {
        return Err(refused);
    }
    let refused = cursor.error(MalformedReason::OutOfRange);
    let hashes = cursor.uint()?;
    if !(1..=MAX_HASHES).contains(&hashes) {
        return Err(refused);
    }
    let seed = cursor.byte_string(Some(SEED_BYTES))?;
    // INVARIANT: `bits` is at most 524288, so the byte count fits in `usize`.
    let bits = cursor.byte_string(Some(usize::try_from(bits / 8).unwrap_or(usize::MAX)))?;
    Ok(Filter { hashes, seed, bits })
}

/// Check the decoded payload of a `summary` (P5 4.5): at most 65536 bytes, one or two entries in
/// strictly increasing kind order, and the constraints of each entry in field order.
///
/// # Errors
///
/// Returns the first violation: `out_of_range` for a payload above the limit, a bound or a
/// decreasing pair, `wrong_length` for a count or a length, `unordered_or_repeated` for the order
/// of the kinds, `forbidden_combination` for a kind or a datatype that a range excludes, and
/// `unregistered_value` for a kind or a law outside the registry.
pub(super) fn check_payload(payload: &[u8]) -> Result<Payload<'_>, HeaderError> {
    check_prefix(payload, payload.len())
}

/// Check `payload`, the first bytes of a decoded payload of `length` bytes, as [`check_payload`]
/// does. The size limit is that of the whole payload.
///
/// # Errors
///
/// Returns the first violation, whose offset is the end of `payload` when it needs a later byte.
pub(super) fn check_prefix(payload: &[u8], length: usize) -> Result<Payload<'_>, HeaderError> {
    if length > PAYLOAD_LIMIT {
        return Err(HeaderError {
            reason: MalformedReason::OutOfRange,
            offset: 0,
        });
    }
    let mut cursor = Decoder::new(payload, 0);
    let wrong_length = cursor.error(MalformedReason::WrongLength);
    let entries = cursor.head(4)?;
    if !(1..=2).contains(&entries) {
        return Err(wrong_length);
    }
    let mut found = Payload::default();
    let mut previous = 0;
    for _ in 0..entries {
        // The kind is the tag of the entry, so it is read before the length is judged (P1-9).
        let wrong_length = cursor.error(MalformedReason::WrongLength);
        let fields = cursor.head(4)?;
        if fields == 0 {
            return Err(wrong_length);
        }
        let unordered = cursor.error(MalformedReason::UnorderedOrRepeated);
        let kind = cursor.code(LAST_KIND)?;
        if fields != ENTRY_FIELDS {
            return Err(wrong_length);
        }
        if kind <= previous {
            return Err(unordered);
        }
        previous = kind;
        cursor.code(LAST_LAW)?;
        cursor.record(4)?;
        if kind == VALUE_RANGE {
            found.range = Some(range(&mut cursor)?);
        } else {
            found.membership = Some(filter(&mut cursor)?);
        }
    }
    cursor.end()?;
    Ok(found)
}

/// The content record of a `summary`: the first ordinary position that it covers and the number of
/// positions (P5-23a).
///
/// # Errors
///
/// Returns the failure of a field of the record.
pub(super) fn check_content(content: &[u8]) -> Result<(u64, u64), HeaderError> {
    let mut cursor = Decoder::new(content, 0);
    cursor.record(2)?;
    Ok((cursor.uint()?, cursor.uint()?))
}
