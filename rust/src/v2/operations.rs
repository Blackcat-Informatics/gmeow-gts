// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The inert P12 frames that a generic read judges at `R11` (P12-4, P12-9): the content record and
//! decoded payload of a `state_page` and of an `executable`. No check here unlocks a slot, resolves
//! a pin or runs a guest.

use std::collections::HashSet;

use super::{frame::EXECUTABLE, Decoder, HeaderError, MalformedReason};

/// The ceiling of a descriptor, in bytes (P12-2).
const DESCRIPTOR_LIMIT: usize = 1 << 20;
/// The ceiling of the members of a list or set (P12-9).
const MEMBER_LIMIT: u64 = 1024;
/// The longest label, in bytes (P12-1).
const LABEL_BYTES: usize = 255;
/// The longest asset or operation IRI, in bytes (P12-1).
const IRI_BYTES: usize = 4096;
/// The last revision of a `state_page` and of an `executable` that a reader of registry version 3
/// reads.
const LAST_PAGE_REVISION: u64 = 2;
const LAST_EXECUTABLE_REVISION: u64 = 1;
const LAST_BANK: u64 = 1;
const LAST_COORDINATE: u64 = 4096;
const MIN_SLOT: u64 = 9;
const MAX_SLOT: u64 = 65872;
const MAX_PARAMETER_WIDTH: u64 = 65536;
const OBJECT_WIDTH: u64 = 32;
/// The parameter types of an `executable` (P12-9): the types of P12 section 2 except `enum`.
const PARAMETER_TYPES: [&str; 4] = ["int", "uint", "bytes", "object"];
const INTEGER_WIDTHS: [u64; 4] = [1, 2, 4, 8];

/// A pin, the pair of a P4 qualified name under algorithm 1 and a byte length (P12-1).
fn pin(cursor: &mut Decoder<'_>) -> Result<(), HeaderError> {
    cursor.record(2)?;
    cursor.record(2)?;
    let refused = cursor.error(MalformedReason::OutOfRange);
    if cursor.uint()? != 1 {
        return Err(refused);
    }
    cursor.fixed::<32>()?;
    cursor.uint()?;
    Ok(())
}

/// A label or an IRI: nonempty text of at most `limit` bytes, which the caller compares bytewise.
fn label<'a>(cursor: &mut Decoder<'a>, limit: usize) -> Result<&'a str, HeaderError> {
    let refused = cursor.error(MalformedReason::OutOfRange);
    let text = cursor.text()?;
    if text.is_empty() || text.len() > limit {
        return Err(refused);
    }
    Ok(text)
}

/// An asset: an IRI and the pin of its bytes.
fn asset(cursor: &mut Decoder<'_>) -> Result<(), HeaderError> {
    cursor.record(2)?;
    label(cursor, IRI_BYTES)?;
    pin(cursor)
}

/// The count of a list or set, at most the member ceiling.
fn members(cursor: &mut Decoder<'_>) -> Result<u64, HeaderError> {
    let refused = cursor.error(MalformedReason::OutOfRange);
    let count = cursor.head(4)?;
    if count > MEMBER_LIMIT {
        return Err(refused);
    }
    Ok(count)
}

/// A set of labels in strictly increasing order of their encodings.
fn labels(cursor: &mut Decoder<'_>) -> Result<(), HeaderError> {
    let mut previous: Option<&[u8]> = None;
    for _ in 0..members(cursor)? {
        let start = cursor.offset;
        let unordered = cursor.error(MalformedReason::UnorderedOrRepeated);
        label(cursor, LABEL_BYTES)?;
        let encoded = &cursor.bytes[start..cursor.offset];
        if previous.is_some_and(|last| last >= encoded) {
            return Err(unordered);
        }
        previous = Some(encoded);
    }
    Ok(())
}

/// The definition pin of a state page. Its algorithm is a code of the registry, judged as the one
/// of any qualified name is, before the digest whose length the algorithm fixes.
fn page_pin(cursor: &mut Decoder<'_>) -> Result<(), HeaderError> {
    cursor.record(2)?;
    cursor.record(2)?;
    cursor.code(1)?;
    cursor.fixed::<32>()?;
    cursor.uint()?;
    Ok(())
}

/// A list of parameter records with distinct names (P12-9).
fn parameters(cursor: &mut Decoder<'_>) -> Result<(), HeaderError> {
    let mut names = HashSet::new();
    for _ in 0..members(cursor)? {
        cursor.record(4)?;
        let repeated = cursor.error(MalformedReason::UnorderedOrRepeated);
        if !names.insert(label(cursor, LABEL_BYTES)?) {
            return Err(repeated);
        }
        let forbidden = cursor.error(MalformedReason::ForbiddenCombination);
        let kind = label(cursor, LABEL_BYTES)?;
        if !PARAMETER_TYPES.contains(&kind) {
            return Err(forbidden);
        }
        label(cursor, LABEL_BYTES)?;
        let refused = cursor.error(MalformedReason::OutOfRange);
        let width = cursor.uint()?;
        let fits = match kind {
            "object" => width == OBJECT_WIDTH,
            "bytes" => (1..=MAX_PARAMETER_WIDTH).contains(&width),
            _ => INTEGER_WIDTHS.contains(&width),
        };
        if !fits {
            return Err(refused);
        }
    }
    Ok(())
}

/// A list of field grants `[field, first, count]` in increasing order of field and first index,
/// with disjoint ranges within one field (P12-9).
fn grants(cursor: &mut Decoder<'_>) -> Result<(), HeaderError> {
    let mut end = (0_u64, 0_u128);
    for _ in 0..members(cursor)? {
        cursor.record(3)?;
        let unordered = cursor.error(MalformedReason::UnorderedOrRepeated);
        let field = cursor.positive()?;
        let first = u128::from(cursor.uint()?);
        if (field, first) < end {
            return Err(unordered);
        }
        end = (field, first + u128::from(cursor.positive()?));
    }
    Ok(())
}

/// The single descriptor record of an `executable` (P12-9), fields in order.
fn descriptor(payload: &[u8]) -> Result<(), HeaderError> {
    if payload.len() > DESCRIPTOR_LIMIT {
        return Err(HeaderError {
            reason: MalformedReason::OutOfRange,
            offset: 0,
        });
    }
    let mut cursor = Decoder::new(payload, 0);
    cursor.record(15)?;
    label(&mut cursor, IRI_BYTES)?;
    asset(&mut cursor)?;
    label(&mut cursor, LABEL_BYTES)?;
    label(&mut cursor, LABEL_BYTES)?;
    cursor.positive()?;
    asset(&mut cursor)?;
    pin(&mut cursor)?;
    pin(&mut cursor)?;
    parameters(&mut cursor)?;
    parameters(&mut cursor)?;
    labels(&mut cursor)?;
    grants(&mut cursor)?;
    grants(&mut cursor)?;
    labels(&mut cursor)?;
    cursor.record(5)?;
    for _ in 0..5 {
        cursor.uint()?;
    }
    cursor.end()
}

/// The failure of the descriptor of an `executable` (P12-9) that the bytes before `cutoff`, the
/// first too-deep item of `payload`, decide (P1 6.3a, "Shallow findings"). The size ceiling is
/// judged on the whole payload, whose length is known.
pub(super) fn shallow_descriptor_failure(payload: &[u8], cutoff: usize) -> Option<HeaderError> {
    if payload.len() > DESCRIPTOR_LIMIT {
        return descriptor(payload).err();
    }
    descriptor(&payload[..cutoff])
        .err()
        .filter(|failure| failure.offset < cutoff)
}

/// The revision of an `executable`, the one value of its content record `[revision]` (P12-4):
/// `out_of_range` outside the supported range, and `unregistered_value` above it in a segment of a
/// later registry version than the reader's (`newer`).
///
/// # Errors
///
/// Returns that reason, or the failure of the record itself.
pub(super) fn check_executable_revision(content: &[u8], newer: bool) -> Result<(), HeaderError> {
    let mut cursor = Decoder::new(content, 0);
    cursor.record(1)?;
    revision(&mut cursor, LAST_EXECUTABLE_REVISION, newer)
}

/// Read a revision from 1 to `last`.
fn revision(cursor: &mut Decoder<'_>, last: u64, newer: bool) -> Result<(), HeaderError> {
    let unregistered = cursor.error(MalformedReason::UnregisteredValue);
    let refused = cursor.error(MalformedReason::OutOfRange);
    let revision = cursor.uint()?;
    if revision == 0 || revision > last {
        return Err(if newer && revision > last {
            unregistered
        } else {
            refused
        });
    }
    Ok(())
}

/// The `R11` checks of a `state_page` or an `executable` whose envelope has passed `R4` (P12-4):
/// the revision first, then for a page the release, definition pin, bank, coordinate and slot
/// length against the decoded length, and for an executable the descriptor. `newer` is whether the
/// segment is of a later registry version than the reader's, whose revision above the supported
/// range is `unregistered_value`, which P2-62 judges, and not `out_of_range`.
///
/// # Errors
///
/// Returns the first violation: `out_of_range` for a bound or a revision, `inconsistent_counts`
/// for a slot length that is not the decoded length, `unordered_or_repeated` for an order or a
/// repeat and `forbidden_combination` for any other local violation.
pub(super) fn check(
    frame_type: u64,
    content: &[u8],
    payload: &[u8],
    newer: bool,
) -> Result<(), HeaderError> {
    let executable = frame_type == EXECUTABLE;
    let mut cursor = Decoder::new(content, 0);
    cursor.record(if executable { 1 } else { 6 })?;
    let last = if executable {
        LAST_EXECUTABLE_REVISION
    } else {
        LAST_PAGE_REVISION
    };
    revision(&mut cursor, last, newer)?;
    if executable {
        return descriptor(payload);
    }
    cursor.fixed::<32>()?;
    page_pin(&mut cursor)?;
    let bounded = |cursor: &mut Decoder<'_>, least: u64, greatest: u64| {
        let refused = cursor.error(MalformedReason::OutOfRange);
        let value = cursor.uint()?;
        if (least..=greatest).contains(&value) {
            Ok(value)
        } else {
            Err(refused)
        }
    };
    bounded(&mut cursor, 0, LAST_BANK)?;
    bounded(&mut cursor, 0, LAST_COORDINATE)?;
    let inconsistent = cursor.error(MalformedReason::InconsistentCounts);
    let length = bounded(&mut cursor, MIN_SLOT, MAX_SLOT)?;
    if usize::try_from(length).ok() != Some(payload.len()) {
        return Err(inconsistent);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use ciborium::value::Value;

    use super::{check, MalformedReason};
    use crate::{v2::frame::STATE_PAGE, wire::encode};

    fn page(revision: u64, bank: u64, coordinate: u64, slot: u64) -> Vec<u8> {
        let pin = Value::Array(vec![
            Value::Array(vec![Value::from(1), Value::Bytes(vec![0; 32])]),
            Value::from(7),
        ]);
        encode(&Value::Array(vec![
            Value::from(revision),
            Value::Bytes(vec![1; 32]),
            pin,
            Value::from(bank),
            Value::from(coordinate),
            Value::from(slot),
        ]))
    }

    fn reason(content: &[u8], payload: &[u8], newer: bool) -> Option<MalformedReason> {
        check(STATE_PAGE, content, payload, newer)
            .err()
            .map(|error| error.reason)
    }

    /// INVARIANT: a `state_page` is judged by revision, bank, coordinate and slot length against the
    /// decoded length, in field order (P12-4).
    #[test]
    fn a_state_page_is_judged_in_field_order_against_its_decoded_length() {
        let slot = vec![0_u8; 9];
        assert_eq!(reason(&page(2, 1, 4096, 9), &slot, false), None);
        assert_eq!(
            reason(&page(3, 0, 0, 9), &slot, false),
            Some(MalformedReason::OutOfRange)
        );
        assert_eq!(
            reason(&page(3, 0, 0, 9), &slot, true),
            Some(MalformedReason::UnregisteredValue)
        );
        assert_eq!(
            reason(&page(1, 2, 0, 9), &slot, false),
            Some(MalformedReason::OutOfRange)
        );
        assert_eq!(
            reason(&page(1, 0, 4097, 9), &slot, false),
            Some(MalformedReason::OutOfRange)
        );
        assert_eq!(
            reason(&page(1, 0, 0, 10), &slot, false),
            Some(MalformedReason::InconsistentCounts)
        );
    }
}
