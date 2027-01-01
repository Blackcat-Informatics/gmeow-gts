// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The first typed failure of a CBOR payload that is decided before a given byte (P1 6.3a,
//! "Shallow findings"). The walks read no state of the file and change nothing: they are judges of
//! the grammar of one decoded payload.

use super::{
    attachments::{check_content, decode_external, BLOB, EXTERNAL},
    frame::{
        holds_string_index, holds_structural_index, last_frame_type, EXECUTABLE, SNAPSHOT,
        SOURCE_INDEX, STATE_PAGE, STRING_INDEX, STRUCTURAL_INDEX, STRUCTURAL_REGISTRY_VERSION,
        SUMMARY,
    },
    operations,
    rdf::terms_content,
    string_index, summary, Decoder, HeaderError, MalformedReason,
};

pub(super) const BINDINGS: u64 = 6;
pub(super) const SUPPRESSION: u64 = 7;
pub(super) const TERMS: u64 = 1;
const ROWS: u64 = 2;
const EMPTY_GRAPHS: u64 = 5;
const RECIPE: u64 = 10;
const VALUE: u64 = 11;
const PACK: u64 = 13;
const INDEX: u64 = 15;
const OLDEST_SECOND: i128 = -62_135_596_800;
const LATEST_SECOND: i128 = 253_402_300_799;
const MAX_NANOSECOND: u64 = 999_999_999;
const BLOCK_SIZES: [u64; 7] = [4, 7, 2, 4, 6, 2, 3];

/// The first typed failure of the grammar of a CBOR payload (terms, rows, bindings, suppression,
/// recipe, value, pack and index frames) at a byte offset before `cutoff`, with the reason and the
/// payload-relative offset the grammar decides it at. The walk reads the records only and stops at
/// `cutoff`: a read that needs bytes at or after it ends the walk without a finding. A code that
/// the segment's version does not hold is judged by P1 2.7 against the reader's version `reader`
/// (see [`unknown_code`]). `content` is the content record of the frame: a failure of its values is
/// decided before any payload byte and is reported at offset 0. The checks that need the whole
/// payload (the count of records, the pairs of triple leaves) are not part of it.
///
/// In a segment above the reader's version, a value that the reader does not know is returned at its
/// place as `unregistered_value`, and [`later_value`] tells it from a malformed one (P2-62). Such a
/// value is no failure of its own, so it does not replace the refusal of a payload that is cut off
/// (P1 6.3a), and the checker of the index judges the one of an index.
pub(super) fn typed_failure(
    frame_type: u64,
    decoded: &[u8],
    content: &[u8],
    cutoff: usize,
    registry: u64,
    reader: u64,
) -> Option<HeaderError> {
    let undecided = registry > reader
        && (cutoff < decoded.len() || matches!(frame_type, INDEX | STRUCTURAL_INDEX));
    first_failure(frame_type, decoded, content, cutoff, registry, reader)
        .filter(|&failure| !(undecided && later_value(frame_type, content, decoded, failure)))
}

/// The first failure of the walk of [`typed_failure`], an unknown value of a later version included.
fn first_failure(
    frame_type: u64,
    decoded: &[u8],
    content: &[u8],
    cutoff: usize,
    registry: u64,
    reader: u64,
) -> Option<HeaderError> {
    if let Some(failure) = content_failure(frame_type, content, registry, reader) {
        return Some(HeaderError {
            offset: 0,
            ..failure
        });
    }
    let prefix = &decoded[..cutoff.min(decoded.len())];
    let complete = cutoff >= decoded.len();
    // INVARIANT: each item before `cutoff` is complete up to it, so a judge of the cut payload runs
    // out of bytes only at `cutoff` itself, and a failure at an earlier offset is decided.
    let stands = |failure: &HeaderError| complete || failure.offset < cutoff;
    let mut walk = RecordWalk::new(prefix, registry, reader);
    let walked = match frame_type {
        SUMMARY if holds_structural_index(registry, reader) => {
            return summary::check_prefix(prefix, decoded.len())
                .err()
                .filter(stands)
        }
        STRING_INDEX if holds_string_index(registry, reader) => {
            return string_index::check_payload(prefix).err().filter(stands)
        }
        // A descriptor that holds no too-deep item is judged whole in the content phase.
        EXECUTABLE if holds_structural_index(registry, reader) && !complete => {
            return operations::shallow_descriptor_failure(decoded, cutoff)
        }
        SNAPSHOT if holds_structural_index(registry, reader) => {
            return snapshot_failure(prefix).filter(stands)
        }
        _ => walk.payload(frame_type)?,
    };
    match walked {
        Err(WalkStop::Failure(failure)) => Some(failure),
        // A byte after the one item of the payload stands before the too-deep item, and before the
        // counts, which need the whole payload.
        Ok(()) if !complete => Some(walk.trailing()),
        Err(WalkStop::Silent) | Ok(()) => None,
    }
}

/// Whether the count of a content record is below its least value, which is judged before the
/// payload: `entry_count` of a recipe (P4-16) and of a value (P4-17).
fn short_count(frame_type: u64, content: &[u8]) -> bool {
    let (arity, least) = if frame_type == RECIPE { (4, 2) } else { (3, 1) };
    let mut fields = Decoder::new(content, 0);
    let mut count = || {
        fields.record(arity)?;
        for _ in 1..arity {
            fields.closed_item()?;
        }
        fields.uint()
    };
    count().is_ok_and(|count| count < least)
}

/// The first failure of a value of the content record of a frame of `frame_type`, with its offset in
/// the record; a type without a rule on the values of its record has none. The `id_base` of a
/// `terms` record is compared with the expected base by the caller that knows it (P3-6).
fn content_failure(
    frame_type: u64,
    content: &[u8],
    registry: u64,
    reader: u64,
) -> Option<HeaderError> {
    let mut record = RecordWalk::new(content, registry, reader);
    let walked = match frame_type {
        TERMS => {
            let base = stated_base(content)?;
            return terms_content(content, u128::from(base)).err();
        }
        ROWS..=EMPTY_GRAPHS => record.rows_content(frame_type),
        PACK => record.pack_content(),
        RECIPE | VALUE => {
            return check_content(frame_type, content).err().or_else(|| {
                short_count(frame_type, content).then_some(HeaderError {
                    reason: MalformedReason::OutOfRange,
                    offset: 0,
                })
            })
        }
        BLOB => return check_content(frame_type, content).err(),
        EXTERNAL => return decode_external(content).err(),
        STRING_INDEX if holds_string_index(registry, reader) => {
            return string_index::check_content(content).err()
        }
        EXECUTABLE if holds_structural_index(registry, reader) => {
            return operations::check_executable_revision(content, registry > reader).err()
        }
        _ => return None,
    };
    match walked {
        Err(WalkStop::Failure(failure)) => Some(failure),
        Err(WalkStop::Silent) | Ok(()) => None,
    }
}

/// The `id_base` that the content record of a `terms` frame states.
fn stated_base(content: &[u8]) -> Option<u64> {
    let mut record = Decoder::new(content, 0);
    record.record(4).and_then(|()| record.uint()).ok()
}

/// Whether the content record of a `terms` frame states an id base other than `expected_base`
/// (P3-6).
pub(super) fn id_base_differs(content: &[u8], expected_base: u128) -> bool {
    stated_base(content).is_some_and(|base| u128::from(base) != expected_base)
}

/// The first failure of the decoded payload of a `snapshot`, `E([role, body])` (P10 4.1): exactly
/// one two-element record, a role from 1 to 3 (`unregistered_value` otherwise) and one item of the
/// closed grammar of P1 1.1 as its body, with nothing after it (`wrong_length`). When an item is too
/// deep, `prefix` ends at its first byte, and the caller keeps each violation that the bytes before
/// it decide (P1 6.3a).
fn snapshot_failure(prefix: &[u8]) -> Option<HeaderError> {
    let mut walk = Decoder::new(prefix, 0);
    let mut judge = || {
        walk.record(2)?;
        let unregistered = walk.error(MalformedReason::UnregisteredValue);
        if !(1..=3).contains(&walk.uint()?) {
            return Err(unregistered);
        }
        walk.closed_item()?;
        walk.end()
    };
    judge().err()
}

/// How the walk of a payload ends early.
enum WalkStop {
    /// A typed failure (P1 6.3) at an offset before the end of the readable bytes.
    Failure(HeaderError),
    /// The walk needs a byte that it cannot read, or meets a code that it cannot judge (P1 2.7).
    Silent,
}

struct RecordWalk<'a> {
    data: &'a [u8],
    offset: usize,
    /// The registry version of the segment that holds the frame.
    registry: u64,
    /// The registry version that the reader implements.
    reader: u64,
    /// The offset of the option tag that ended the walk as an unknown one.
    option_tag: Option<usize>,
}

/// Registry versions for frame types added after version 1 (P2 §9b).
pub(super) const fn frame_type_since(code: u64) -> u64 {
    match code {
        17 | 18 => 2,
        19..=26 => 3,
        _ => 0,
    }
}

/// Judges a code above the last code of registry version 1 in a segment of registry version
/// `segment`, for a reader that implements `reader` (P1 2.7). `introduced` is the version that
/// registers the code, or 0 when none does. In a segment above the reader's version the code is
/// `unregistered_value`, which [`later_value`] reads as a value of a later version. A code that the
/// segment's own version registers and the grammar does not read decides nothing (`None`).
/// Otherwise the code is `forbidden_combination` when a later version that the reader implements
/// registers it, and `unregistered_value` when none does.
pub(super) const fn unknown_code(
    segment: u64,
    reader: u64,
    introduced: u64,
) -> Option<MalformedReason> {
    if segment > reader {
        Some(MalformedReason::UnregisteredValue)
    } else if introduced != 0 && introduced <= segment {
        None
    } else if introduced != 0 && introduced <= reader {
        Some(MalformedReason::ForbiddenCombination)
    } else {
        Some(MalformedReason::UnregisteredValue)
    }
}

/// A typed failure of the walk at `offset`.
fn stop(reason: MalformedReason, offset: usize) -> WalkStop {
    WalkStop::Failure(HeaderError { reason, offset })
}

/// Whether the failure `error` of a value of the record `content` or of the decoded `payload` of a
/// frame of type `kind` is a value that a later registry version may register, so that a segment
/// above the reader's version makes the frame one of unknown type (P2-62). A code below the lower
/// bound of its enumeration is none (P2-63), and neither is the role of a snapshot (P10 4.1) or an
/// option tag, to which no version adds one (P2-66). The option of the member of a `string_index` is
/// judged as any other enumeration.
pub(super) fn later_value(kind: u64, content: &[u8], payload: &[u8], error: HeaderError) -> bool {
    if error.reason != MalformedReason::UnregisteredValue || kind == SNAPSHOT {
        return false;
    }
    // INVARIANT: the question arises only in a segment above the reader's version, so each walk
    // below reads the record as one of such a segment.
    let (registry, reader) = (u64::MAX, STRUCTURAL_REGISTRY_VERSION);
    // The content record is judged before the payload, so its unregistered code is the failure.
    if let Some(record) = content_failure(kind, content, registry, reader) {
        let option = match kind {
            // The media type is the one enumeration of these records.
            BLOB | RECIPE => true,
            // The algorithm of the name stands first, after the heads of the record and the name.
            EXTERNAL => record.offset > 2,
            _ => false,
        };
        return record.reason == MalformedReason::UnregisteredValue
            && !option
            && content.get(record.offset) != Some(&0);
    }
    if matches!(kind, STATE_PAGE | SOURCE_INDEX) {
        return content.get(error.offset) != Some(&0);
    }
    let mut walk = RecordWalk::new(payload, registry, reader);
    let _ended = walk.payload(kind);
    walk.option_tag != Some(error.offset) && payload.get(error.offset) != Some(&0)
}

impl<'a> RecordWalk<'a> {
    /// A walk from the first byte of `data`, in a segment of version `registry`.
    fn new(data: &'a [u8], registry: u64, reader: u64) -> Self {
        Self {
            data,
            offset: 0,
            registry,
            reader,
            option_tag: None,
        }
    }

    /// The walk of the decoded payload of a frame of `frame_type`, or `None` for a type whose payload
    /// this walk does not read.
    fn payload(&mut self, frame_type: u64) -> Option<Result<(), WalkStop>> {
        Some(match frame_type {
            BINDINGS => self.bindings(),
            SUPPRESSION => self.suppressions(),
            TERMS => self.terms(),
            ROWS..=EMPTY_GRAPHS => self.rows(frame_type),
            RECIPE | VALUE => self.entries(),
            PACK => self.pack(),
            INDEX => self.index(false),
            STRUCTURAL_INDEX if holds_structural_index(self.registry, self.reader) => {
                self.index(true)
            }
            _ => return None,
        })
    }

    /// The argument of the head at the cursor, which must have major type `expected`; the
    /// deterministic head rules of P1 1.1 with the reasons and offsets of the reference reader.
    fn head(&mut self, expected: u8) -> Result<u64, WalkStop> {
        let start = self.offset;
        let Some(&first) = self.data.get(start) else {
            return Err(WalkStop::Silent);
        };
        let (major, info) = (first >> 5, first & 31);
        let mut next = start + 1;
        let argument = match info {
            0..=23 => Some(u64::from(info)),
            24..=27 => {
                let width = 1_usize << (info - 24);
                let Some(bytes) = self.data.get(next..next + width) else {
                    return Err(WalkStop::Silent);
                };
                let value = bytes
                    .iter()
                    .fold(0_u64, |value, &byte| (value << 8) | u64::from(byte));
                next += width;
                // wrong_length: a simple value below 32 in the one-byte form.
                if major == 7 && info == 24 && value < 32 {
                    return Err(stop(MalformedReason::WrongLength, start));
                }
                // not_deterministic: an argument wider than its shortest form.
                let shortest = [24_u64, 256, 65_536, 1 << 32][usize::from(info - 24)];
                if major <= 4 && value < shortest {
                    return Err(stop(MalformedReason::NotDeterministic, start));
                }
                Some(value)
            }
            // An indefinite length: not_deterministic for majors 0 to 4, wrong_length for 7.
            31 if (2..=5).contains(&major) || major == 7 => None,
            // wrong_length: additional information 28 to 30, or a break outside an item.
            _ => return Err(stop(MalformedReason::WrongLength, start)),
        };
        if major <= 4 && argument.is_none() {
            return Err(stop(MalformedReason::NotDeterministic, start));
        }
        if major == 7 && argument.is_none() {
            return Err(stop(MalformedReason::WrongLength, start));
        }
        match argument {
            Some(value) if major == expected => {
                self.offset = next;
                Ok(value)
            }
            _ => Err(stop(MalformedReason::WrongType, start)),
        }
    }

    /// The failure of bytes that stand after the one item of the payload.
    fn trailing(&self) -> HeaderError {
        HeaderError {
            reason: MalformedReason::WrongLength,
            offset: self.offset,
        }
    }

    /// A record of `arity` fields: `wrong_length` at its head when the array has another length.
    fn record(&mut self, arity: u64) -> Result<(), WalkStop> {
        let start = self.offset;
        if self.head(4)? == arity {
            Ok(())
        } else {
            Err(stop(MalformedReason::WrongLength, start))
        }
    }

    /// A byte string of `length` bytes when given: `wrong_length` at its head for another length,
    /// and at its body when the payload ends inside it.
    fn byte_string(&mut self, length: Option<u64>) -> Result<(), WalkStop> {
        let start = self.offset;
        let size = self.head(2)?;
        if length.is_some_and(|length| size != length) {
            return Err(stop(MalformedReason::WrongLength, start));
        }
        let body = self.offset;
        match usize::try_from(size)
            .ok()
            .and_then(|size| body.checked_add(size))
            .filter(|&end| end <= self.data.len())
        {
            Some(end) => {
                self.offset = end;
                Ok(())
            }
            None => Err(WalkStop::Silent),
        }
    }

    /// A content code from 1 to `last`: `unregistered_value` at the code for zero. A larger code
    /// is judged by [`unknown_code`] with no later version that registers it.
    fn code(&mut self, last: u64) -> Result<u64, WalkStop> {
        self.code_since(last, |_| 0)
    }

    /// A content code from 1 to `last`, where `since` gives the version that registers a larger
    /// code, or 0 when none does.
    fn code_since(&mut self, last: u64, since: fn(u64) -> u64) -> Result<u64, WalkStop> {
        let start = self.offset;
        let code = self.head(0)?;
        if code < 1 {
            return Err(stop(MalformedReason::UnregisteredValue, start));
        }
        if code > last {
            return Err(
                match unknown_code(self.registry, self.reader, since(code)) {
                    Some(reason) => stop(reason, start),
                    None => WalkStop::Silent,
                },
            );
        }
        Ok(code)
    }

    /// The tag of a two-element record: `wrong_length` at the head for an empty array, then the
    /// code, then `wrong_length` at the head for any size other than two.
    fn tag(&mut self, last: u64) -> Result<u64, WalkStop> {
        let start = self.offset;
        let size = self.head(4)?;
        if size == 0 {
            return Err(stop(MalformedReason::WrongLength, start));
        }
        let code = self.code(last)?;
        if size != 2 {
            return Err(stop(MalformedReason::WrongLength, start));
        }
        Ok(code)
    }

    /// A leaf: the preorder of its nodes, each a tagged record (P3 7.1).
    fn leaf(&mut self) -> Result<(), WalkStop> {
        let mut pending = 1_u32;
        while pending > 0 {
            pending -= 1;
            match self.tag(3)? {
                1 => {
                    self.head(0)?;
                }
                2 => {
                    self.record(2)?;
                    self.byte_string(Some(32))?;
                    self.byte_string(None)?;
                }
                _ => {
                    self.record(3)?;
                    pending += 3;
                }
            }
        }
        Ok(())
    }

    fn blob(&mut self) -> Result<(), WalkStop> {
        self.record(2)?;
        self.code(1)?;
        self.byte_string(Some(32))
    }

    fn referent(&mut self) -> Result<(), WalkStop> {
        if self.tag(3)? == 1 {
            self.blob()
        } else {
            self.byte_string(Some(32))
        }
    }

    fn binding(&mut self) -> Result<(), WalkStop> {
        self.record(2)?;
        self.leaf()?;
        self.referent()
    }

    fn bindings(&mut self) -> Result<(), WalkStop> {
        for _ in 0..self.head(4)? {
            self.binding()?;
        }
        Ok(())
    }

    /// The optional trailing leaf of a suppression: one field with the code 1, or two fields with
    /// the code 2 and a leaf. The code is judged before the arity.
    fn option(&mut self) -> Result<(), WalkStop> {
        self.optional(Self::leaf)
    }

    /// The entry of a suppression payload (P3 section 9.1).
    fn suppression(&mut self) -> Result<(), WalkStop> {
        match self.tag(8)? {
            1 | 3 | 4 => self.leaf(),
            5 => self.blob(),
            8 => self.binding(),
            kind => {
                let width = if kind == 6 { 2 } else { 3 };
                self.record(width + 1)?;
                for _ in 0..width {
                    self.leaf()?;
                }
                self.option()
            }
        }
    }

    fn suppressions(&mut self) -> Result<(), WalkStop> {
        for _ in 0..self.head(4)? {
            self.suppression()?;
        }
        Ok(())
    }

    fn uint(&mut self) -> Result<u64, WalkStop> {
        self.head(0)
    }

    /// An unsigned integer of at least one: `out_of_range` at its head for zero.
    fn positive(&mut self) -> Result<u64, WalkStop> {
        let start = self.offset;
        match self.head(0)? {
            0 => Err(stop(MalformedReason::OutOfRange, start)),
            value => Ok(value),
        }
    }

    /// A signed integer: a negative one when the major type at the cursor is 1.
    fn integer(&mut self) -> Result<i128, WalkStop> {
        let negative = self
            .data
            .get(self.offset)
            .is_some_and(|first| first >> 5 == 1);
        let argument = i128::from(self.head(u8::from(negative))?);
        Ok(if negative { -1 - argument } else { argument })
    }

    /// The elements of an array, each read by `read`.
    fn each(
        &mut self,
        mut read: impl FnMut(&mut Self) -> Result<(), WalkStop>,
    ) -> Result<(), WalkStop> {
        for _ in 0..self.head(4)? {
            read(self)?;
        }
        Ok(())
    }

    /// A text string: `wrong_type` at its head when the bytes are not UTF-8.
    fn text(&mut self) -> Result<(), WalkStop> {
        let start = self.offset;
        let size = self.head(3)?;
        let body = usize::try_from(size)
            .ok()
            .and_then(|size| self.offset.checked_add(size))
            .filter(|&end| end <= self.data.len())
            .ok_or(WalkStop::Silent)?;
        if std::str::from_utf8(&self.data[self.offset..body]).is_err() {
            return Err(stop(MalformedReason::WrongType, start));
        }
        self.offset = body;
        Ok(())
    }

    /// A simple value that is a boolean: `wrong_type` at its head for any other.
    fn boolean(&mut self) -> Result<(), WalkStop> {
        let start = self.offset;
        let value = self.head(7)?;
        if self.offset != start + 1 || !(20..=21).contains(&value) {
            return Err(stop(MalformedReason::WrongType, start));
        }
        Ok(())
    }

    /// A frame type code, which is registered up to the last frame type of the registry version
    /// that the reader holds for the segment (P2-57).
    fn frame_type(&mut self) -> Result<u64, WalkStop> {
        self.code_since(
            last_frame_type(self.registry.min(self.reader)),
            frame_type_since,
        )
    }

    /// An optional field: an array of one field with the code 1, or of two with the code 2 and
    /// the value that `read` reads. The code is judged before the arity.
    fn optional(
        &mut self,
        read: impl FnOnce(&mut Self) -> Result<(), WalkStop>,
    ) -> Result<(), WalkStop> {
        let start = self.offset;
        let arity = self.head(4)?;
        if arity == 0 {
            return Err(stop(MalformedReason::WrongLength, start));
        }
        // No registry version adds an option tag (P2-66), so an unknown one is malformed in every
        // segment.
        let at = self.offset;
        let tag = self.head(0)?;
        if !(1..=2).contains(&tag) {
            self.option_tag = Some(at);
            return Err(stop(MalformedReason::UnregisteredValue, at));
        }
        if tag != arity {
            return Err(stop(MalformedReason::WrongLength, start));
        }
        if tag == 2 {
            read(self)?;
        }
        Ok(())
    }

    /// A graph name, the variant of `graph_name_kind`: one field with the code 1, or two with the
    /// code 2 and a term ID. The tag is a content code, judged like any other.
    fn graph(&mut self) -> Result<Option<u64>, WalkStop> {
        let start = self.offset;
        let size = self.head(4)?;
        if size == 0 {
            return Err(stop(MalformedReason::WrongLength, start));
        }
        let tag = self.code(2)?;
        if size != tag {
            return Err(stop(MalformedReason::WrongLength, start));
        }
        Ok(if tag == 2 { Some(self.uint()?) } else { None })
    }

    /// The content record of a row frame: its order code and count (P3 3).
    fn rows_content(&mut self, kind: u64) -> Result<(), WalkStop> {
        if kind == EMPTY_GRAPHS {
            self.record(1)?;
        } else {
            self.record(2)?;
            self.code(2)?;
        }
        self.positive()?;
        if self.offset == self.data.len() {
            Ok(())
        } else {
            Err(stop(MalformedReason::WrongLength, self.offset))
        }
    }

    /// The content record of a pack frame: its member count, which is not zero, and its unit
    /// length (P4-21).
    fn pack_content(&mut self) -> Result<(), WalkStop> {
        self.record(2)?;
        self.positive()?;
        self.head(0).map(|_| ())
    }

    /// Runs of a value, each a record of the value and a positive length; `not_deterministic`
    /// at a value that repeats the one before it.
    fn runs<T: PartialEq>(
        &mut self,
        mut value: impl FnMut(&mut Self) -> Result<T, WalkStop>,
    ) -> Result<(), WalkStop> {
        let mut previous = None;
        for _ in 0..self.head(4)? {
            self.record(2)?;
            let at = self.offset;
            let next = value(self)?;
            if previous.as_ref() == Some(&next) {
                return Err(stop(MalformedReason::NotDeterministic, at));
            }
            self.positive()?;
            previous = Some(next);
        }
        Ok(())
    }

    /// A column of deltas whose running value stays from `minimum` to the largest uint:
    /// `out_of_range` at the delta that leaves it.
    fn deltas(&mut self, minimum: i128) -> Result<(), WalkStop> {
        let mut value = 0_i128;
        self.each(|walk| {
            let at = walk.offset;
            value += walk.integer()?;
            if (minimum..=i128::from(u64::MAX)).contains(&value) {
                Ok(())
            } else {
                Err(stop(MalformedReason::OutOfRange, at))
            }
        })
    }

    /// The payload of a row frame of type `kind`, 2 to 5 (P3 section 3).
    fn rows(&mut self, kind: u64) -> Result<(), WalkStop> {
        if kind == EMPTY_GRAPHS {
            self.record(1)?;
            return self.deltas(0);
        }
        self.record(match kind {
            2 => 4,
            3 => 3,
            _ => 5,
        })?;
        self.runs(Self::graph)?;
        if kind == 2 {
            self.runs(Self::uint)?;
        }
        for column in 0..if kind == 4 { 4 } else { 2 } {
            self.deltas(i128::from(column == 3))?;
        }
        Ok(())
    }

    /// The forms of literals: codes of 1 to 4, datatypes and language indexes.
    fn forms(&mut self) -> Result<(), WalkStop> {
        self.each(|walk| walk.code(4).map(|_| ()))?;
        self.each(|walk| walk.uint().map(|_| ()))?;
        self.each(|walk| walk.uint().map(|_| ()))
    }

    /// A typed value: an array of its kind and its fields.
    fn value(&mut self) -> Result<(), WalkStop> {
        let start = self.offset;
        let size = self.head(4)?;
        if size == 0 {
            return Err(stop(MalformedReason::WrongLength, start));
        }
        let kind = self.code(5)?;
        if size != if kind == 4 { 3 } else { 2 } {
            return Err(stop(MalformedReason::WrongLength, start));
        }
        match kind {
            1 => self.boolean(),
            2 => self.uint().map(|_| ()),
            3 => self.integer().map(|_| ()),
            4 => {
                let at = self.offset;
                let seconds = self.integer()?;
                if !(OLDEST_SECOND..=LATEST_SECOND).contains(&seconds) {
                    return Err(stop(MalformedReason::OutOfRange, at));
                }
                let at = self.offset;
                if self.uint()? > MAX_NANOSECOND {
                    return Err(stop(MalformedReason::OutOfRange, at));
                }
                Ok(())
            }
            _ => self.byte_string(None),
        }
    }

    /// A block of terms of one kind (P3 section 2).
    fn block(&mut self) -> Result<(), WalkStop> {
        let start = self.offset;
        let size = self.head(4)?;
        if size == 0 {
            return Err(stop(MalformedReason::WrongLength, start));
        }
        let kind = self.code(7)?;
        let expected = usize::try_from(kind - 1)
            .ok()
            .and_then(|index| BLOCK_SIZES.get(index));
        if expected != Some(&size) {
            return Err(stop(MalformedReason::WrongLength, start));
        }
        match kind {
            1 | 2 => {
                self.each(|walk| walk.uint().map(|_| ()))?;
                self.each(|walk| walk.uint().map(|_| ()))?;
                self.byte_string(None)?;
                if kind == 2 {
                    self.forms()?;
                }
                Ok(())
            }
            3 => self.each(|walk| walk.byte_string(None)),
            4 => {
                for _ in 0..3 {
                    self.each(|walk| walk.uint().map(|_| ()))?;
                }
                Ok(())
            }
            6 => self.each(Self::value),
            _ => {
                self.each(|walk| walk.byte_string(Some(32)))?;
                self.each(|walk| walk.uint().map(|_| ()))?;
                if kind == 5 {
                    self.forms()?;
                }
                Ok(())
            }
        }
    }

    /// The payload of a terms frame: its blocks and its languages.
    fn terms(&mut self) -> Result<(), WalkStop> {
        self.record(2)?;
        self.each(Self::block)?;
        self.each(Self::text)
    }

    /// The payload of a recipe or value frame: a list of a digest and a length.
    fn entries(&mut self) -> Result<(), WalkStop> {
        self.each(|walk| {
            walk.record(2)?;
            walk.byte_string(Some(32))?;
            walk.uint().map(|_| ())
        })
    }

    /// The declaration of an attachment inside a pack, in the shape of its content record.
    fn member(&mut self) -> Result<(), WalkStop> {
        let start = self.offset;
        let size = self.head(4)?;
        if size == 0 {
            return Err(stop(MalformedReason::WrongLength, start));
        }
        let kind = self.code(4)?;
        if size != 3 {
            return Err(stop(MalformedReason::WrongLength, start));
        }
        self.record([1, 2, 4, 3][usize::try_from(kind - 1).unwrap_or(0)])?;
        self.byte_string(Some(32))?;
        let declaration = kind >= 3;
        if declaration {
            self.uint()?;
        }
        if kind == 2 || kind == 3 {
            self.optional(Self::text)?;
        }
        if declaration {
            self.uint()?;
        }
        self.uint().map(|_| ())
    }

    /// The payload of a pack frame: its directory and the bodies as one byte string.
    fn pack(&mut self) -> Result<(), WalkStop> {
        self.record(2)?;
        self.each(Self::member)?;
        self.byte_string(None)
    }

    /// The payload of an index frame (P5 section 4), or of a structural index, which states no
    /// `statistics` and no `content_digest` (P5 4.1a).
    fn index(&mut self, structural: bool) -> Result<(), WalkStop> {
        self.record(if structural { 4 } else { 6 })?;
        self.each(|walk| {
            walk.record(2)?;
            walk.frame_type()?;
            walk.uint().map(|_| ())
        })?;
        self.each(|walk| {
            walk.record(2)?;
            walk.graph()?;
            walk.each(|walk| {
                walk.record(4)?;
                walk.frame_type()?;
                for _ in 0..3 {
                    walk.uint()?;
                }
                Ok(())
            })
        })?;
        if !structural {
            self.record(4)?;
            for _ in 0..3 {
                self.uint()?;
            }
            self.each(|walk| {
                walk.record(2)?;
                walk.uint()?;
                walk.uint().map(|_| ())
            })?;
        }
        self.byte_string(Some(32))?;
        if !structural {
            self.optional(|walk| walk.byte_string(Some(32)))?;
        }
        self.each(|walk| {
            walk.record(3)?;
            walk.byte_string(Some(32))?;
            walk.uint()?;
            walk.uint().map(|_| ())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{typed_failure, MalformedReason, SNAPSHOT};

    /// The first failure of a snapshot payload, read by a reader of registry version 3 in a
    /// segment of that version.
    fn snapshot(payload: &[u8]) -> Option<(MalformedReason, usize)> {
        cut(payload, payload.len())
    }

    /// The first failure of a snapshot payload whose item at `cutoff` is too deep.
    fn cut(payload: &[u8], cutoff: usize) -> Option<(MalformedReason, usize)> {
        typed_failure(SNAPSHOT, payload, &[0x80], cutoff, 3, 3)
            .map(|failure| (failure.reason, failure.offset))
    }

    /// INVARIANT: a snapshot payload is one record `[role, body]` with a role from 1 to 3 and one
    /// item of the closed grammar as its body, and nothing after it (P10 4.1; P1 1.4). A violation
    /// that the bytes before a too-deep item decide stands, and none after them does (P1 6.3a).
    #[test]
    fn a_snapshot_payload_is_one_role_tagged_pair() {
        assert_eq!(
            snapshot(&[0x82, 0x01, 0x80]),
            None,
            "role 1 with an empty body"
        );
        assert_eq!(
            snapshot(&[0x82, 0x03, 0x41, 0x00]),
            None,
            "role 3 with bytes"
        );
        for role in [0x00, 0x04] {
            assert_eq!(
                snapshot(&[0x82, role, 0x80]),
                Some((MalformedReason::UnregisteredValue, 1)),
                "role {role}"
            );
        }
        assert_eq!(
            snapshot(&[0x83, 0x01, 0x80, 0x80]),
            Some((MalformedReason::WrongLength, 0)),
            "a record of three elements"
        );
        assert_eq!(
            snapshot(&[0x82, 0x01, 0x80, 0x00]),
            Some((MalformedReason::WrongLength, 3)),
            "a byte after the record"
        );
        assert_eq!(
            snapshot(&[0x82, 0x01, 0xa0]),
            Some((MalformedReason::WrongType, 2)),
            "a map as the body"
        );
        assert_eq!(
            cut(&[0x82, 0x02, 0xa1, 0x00, 0x81], 4),
            Some((MalformedReason::WrongType, 2)),
            "a map before a too-deep item"
        );
        assert_eq!(
            cut(&[0x82, 0x02, 0x82, 0x81, 0xa0, 0xf6], 4),
            None,
            "a map as the too-deep item, and a null after it"
        );
    }
}
