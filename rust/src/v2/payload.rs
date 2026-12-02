// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Stored and decoded checks with a file-wide capacity (P1 §§5.3–5.4).

use std::{borrow::Cow, io::Read};

use structured_zstd::decoding::{BlockDecodingStrategy, FrameDecoder};

use super::{
    frame::{check_stored_chunks, payload_digest, Frame, Storage},
    framing::{
        byte_chunks, nesting_refusal, CBOR_PAYLOAD_TYPES, NESTING_LIMIT, NESTING_REFUSED_DEPTH,
        NESTING_REGISTRY_VERSION,
    },
    Decoder, HeaderError, MalformedReason,
};

/// The frame type of a `bindings` frame.
const BINDINGS: u64 = 6;
const SUPPRESSION: u64 = 7;

/// The byte and item limits that bound one read, and the registry version the reader declares.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReadCapacity {
    /// The largest stored payload accepted for one frame, in bytes.
    pub stored_bytes_per_frame: u64,
    /// The largest decoded payload accepted for one frame, in bytes.
    pub decoded_bytes_per_frame: u64,
    /// The largest total decoded payload accepted for one read, in bytes.
    pub decoded_bytes_per_read: u64,
    /// The largest number of items accepted for one read.
    pub items_per_read: u64,
    /// The registry version that the reader declares. From version 3 the reader bounds nesting
    /// depth at 1024 in the wire framing and in each decoded payload (P1 6.3a); an earlier
    /// version applies no bound.
    pub registry_version: u64,
}

impl Default for ReadCapacity {
    fn default() -> Self {
        Self {
            stored_bytes_per_frame: 1 << 26,
            decoded_bytes_per_frame: 1 << 26,
            decoded_bytes_per_read: 1 << 36,
            items_per_read: 1 << 26,
            registry_version: 1,
        }
    }
}

/// Why the payload of a frame is damaged.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PayloadDamage {
    /// The payload fields are malformed.
    MalformedFields,
    /// The codec does not allow the stored form.
    CodecConstraint,
    /// The stored payload could not be decoded.
    DecodeFailed,
    /// The decoded length differs from the declared length.
    DecodedLength,
    /// The decoded payload does not match its digest.
    PayloadDigest,
}

/// Why the payload of a frame was not checked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PayloadRefusal {
    /// The stored payload exceeds the per-frame stored limit, in bytes.
    StoredSize(u64),
    /// The decoded payload exceeds the per-frame decoded limit, in bytes.
    DecodedSize(u64),
    /// The total decoded payload exceeds the per-read limit, in bytes.
    TotalDecoded(u64),
    /// The payload uses a codec that this reader does not implement.
    UnknownCodec,
    /// The decoded payload holds an item deeper than the nesting bound; holds the depth of the
    /// first refused item, 1025 (P1 6.3a). The result of a [`PayloadState::Deep`] payload that
    /// no earlier typed failure replaces.
    NestingDepth(u64),
}

impl PayloadRefusal {
    /// The refusal of a payload whose first too-deep item no earlier typed failure precedes.
    pub(super) const TOO_DEEP: Self = Self::NestingDepth(NESTING_REFUSED_DEPTH);
}

/// The check state of the payload of a frame.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PayloadState<'a> {
    /// The payload was verified; holds the decoded bytes.
    Verified(Cow<'a, [u8]>),
    /// The decoded payload holds an item deeper than the nesting bound, which begins at `offset`.
    /// The typed grammar of the frame runs over the bytes before `offset` in order. A failure it
    /// decides there stands as the frame's finding; with none, the frame is refused with
    /// [`PayloadRefusal::NestingDepth`] (P1 6.3a, "Shallow findings").
    Deep {
        /// The decoded payload.
        payload: Cow<'a, [u8]>,
        /// The offset of the first item deeper than the bound.
        offset: usize,
    },
    /// The payload is damaged.
    Damaged(PayloadDamage),
    /// The payload was not checked.
    Unchecked(PayloadRefusal),
}

/// The payload check of one frame.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PayloadCheck<'a> {
    /// Whether the stored payload matches the stored check, if it was compared.
    pub stored_matches: Option<bool>,
    /// The check state of the payload.
    pub state: PayloadState<'a>,
    /// The first typed failure of the payload of a `bindings` frame (P3 7.1), with its offset
    /// relative to the start of the decoded payload. Set only for a [`PayloadState::Verified`]
    /// payload, and also when a deeper item follows the failure (P1 6.3a, "Shallow findings"):
    /// the frame is then malformed, not refused for its depth.
    pub typed_failure: Option<HeaderError>,
}

pub(super) struct PayloadFields<'a> {
    /// The frame type when the payload is a CBOR root that the nesting bound applies to.
    cbor_type: Option<u64>,
    storage: Storage<'a>,
    stored: &'a [u8],
    decoded_length: u64,
    digest: &'a [u8; 32],
    content_size: usize,
    signatures_size: usize,
}

impl<'a> From<&Frame<'a>> for PayloadFields<'a> {
    fn from(frame: &Frame<'a>) -> Self {
        Self {
            cbor_type: CBOR_PAYLOAD_TYPES
                .contains(&frame.frame_type)
                .then_some(frame.frame_type),
            storage: frame.storage,
            stored: frame.stored_payload,
            decoded_length: frame.decoded_length,
            digest: frame.payload_digest,
            content_size: frame.content.len(),
            signatures_size: frame.encoded_signatures_size,
        }
    }
}

pub(super) fn malformed_payload<'a>(
    data: &'a [u8],
    fields: &[usize; 11],
    newer: bool,
) -> (Option<bool>, Result<PayloadFields<'a>, HeaderError>) {
    let decoded = || Decoder::new(data, fields[4]).uint();
    let mut storage = Decoder::new(data, fields[6]);
    let mut stored = Decoder::new(data, fields[7]);
    let storage = storage.storage(newer, 1);
    let stored = stored.byte_string(None);
    let matches = storage
        .as_ref()
        .ok()
        .and_then(|storage| check_stored_chunks(*storage, byte_chunks(data, fields[7])?));
    let parse = || {
        let storage = storage?;
        let stored = stored?;
        let mut digest = Decoder::new(data, fields[5]);
        Ok(PayloadFields {
            // The type of a frame whose envelope is malformed is not read for the bound.
            cbor_type: None,
            storage,
            stored,
            decoded_length: decoded()?,
            digest: digest.fixed::<32>()?,
            content_size: fields[4] - fields[3],
            signatures_size: fields[10] - fields[9],
        })
    };
    (matches, parse())
}

/// Why the charge of a parity candidate to the total decoded length was refused.
pub(super) enum ChargeRefusal {
    /// The candidate is above the stored or decoded limit of one frame: no finding, no charge.
    Frame,
    /// The total refuses the candidate. The count is the total kept plus its length when this is
    /// the first refusal, and `None` when the total was refused before.
    Total(Option<u64>),
}

pub(super) struct PayloadBudget {
    capacity: ReadCapacity,
    total: u64,
    refused: bool,
    prepaid: Option<u64>,
    bound_nesting: bool,
}

impl PayloadBudget {
    pub(super) fn new(capacity: ReadCapacity) -> Self {
        Self {
            capacity,
            total: 0,
            refused: false,
            prepaid: None,
            bound_nesting: capacity.registry_version >= NESTING_REGISTRY_VERSION,
        }
    }

    fn admit(&mut self, fields: &PayloadFields<'_>) -> Result<(), PayloadRefusal> {
        if !self.refused {
            for length in [
                fields.stored.len(),
                fields.content_size,
                fields.signatures_size,
            ] {
                let length = length as u64;
                if length > self.capacity.stored_bytes_per_frame {
                    return Err(PayloadRefusal::StoredSize(length));
                }
            }
            if fields.decoded_length > self.capacity.decoded_bytes_per_frame {
                return Err(PayloadRefusal::DecodedSize(fields.decoded_length));
            }
        }
        let owed = if self.prepaid.take() == Some(fields.decoded_length) {
            0
        } else {
            fields.decoded_length
        };
        self.charge(owed).map_err(PayloadRefusal::TotalDecoded)
    }

    /// Charge a parity candidate of the resumption scan (P5 7.2, step 6, part 3).
    pub(super) fn charge_candidate(
        &mut self,
        stored: u64,
        decoded: u64,
    ) -> Result<(), ChargeRefusal> {
        if self.refused {
            return Err(ChargeRefusal::Total(None));
        }
        if stored > self.capacity.stored_bytes_per_frame
            || decoded > self.capacity.decoded_bytes_per_frame
        {
            return Err(ChargeRefusal::Frame);
        }
        self.charge(decoded)
            .map_err(|count| ChargeRefusal::Total(Some(count)))
    }

    /// Record that the next payload check of `decoded` bytes was charged by the scan.
    pub(super) fn prepay(&mut self, decoded: u64) {
        self.prepaid = Some(decoded);
    }

    pub(super) fn total_refused(&self) -> bool {
        self.refused
    }

    pub(super) fn charge(&mut self, length: u64) -> Result<(), u64> {
        let next = self.total.checked_add(length);
        if let Some(admitted) =
            next.filter(|&value| !self.refused && value <= self.capacity.decoded_bytes_per_read)
        {
            self.total = admitted;
            return Ok(());
        }
        self.refused = true;
        Err(next.unwrap_or(u64::MAX))
    }

    pub(super) fn check<'a>(
        &mut self,
        fields: &PayloadFields<'a>,
        stored_matches: Option<bool>,
    ) -> PayloadCheck<'a> {
        let (state, typed_failure) = match self.admit(fields) {
            Ok(()) => check_payload(fields, self.bound_nesting),
            Err(reason) => (PayloadState::Unchecked(reason), None),
        };
        PayloadCheck {
            stored_matches,
            state,
            typed_failure,
        }
    }
}

fn check_payload<'a>(
    fields: &PayloadFields<'a>,
    bound_nesting: bool,
) -> (PayloadState<'a>, Option<HeaderError>) {
    use PayloadDamage::{CodecConstraint, DecodeFailed, DecodedLength};
    let decoded = match fields.storage {
        Storage::Plain if fields.stored.len() as u64 == fields.decoded_length => {
            Cow::Borrowed(fields.stored)
        }
        Storage::Plain => return (PayloadState::Damaged(DecodedLength), None),
        Storage::Compressed { codec: 1, .. } => {
            if fields.decoded_length == 0
                || !fields
                    .stored
                    .starts_with(&zstd_header(fields.decoded_length))
            {
                return (PayloadState::Damaged(CodecConstraint), None);
            }
            let Some(decoded) = decompress(fields.stored, fields.decoded_length) else {
                return (PayloadState::Damaged(DecodeFailed), None);
            };
            Cow::Owned(decoded)
        }
        _ => return (PayloadState::Unchecked(PayloadRefusal::UnknownCodec), None),
    };
    if &payload_digest(&decoded) != fields.digest {
        return (PayloadState::Damaged(PayloadDamage::PayloadDigest), None);
    }
    let nesting = fields
        .cbor_type
        .filter(|_| bound_nesting)
        .and_then(|_| nesting_refusal(&decoded, NESTING_LIMIT));
    // A typed failure decided before the first too-deep item stands in place of the refusal
    // (P1 6.3a, "Shallow findings"): the payload stays verified and the frame is malformed.
    // Without a too-deep item the walk covers the whole payload, which only a `bindings` frame
    // reports; a too-deep `suppression` frame keeps its failure for the same decision.
    let failure = match (fields.cbor_type, nesting) {
        (Some(frame_type), Some(offset)) => typed_failure(frame_type, &decoded, offset),
        (Some(frame_type @ (BINDINGS | SUPPRESSION)), None) => {
            typed_failure(frame_type, &decoded, decoded.len())
        }
        _ => None,
    };
    match (nesting, failure) {
        (Some(offset), None) => (
            PayloadState::Deep {
                payload: decoded,
                offset,
            },
            None,
        ),
        (_, failure) => (PayloadState::Verified(decoded), failure),
    }
}

/// The first typed failure of the grammar of a `bindings` (P3 7.1) or `suppression` (P3 9.1)
/// payload at a byte offset before `cutoff`, with the reason and the payload-relative offset the
/// grammar decides it at. The walk reads the records only and stops at `cutoff`: a read that needs
/// bytes at or after it, and a code that a later registry version registers, end the walk without
/// a finding. The checks that need the whole payload (the count of records, trailing bytes, the
/// pairs of triple leaves) are not part of it.
fn typed_failure(frame_type: u64, decoded: &[u8], cutoff: usize) -> Option<HeaderError> {
    let mut walk = RecordWalk {
        data: &decoded[..cutoff.min(decoded.len())],
        offset: 0,
    };
    let walked = match frame_type {
        BINDINGS => walk.bindings(),
        SUPPRESSION => walk.suppressions(),
        _ => return None,
    };
    match walked {
        Err(WalkStop::Failure(failure)) => Some(failure),
        Err(WalkStop::Silent) | Ok(()) => None,
    }
}

/// How the walk of a binding payload ends early.
enum WalkStop {
    /// A typed failure (P1 6.3) at an offset before the end of the readable bytes.
    Failure(HeaderError),
    /// The walk needs a byte that it cannot read, or meets a code of a later registry version.
    Silent,
}

struct RecordWalk<'a> {
    data: &'a [u8],
    offset: usize,
}

/// A typed failure of the walk at `offset`.
fn stop(reason: MalformedReason, offset: usize) -> WalkStop {
    WalkStop::Failure(HeaderError { reason, offset })
}

impl RecordWalk<'_> {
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
    /// belongs to a later registry version, which the walk does not judge.
    fn code(&mut self, last: u64) -> Result<u64, WalkStop> {
        let start = self.offset;
        let code = self.head(0)?;
        if code < 1 {
            return Err(stop(MalformedReason::UnregisteredValue, start));
        }
        if code > last {
            return Err(WalkStop::Silent);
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
    /// the code 2 and a leaf. The code is judged against the arity, and no other code is registered.
    fn option(&mut self) -> Result<(), WalkStop> {
        let start = self.offset;
        let arity = self.head(4)?;
        if arity == 0 {
            return Err(stop(MalformedReason::WrongLength, start));
        }
        let at_code = self.offset;
        let code = self.head(0)?;
        if !(1..=2).contains(&code) {
            return Err(stop(MalformedReason::UnregisteredValue, at_code));
        }
        if code != arity {
            return Err(stop(MalformedReason::WrongLength, start));
        }
        if code == 2 {
            self.leaf()?;
        }
        Ok(())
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
}

fn zstd_header(size: u64) -> Vec<u8> {
    let mut header = vec![0x28, 0xb5, 0x2f, 0xfd];
    let bytes = size.to_le_bytes();
    match size {
        1..=255 => header.extend([0x20, bytes[0]]),
        256..=65_791 => {
            header.push(0x60);
            header.extend(&(size - 256).to_le_bytes()[..2]);
        }
        65_792..=67_108_864 => {
            header.push(0xa0);
            header.extend(&bytes[..4]);
        }
        67_108_865..=4_294_967_294 => {
            header.extend([0x80, 0x80]);
            header.extend(&bytes[..4]);
        }
        _ => {
            header.extend([0xc0, 0x80]);
            header.extend(bytes);
        }
    }
    header
}

fn decompress(mut stored: &[u8], size: u64) -> Option<Vec<u8>> {
    let size = usize::try_from(size).ok()?;
    let mut output = Vec::new();
    let mut decoder = FrameDecoder::new();
    decoder.set_max_window_size(1 << 26).ok()?;
    decoder.init(&mut stored).ok()?;
    let mut written = 0_usize;
    while !decoder.is_finished() {
        decoder
            .decode_blocks(&mut stored, BlockDecodingStrategy::UptoBlocks(1))
            .ok()?;
        let available = decoder.can_collect();
        let end = written.checked_add(available)?;
        if end > size {
            return None;
        }
        output.try_reserve(available).ok()?;
        output.resize(end, 0);
        decoder.read_exact(&mut output[written..end]).ok()?;
        written = end;
    }
    decoder.verify_content_size().ok()?;
    (written == size && stored.is_empty()).then_some(output)
}
