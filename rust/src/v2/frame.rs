// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Frame envelopes and the BLAKE3 preimages of their wire fields (P1 §§3–4).

use std::{error::Error, fmt, str};

use ciborium::value::Value;

use super::{
    sealing::open::{KEYS, SEALED},
    Decoder, HeaderError, MalformedReason, REGISTRY_VERSION, SEALED_REGISTRY,
};
use crate::wire;

const FRAME: u64 = 2;
const CHUNK: u64 = 8;
const EXTERNAL: u64 = 12;
pub(super) const COMMIT: u64 = 14;
pub(super) const INDEX: u64 = 15;
pub(super) const PARITY: u64 = 16;
/// The registry version 3 closing index that claims no fold (P5 4.1a).
pub(super) const STRUCTURAL_INDEX: u64 = 21;
/// The registry version 3 frame type that holds the unit substring filter of one blob, chunk or
/// pack member (P5 4.6).
pub(super) const STRING_INDEX: u64 = 25;
/// The registry version 3 frame type of a P10 snapshot record.
pub(super) const SNAPSHOT: u64 = 19;
/// The registry version 3 frame type of a P11 exact-byte certification.
pub(super) const CERTIFICATION: u64 = 20;
/// The registry version 3 frame type of a P5 segment summary.
pub(super) const SUMMARY: u64 = 22;
/// The registry version 3 frame type of a P12 state slot, the one transparent type of version 3.
pub(super) const STATE_PAGE: u64 = 23;
/// The registry version 3 frame type of a P12 operation descriptor.
pub(super) const EXECUTABLE: u64 = 24;
/// The registry version 3 frame type of a P5 source index.
pub(super) const SOURCE_INDEX: u64 = 26;
/// The registry version that adds the `structural_index` frame type (P2 section 9b).
pub(super) const STRUCTURAL_REGISTRY_VERSION: u64 = 3;
/// The `storage` tag of `stored_reference` (P1 3.1a).
pub(super) const STORED_REFERENCE: u64 = 3;
const DIGEST_HEAD: [u8; 2] = [0x58, 0x20];
/// The `storage` element `[stored_plain]`.
const PLAIN_STORAGE: [u8; 2] = [0x81, 0x01];
/// The empty `signatures` list.
const NO_SIGNATURES: [u8; 1] = [0x80];

/// The first malformed field of a frame and its absolute input offset.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameError {
    /// The kind of malformation in the frame.
    pub reason: MalformedReason,
    /// The absolute input offset of the malformed field.
    pub offset: usize,
}

impl fmt::Display for FrameError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:?} at offset {}", self.reason, self.offset)
    }
}

impl Error for FrameError {}

impl From<HeaderError> for FrameError {
    fn from(error: HeaderError) -> Self {
        Self {
            reason: error.reason,
            offset: error.offset,
        }
    }
}

/// The storage record, including the original bytes of a future storage form.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Storage<'a> {
    /// The frame stores its payload without a transform.
    Plain,
    /// The frame stores its payload under a compression codec.
    Compressed {
        /// The registry code of the compression codec.
        codec: u64,
        /// The check bytes stored with the compressed payload.
        stored_check: &'a [u8; 16],
    },
    /// The payload of the ordinary frame at `target` of the same segment (P1 3.1a).
    Reference {
        /// The ordinal of the referred frame among the ordinary frames of the segment.
        target: u64,
    },
    /// A storage form this reader does not implement, kept as raw fields.
    Unknown {
        /// The tag of the unknown storage form.
        tag: u64,
        /// The encoded bytes of the unknown storage form.
        encoded: &'a [u8],
    },
}

/// The signature fields in envelope order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Signature<'a> {
    /// The registry code of the signature algorithm.
    pub algorithm: u64,
    /// The identifier of the signing key.
    pub key_id: &'a [u8; 32],
    /// The signature bytes.
    pub value: &'a [u8],
}

/// A parsed frame, borrowing the original encoded fields and stored payload.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Frame<'a> {
    /// The registry code of the frame type.
    pub frame_type: u64,
    /// Whether a reader must refuse the frame if it does not understand it.
    pub critical: bool,
    /// Whether the frame is transparent to readers of its content.
    pub transparent: bool,
    /// The content field of the envelope.
    pub content: &'a [u8],
    /// The length of the decoded payload in bytes.
    pub decoded_length: u64,
    /// The digest that the decoded payload must have.
    pub payload_digest: &'a [u8; 32],
    /// The storage record of the payload.
    pub storage: Storage<'a>,
    /// The payload bytes as stored, before decoding.
    pub stored_payload: &'a [u8],
    /// The identifier of the frame.
    pub identifier: &'a [u8; 32],
    /// The signatures on the frame, in envelope order.
    pub signatures: Vec<Signature<'a>>,
    /// The encoded size of the signatures in bytes.
    pub encoded_signatures_size: usize,
    /// The encoded identity fields of the frame.
    pub identity_fields: &'a [u8],
    /// The offset of the first byte after the frame.
    pub next_offset: usize,
}

impl Storage<'_> {
    /// The code that the reader does not hold: that of a codec, or the tag of a storage form.
    pub(super) const fn unknown_codec(self) -> Option<u64> {
        match self {
            Self::Compressed { codec: 1, .. } | Self::Plain | Self::Reference { .. } => None,
            Self::Compressed { codec, .. } => Some(codec),
            Self::Unknown { tag, .. } => Some(tag),
        }
    }
}

impl Frame<'_> {
    /// Compute the frame ID from the predecessor and original identity fields.
    #[must_use]
    pub fn computed_identifier(&self, predecessor: &[u8; 32]) -> [u8; 32] {
        frame_identifier(predecessor, self.identity_fields)
    }

    /// Compare the stored check of a compressed frame, including a future codec.
    #[must_use]
    pub fn check_storage(&self) -> Option<bool> {
        check_stored_chunks(self.storage, std::iter::once(self.stored_payload))
    }

    /// Compare the decoded bytes with the envelope length and payload digest.
    #[must_use]
    pub fn check_decoded_payload(&self, decoded: &[u8]) -> bool {
        if u64::try_from(decoded.len()).ok() != Some(self.decoded_length) {
            return false;
        }
        &payload_digest(decoded) == self.payload_digest
    }
}

pub(super) fn check_stored_chunks<'a>(
    storage: Storage<'_>,
    chunks: impl IntoIterator<Item = &'a [u8]>,
) -> Option<bool> {
    let Storage::Compressed {
        codec,
        stored_check,
    } = storage
    else {
        return None;
    };
    Some(stored_check_of(codec, chunks) == stored_check[..])
}

/// The 16 bytes of the stored check of a payload stored under `codec` (P1).
pub(super) fn stored_check_of<'a>(
    codec: u64,
    chunks: impl IntoIterator<Item = &'a [u8]>,
) -> [u8; 16] {
    let mut hash = blake3::Hasher::new_derive_key("gts2 stored");
    hash.update(&wire::encode(&Value::Array(vec![Value::from(codec)])));
    for chunk in chunks {
        hash.update(chunk);
    }
    let mut check = [0; 16];
    check.copy_from_slice(&hash.finalize().as_bytes()[..16]);
    check
}

pub(super) fn frame_identifier(predecessor: &[u8; 32], fields: &[u8]) -> [u8; 32] {
    let mut hash = blake3::Hasher::new_derive_key("gts2 frame");
    hash.update(&[0x87]);
    hash.update(&DIGEST_HEAD);
    hash.update(predecessor);
    hash.update(fields);
    *hash.finalize().as_bytes()
}

pub(super) fn payload_digest(decoded: &[u8]) -> [u8; 32] {
    blake3::derive_key("gts2 payload", decoded)
}

/// The last frame type that registry version `version` registers: `parity` (16) at version 1,
/// `sealed` (18) at version 2 and `source_index` (26) from version 3 (P2 §9b). A reader
/// judges the frame type codes of a type run and of a directory range of an index payload against
/// this bound at the registry version it holds for the segment (P2-57). The frame envelope has its
/// own bound.
pub(super) const fn last_frame_type(version: u64) -> u64 {
    match version {
        0..=1 => PARITY,
        2 => 18,
        _ => 26,
    }
}

/// Whether a frame of `frame_type` and `critical` is of a type that registry version `reader` does
/// not hold and is not critical: it is opaque with `unknown_frame_type`, gives the fold nothing and
/// the fold goes on (P2-58; P7 1.3, FOLD, rule 1).
pub(super) const fn unknown_ancillary(frame_type: u64, critical: bool, reader: u64) -> bool {
    !critical && frame_type > last_frame_type(reader)
}

/// Whether a reader of `reader` reading a segment of `segment` holds the `structural_index`
/// frame type: it holds the type at the lower of the two registry versions (P1 2.7).
pub(super) const fn holds_structural_index(segment: u64, reader: u64) -> bool {
    segment >= STRUCTURAL_REGISTRY_VERSION && reader >= STRUCTURAL_REGISTRY_VERSION
}

/// Whether a reader of `reader` reading a segment of `segment` holds the `string_index` frame type
/// and the `stored_reference` storage form: both are registry version 3 additions held at the
/// lower of the two versions (P1 2.7).
pub(super) const fn holds_string_index(segment: u64, reader: u64) -> bool {
    segment >= STRUCTURAL_REGISTRY_VERSION && reader >= STRUCTURAL_REGISTRY_VERSION
}

/// How a reader of `reader` meets the `stored_reference` storage form in a segment of `segment`:
/// `None` when the reader does not hold it, `Some(true)` when it holds it and the segment may use
/// it, and `Some(false)` when it holds it and the segment is of an earlier registry version.
pub(super) const fn reference_storage(segment: u64, reader: u64) -> Option<bool> {
    if reader >= STRUCTURAL_REGISTRY_VERSION {
        Some(segment >= STRUCTURAL_REGISTRY_VERSION)
    } else {
        None
    }
}

/// Whether a frame of `frame_type` may refer to the payload of an earlier frame (P1-40a): a frame
/// of the terms to value types or a pack.
pub(super) const fn reference_eligible(frame_type: u64) -> bool {
    matches!(frame_type, 1..=11 | 13)
}

/// Whether a frame of `frame_type` is a closing index frame at the registry version `known` that
/// the reader holds for the segment: an `index`, or from registry version 3 a `structural_index`
/// (P5 4.1a). Such a frame is an accelerator, so no tail, count or coverage includes it.
pub(super) const fn is_closing_index(frame_type: Option<u64>, known: u64) -> bool {
    match frame_type {
        Some(INDEX) => true,
        Some(STRUCTURAL_INDEX) => known >= STRUCTURAL_REGISTRY_VERSION,
        _ => false,
    }
}

fn valid_decoded_length(frame_type: u64, length: u64) -> bool {
    match frame_type {
        COMMIT | EXTERNAL => length == 0,
        CHUNK => length != 0,
        _ => true,
    }
}

impl<'a> Decoder<'a> {
    /// Whether the bytes at the cursor begin with `prefix`.
    fn starts_with(&self, prefix: &[u8]) -> bool {
        self.bytes
            .get(self.offset..)
            .is_some_and(|rest| rest.starts_with(prefix))
    }

    #[expect(
        clippy::map_err_ignore,
        reason = "the conversion error carries no detail, so the typed error replaces it"
    )]
    pub(super) fn byte_string(&mut self, expected: Option<usize>) -> Result<&'a [u8], HeaderError> {
        let error = self.error(MalformedReason::WrongLength);
        let length = usize::try_from(self.head(2)?).map_err(|_| error)?;
        if expected.is_some_and(|value| value != length) {
            return Err(error);
        }
        self.take(length)
    }

    #[expect(
        clippy::map_err_ignore,
        reason = "the conversion error carries no detail, so the typed error replaces it"
    )]
    pub(super) fn fixed<const SIZE: usize>(&mut self) -> Result<&'a [u8; SIZE], HeaderError> {
        let error = self.error(MalformedReason::WrongLength);
        self.byte_string(Some(SIZE))?.try_into().map_err(|_| error)
    }

    #[expect(
        clippy::map_err_ignore,
        reason = "HeaderError is Copy and carries only a reason and offset; the Utf8Error detail has no field to occupy"
    )]
    pub(super) fn text(&mut self) -> Result<&'a str, HeaderError> {
        let length_error = self.error(MalformedReason::WrongLength);
        let type_error = self.error(MalformedReason::WrongType);
        let size = usize::try_from(self.head(3)?).map_err(|_| length_error)?;
        str::from_utf8(self.take(size)?).map_err(|_| type_error)
    }

    pub(super) fn boolean(&mut self) -> Result<bool, HeaderError> {
        let error = self.error(MalformedReason::WrongType);
        let code = self.head(7)?;
        if self.offset - error.offset == 1 {
            match code {
                20 => return Ok(false),
                21 => return Ok(true),
                _ => {}
            }
        }
        Err(error)
    }

    pub(super) fn closed_item(&mut self) -> Result<(), HeaderError> {
        let mut pending = 1_u64;
        while pending != 0 {
            let first = self.peek_byte()?;
            let major = first >> 5;
            pending -= 1;
            match major {
                0 | 1 => {
                    self.head(major)?;
                }
                2 => {
                    self.byte_string(None)?;
                }
                3 => {
                    self.text()?;
                }
                4 => pending = pending.saturating_add(self.head(4)?),
                7 => {
                    self.boolean()?;
                }
                _ => return self.head(0).map(|_| ()),
            }
        }
        Ok(())
    }

    pub(super) fn registry_code(&mut self, last: u64, newer: bool) -> Result<u64, HeaderError> {
        self.code(if newer { u64::MAX } else { last })
    }

    /// Read a frame type of a segment of `segment` as a reader of `reader` does (P2-57, P2-58). A
    /// type above the version of the segment is unknown when the segment is above the reader, a
    /// forbidden combination when the reader holds it, and unregistered otherwise.
    fn frame_type(&mut self, segment: u64, reader: u64) -> Result<u64, HeaderError> {
        let start = self.offset;
        let frame_type = self.registry_code(last_frame_type(segment), true)?;
        if segment > reader || frame_type <= last_frame_type(segment) {
            return Ok(frame_type);
        }
        Err(HeaderError {
            reason: if frame_type <= last_frame_type(reader) {
                MalformedReason::ForbiddenCombination
            } else {
                MalformedReason::UnregisteredValue
            },
            offset: start,
        })
    }

    fn option_shape<T>(
        &mut self,
        read: impl FnOnce(&mut Self) -> Result<T, HeaderError>,
    ) -> Result<(), HeaderError> {
        let error = self.error(MalformedReason::WrongLength);
        let size = self.head(4)?;
        if size == 0 {
            return Err(error);
        }
        let tag = self.uint()?;
        match tag {
            1 | 2 if size != tag => return Err(error),
            2 => {
                read(self)?;
            }
            1 => {}
            _ => {
                for _ in 1..size {
                    self.closed_item()?;
                }
            }
        }
        Ok(())
    }

    /// The content record of a `string_index`: the binding of its target occurrence (P5 4.6).
    pub(super) fn string_index_content(&mut self) -> Result<(), HeaderError> {
        self.record(6)?;
        self.uint()?;
        self.option_shape(Self::uint)?;
        self.record(2)?;
        let algorithm = self.uint()?;
        self.byte_string((algorithm == 1).then_some(32))?;
        for _ in 0..3 {
            self.uint()?;
        }
        Ok(())
    }

    /// The content record of a frame type of registry version 3 (P1 3.2): the empty record of a
    /// `snapshot` and a `certification`, `[first_frame, frame_count]` of a `summary`, the slot
    /// fields of a `state_page`, `[revision]` of an `executable`, and the records of the three
    /// index types.
    fn version_three_content(&mut self, frame_type: u64) -> Result<(), HeaderError> {
        match frame_type {
            STRUCTURAL_INDEX => self.structural_index_content(),
            STRING_INDEX => self.string_index_content(),
            SUMMARY => self.uints(2),
            EXECUTABLE => self.uints(1),
            SOURCE_INDEX => self.uints(5),
            STATE_PAGE => {
                self.record(6)?;
                self.uint()?;
                self.fixed::<32>()?;
                self.record(2)?;
                self.record(2)?;
                let algorithm = self.uint()?;
                self.byte_string((algorithm == 1).then_some(32))?;
                self.uint()?;
                for _ in 0..3 {
                    self.uint()?;
                }
                Ok(())
            }
            _ => self.record(0),
        }
    }

    /// A record of `arity` unsigned integers.
    fn uints(&mut self, arity: u64) -> Result<(), HeaderError> {
        self.record(arity)?;
        for _ in 0..arity {
            self.uint()?;
        }
        Ok(())
    }

    /// The content record of a `structural_index`: that of an `index` (P5 4.1a).
    pub(super) fn structural_index_content(&mut self) -> Result<(), HeaderError> {
        self.frame_content(INDEX, false)
    }

    /// The content record of `frame_type`. `sealing` states that the reader implements registry
    /// version 2, so that it knows the records of `keys` and `sealed` frames (P8 4.2, 6.1) and judges
    /// them whatever the segment's version (P1 3.1); otherwise their content stays opaque.
    pub(super) fn frame_content(
        &mut self,
        frame_type: u64,
        sealing: bool,
    ) -> Result<(), HeaderError> {
        if frame_type == 1 {
            self.record(4)?;
            self.uint()?;
            for _ in 0..self.head(4)? {
                self.record(2)?;
                self.uint()?;
                self.uint()?;
            }
            self.uint()?;
            self.uint()?;
            return Ok(());
        }

        let shape: &[u8] = match frame_type {
            2..=4 | 13 => b"uu",
            5..=7 => b"u",
            8 => b"d",
            9 => b"dm",
            10 => b"dumu",
            11 => b"duu",
            12 => b"num",
            14 | 15 => b"ud",
            16 => b"uuudd",
            KEYS if sealing => b"uu",
            SEALED if sealing => b"uud",
            _ => return self.closed_item(),
        };
        self.record(shape.len() as u64)?;
        for field in shape {
            match field {
                b'u' => {
                    self.uint()?;
                }
                b'd' => {
                    self.fixed::<32>()?;
                }
                b'm' => self.option_shape(Self::text)?,
                b'n' => {
                    self.record(2)?;
                    let algorithm = self.uint()?;
                    self.byte_string((algorithm == 1).then_some(32))?;
                }
                _ => unreachable!("unknown wire field in a registry shape"),
            }
        }
        Ok(())
    }

    pub(super) fn storage(
        &mut self,
        newer: bool,
        decoded_length: u64,
        reference: Option<bool>,
    ) -> Result<Storage<'a>, HeaderError> {
        let error = self.error(MalformedReason::WrongLength);
        let size = self.head(4)?;
        if size == 0 {
            return Err(error);
        }
        // A reader that holds `stored_reference` finds it forbidden in a segment of an earlier
        // registry version (P1-40b and P1 2.7 (a)).
        if reference == Some(false)
            && Decoder::new(self.bytes, self.offset).uint() == Ok(STORED_REFERENCE)
        {
            return Err(HeaderError {
                reason: MalformedReason::ForbiddenCombination,
                ..error
            });
        }
        let last_tag = if reference == Some(true) {
            STORED_REFERENCE
        } else {
            2
        };
        let tag = self.registry_code(last_tag, newer)?;
        match tag {
            1 if size == 1 => Ok(Storage::Plain),
            2 if size == 3 => {
                let codec = self.registry_code(1, newer)?;
                let stored_check = self.fixed::<16>()?;
                if decoded_length == 0 {
                    return Err(HeaderError {
                        reason: MalformedReason::ForbiddenCombination,
                        ..error
                    });
                }
                Ok(Storage::Compressed {
                    codec,
                    stored_check,
                })
            }
            1 | 2 => Err(error),
            STORED_REFERENCE if reference == Some(true) => {
                if size != 2 {
                    return Err(error);
                }
                Ok(Storage::Reference {
                    target: self.uint()?,
                })
            }
            _ => {
                for _ in 1..size {
                    self.closed_item()?;
                }
                Ok(Storage::Unknown {
                    tag,
                    encoded: &self.bytes[error.offset..self.offset],
                })
            }
        }
    }

    pub(super) fn signatures(&mut self, newer: bool) -> Result<Vec<Signature<'a>>, HeaderError> {
        // P6 §1 includes the full value head and at most this many value octets.
        const ORDER_PREFIX: usize = 3373;
        let mut previous: &[u8] = &[];
        let mut signatures = Vec::new();
        for _ in 0..self.head(4)? {
            let error = self.error(MalformedReason::UnorderedOrRepeated);
            self.record(3)?;
            let algorithm_error = self.error(MalformedReason::UnregisteredValue);
            let algorithm = self.registry_code(2, newer)?;
            if algorithm < 2 {
                return Err(algorithm_error);
            }
            let key_id = self.fixed::<32>()?;
            let value = self.byte_string(None)?;
            let key_end = self.offset - value.len().saturating_sub(ORDER_PREFIX);
            let order_key = &self.bytes[error.offset..key_end];
            if order_key <= previous {
                return Err(error);
            }
            previous = order_key;
            signatures.push(Signature {
                algorithm,
                key_id,
                value,
            });
        }
        Ok(signatures)
    }

    /// Read the identity fields of a frame. `versions` holds the registry version of the segment and
    /// that of the reader, by which the type is judged; without it the type is any and its flags are
    /// not judged. `held` states that the reader holds the registry version 3 frame types (19 to 26),
    /// so that each has its own flags and content record (P1 3.2, P2 9b); otherwise the type is
    /// unknown and its content stays opaque.
    /// `sealing` states that the reader implements registry version 2 ([`Self::frame_content`]).
    pub(super) fn frame_identity(
        &mut self,
        versions: Option<(u64, u64)>,
        held: bool,
        sealing: bool,
    ) -> Result<Identity<'a>, HeaderError> {
        let start = self.offset;
        let frame_type = match versions {
            Some((segment, reader)) => self.frame_type(segment, reader)?,
            None => self.uint()?,
        };
        let version_three = held && (SNAPSHOT..=SOURCE_INDEX).contains(&frame_type);
        // The types `keys` and `sealed` fix their flags (P8-6), which a reader of registry version
        // 1 does not know.
        let sealed_type = sealing && matches!(frame_type, KEYS | SEALED);
        let check_flags =
            versions.is_some() && (frame_type <= PARITY || sealed_type || version_three);
        let error = self.error(MalformedReason::ForbiddenCombination);
        let critical = self.boolean()?;
        if check_flags && critical != (frame_type < COMMIT || frame_type == SEALED) {
            return Err(error);
        }
        let error = self.error(MalformedReason::ForbiddenCombination);
        let transparent = self.boolean()?;
        if check_flags && transparent != (frame_type == PARITY || frame_type == STATE_PAGE) {
            return Err(error);
        }
        let content_start = self.offset;
        if version_three {
            self.version_three_content(frame_type)?;
        } else {
            self.frame_content(frame_type, sealing)?;
        }
        let content = &self.bytes[content_start..self.offset];
        let length_offset = self.offset;
        let decoded_length = self.uint()?;
        let payload_digest = self.fixed::<32>()?;
        Ok(Identity {
            frame_type,
            critical,
            transparent,
            content,
            length_offset,
            decoded_length,
            payload_digest,
            encoded: &self.bytes[start..self.offset],
        })
    }
}

pub(super) struct Identity<'a> {
    frame_type: u64,
    critical: bool,
    transparent: bool,
    content: &'a [u8],
    length_offset: usize,
    decoded_length: u64,
    payload_digest: &'a [u8; 32],
    pub encoded: &'a [u8],
}

/// Read one deterministic frame envelope at a known item boundary.
///
/// Link decisions, payload processing, capacity, and the meaning of each
/// content value are handled by the reader after envelope decoding.
///
/// # Errors
///
/// Returns [`FrameError`] when the envelope is malformed, or when the decoded
/// length is not valid for the frame type. The error carries the offset of the
/// offending field.
pub fn decode_frame(
    data: &[u8],
    offset: usize,
    registry_version: u64,
) -> Result<Frame<'_>, FrameError> {
    decode_frame_for_reader(data, offset, registry_version, REGISTRY_VERSION)
}

/// Decode a frame that a writer holds in a segment of `registry_version`, which the writer
/// reads at that version.
pub(super) fn decode_written_frame(
    data: &[u8],
    offset: usize,
    registry_version: u64,
) -> Result<Frame<'_>, FrameError> {
    decode_frame_for_reader(data, offset, registry_version, registry_version)
}

pub(super) fn decode_frame_for_reader(
    data: &[u8],
    offset: usize,
    registry_version: u64,
    reader_version: u64,
) -> Result<Frame<'_>, FrameError> {
    let (frame, length_offset) =
        decode_frame_envelope(data, offset, registry_version, reader_version)?;
    check_type_length(frame, length_offset)
}

pub(super) fn check_type_length(frame: Frame<'_>, offset: usize) -> Result<Frame<'_>, FrameError> {
    if !valid_decoded_length(frame.frame_type, frame.decoded_length) {
        return Err(FrameError {
            reason: MalformedReason::OutOfRange,
            offset,
        });
    }
    Ok(frame)
}

pub(super) fn decode_frame_envelope(
    data: &[u8],
    offset: usize,
    registry_version: u64,
    reader_version: u64,
) -> Result<(Frame<'_>, usize), FrameError> {
    decode_envelope(data, offset, registry_version, reader_version, false)
}

/// Read the envelope of a candidate parity frame, judging each element as it is reached.
///
/// The envelope of a frame of type `parity` holds `stored_plain` storage and an empty
/// `signatures` list (P5 6.5). This read refuses a frame of another type, a storage and a
/// `signatures` list that are not those bytes, without walking the storage or the list, so the
/// work at one offset is bounded by the frame's own head and payload lengths (P5 7.2, step 6).
pub(super) fn decode_parity_candidate(
    data: &[u8],
    offset: usize,
    registry_version: u64,
) -> Result<(Frame<'_>, usize), FrameError> {
    decode_envelope(data, offset, registry_version, REGISTRY_VERSION, true)
}

fn decode_envelope(
    data: &[u8],
    offset: usize,
    registry_version: u64,
    reader_version: u64,
    parity_only: bool,
) -> Result<(Frame<'_>, usize), FrameError> {
    let mut decoder = Decoder::new(data, offset);
    let newer = registry_version > reader_version;
    decoder.record(11)?;
    let kind_error = decoder.error(MalformedReason::UnregisteredValue);
    if decoder.uint()? != FRAME {
        return Err(kind_error.into());
    }
    let Identity {
        frame_type,
        critical,
        transparent,
        content,
        length_offset,
        decoded_length,
        payload_digest,
        encoded: identity_fields,
    } = decoder.frame_identity(
        Some((registry_version, reader_version)),
        holds_structural_index(registry_version, reader_version),
        reader_version >= 2,
    )?;

    let error = decoder.error(MalformedReason::ForbiddenCombination);
    if parity_only && (frame_type != PARITY || !decoder.starts_with(&PLAIN_STORAGE)) {
        return Err(error.into());
    }
    let held = holds_string_index(registry_version, reader_version);
    // The container checks of a sealed frame precede the rules of a reference (P1-40b): P8-19
    // judges its storage once its payload is verified.
    let sealed = reader_version >= SEALED_REGISTRY && frame_type == SEALED;
    let reference = reference_storage(registry_version, reader_version);
    let storage = decoder.storage(newer, decoded_length, reference)?;
    // A parity frame, and from registry version 3 a certification, a state slot, an operation
    // descriptor and both unit and source indexes, are stored plain (P1 3.2; P11 1.1). A storage tag
    // that the reader does not hold is no violation of that rule: its payload stays unchecked
    // (P1 3.3, P2-60). Parity is the exception (P1 3.1).
    let plain_only = match frame_type {
        PARITY => true,
        CERTIFICATION | STATE_PAGE | EXECUTABLE | STRING_INDEX | SOURCE_INDEX => {
            held && !matches!(storage, Storage::Unknown { .. })
        }
        _ => false,
    };
    if plain_only && storage != Storage::Plain {
        return Err(error.into());
    }
    let refers = matches!(storage, Storage::Reference { .. }) && !sealed;
    if refers && (!reference_eligible(frame_type) || decoded_length == 0) {
        return Err(error.into());
    }
    let payload_error = decoder.error(MalformedReason::ForbiddenCombination);
    let stored_payload = decoder.byte_string(None)?;
    if refers && !stored_payload.is_empty() {
        return Err(payload_error.into());
    }
    let identifier = decoder.fixed::<32>()?;
    let error = decoder.error(MalformedReason::ForbiddenCombination);
    if parity_only && !decoder.starts_with(&NO_SIGNATURES) {
        return Err(error.into());
    }
    let signatures = decoder.signatures(newer)?;
    // A parity frame, a certification and a state slot carry no signature (P1 3.2; P11 1.1).
    if (frame_type == PARITY || (held && matches!(frame_type, CERTIFICATION | STATE_PAGE)))
        && !signatures.is_empty()
    {
        return Err(error.into());
    }
    Ok((
        Frame {
            frame_type,
            critical,
            transparent,
            content,
            decoded_length,
            payload_digest,
            storage,
            stored_payload,
            identifier,
            signatures,
            encoded_signatures_size: decoder.offset - error.offset,
            identity_fields,
            next_offset: decoder.offset,
        },
        length_offset,
    ))
}

/// Write a frame with plain storage and no signatures.
///
/// Supply the deterministic encoding of the content record and decoded bytes
/// that satisfy the rules of the selected frame type. The frame types are those
/// of registry version 1 and the `structural_index` of registry version 3.
///
/// # Errors
///
/// Returns [`FrameError`] when `frame_type` is not registered, when `content`
/// does not decode exactly to its record, or when the length of `payload` is
/// not valid for `frame_type`.
pub fn encode_plain_frame(
    predecessor: &[u8; 32],
    frame_type: u64,
    content: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>, FrameError> {
    encode_plain_frame_with_identifier(predecessor, frame_type, content, payload)
        .map(|(encoded, _)| encoded)
}

#[expect(
    clippy::map_err_ignore,
    reason = "the conversion error carries no detail, so the typed error replaces it"
)]
pub(super) fn encode_plain_frame_with_identifier(
    predecessor: &[u8; 32],
    frame_type: u64,
    content: &[u8],
    payload: &[u8],
) -> Result<(Vec<u8>, [u8; 32]), FrameError> {
    let mut encoded = vec![0x8b, 0x02];
    if !(1..=PARITY).contains(&frame_type) && frame_type != STRUCTURAL_INDEX {
        return Err(FrameError {
            reason: MalformedReason::UnregisteredValue,
            offset: encoded.len(),
        });
    }
    encoded.extend(wire::encode(&Value::from(frame_type)));
    encoded.push(if frame_type < COMMIT { 0xf5 } else { 0xf4 });
    encoded.push(if frame_type == PARITY { 0xf5 } else { 0xf4 });
    let offset = encoded.len();
    let mut decoder = Decoder::new(content, 0);
    if frame_type == STRUCTURAL_INDEX {
        decoder.structural_index_content()
    } else {
        decoder.frame_content(frame_type, false)
    }
    .map_err(|error| FrameError {
        reason: error.reason,
        offset: offset + error.offset,
    })?;
    if decoder.offset != content.len() {
        return Err(FrameError {
            reason: MalformedReason::WrongLength,
            offset: offset + decoder.offset,
        });
    }
    encoded.extend_from_slice(content);

    let error = FrameError {
        reason: MalformedReason::OutOfRange,
        offset: encoded.len(),
    };
    let length = u64::try_from(payload.len()).map_err(|_| error)?;
    if !valid_decoded_length(frame_type, length) {
        return Err(error);
    }
    let mut length_head = wire::encode(&Value::from(length));
    encoded.extend_from_slice(&length_head);
    encoded.extend_from_slice(&DIGEST_HEAD);
    encoded.extend_from_slice(&payload_digest(payload));
    let identifier = frame_identifier(predecessor, &encoded[2..]);

    encoded.extend_from_slice(&[0x81, 0x01]);
    // A byte string and a uint use the same preferred argument encoding.
    length_head[0] |= 0x40;
    encoded.extend(length_head);
    encoded.reserve(payload.len() + DIGEST_HEAD.len() + identifier.len() + 1);
    encoded.extend_from_slice(payload);
    encoded.extend_from_slice(&DIGEST_HEAD);
    encoded.extend_from_slice(&identifier);
    encoded.push(0x80);
    Ok((encoded, identifier))
}
