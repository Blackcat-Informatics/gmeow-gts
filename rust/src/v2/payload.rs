// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Stored and decoded checks with a file-wide capacity (P1 §§5.3–5.4).

use std::{borrow::Cow, io::Read};

use structured_zstd::decoding::{BlockDecodingStrategy, FrameDecoder};

use super::{
    frame::{
        check_stored_chunks, holds_string_index, last_frame_type, payload_digest,
        reference_eligible, reference_storage, Frame, Storage, SOURCE_INDEX, STRING_INDEX,
    },
    framing::{
        byte_chunks, nesting_refusal, CBOR_PAYLOAD_TYPES, NESTING_LIMIT, NESTING_REFUSED_DEPTH,
        NESTING_REGISTRY_VERSION, SHALLOW_PAYLOAD_TYPES,
    },
    sealing::open::SEALED,
    typed_judge::typed_failure,
    Decoder, HeaderError, MalformedReason, SEALED_REGISTRY,
};

/// How a read obtains its bytes, which selects the steps and the debits it makes (P7 3.7 and 2.2)
/// and is the `access` of the capacity that its result records.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ReadAccess {
    /// Every step of P7 3.1 to 3.6 runs.
    #[default]
    Whole,
    /// The steps of the table STEPS BY ACCESS for `forward` run: no labelling runs (R15 and R18 are
    /// not run, so no tag 3, 4 or 6 is debited), no fold is formed and no `content_digest` is
    /// given, and a signature that healing gives a new subject is verified again on that subject
    /// (P7 2.2, 3.7 and 3.8).
    Forward,
}

/// The byte, item and labelling limits that bound one read, and the registry version the reader
/// declares.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReadCapacity {
    /// The largest stored payload accepted for one frame, in bytes.
    pub stored_bytes_per_frame: u64,
    /// The largest decoded payload accepted for one frame, in bytes.
    pub decoded_bytes_per_frame: u64,
    /// The largest total decoded payload accepted for one read, in bytes.
    pub decoded_bytes_per_read: u64,
    /// The largest total formed length of the terms of one read, in bytes (P3 "Front coding"). A
    /// `terms` frame that takes the total above it is refused (P2 `total_formed`).
    pub formed_bytes_per_read: u64,
    /// The largest total length of the `recipe` and `value` declarations that one read rebuilds,
    /// in bytes (P4 6.3). A declaration that takes the total above it is refused (P2
    /// `total_rebuilt`).
    pub rebuilt_bytes_per_read: u64,
    /// The largest number of items accepted for one read.
    pub items_per_read: u64,
    /// The registry version that the reader declares. From version 3 the reader bounds nesting
    /// depth at 1024 in the wire framing and in each decoded payload, in a segment of any
    /// registry version (P1 6.3a); an earlier version applies no bound.
    pub registry_version: u64,
    /// The access of the read.
    pub access: ReadAccess,
    /// The labelling credit of the work budget (P7 section 2.2): each L1 run of a fold of a whole
    /// read debits it, and only `read_wire_with_inputs` runs the labelling and charges it. The
    /// wire-level readers and a forward read debit nothing from it.
    /// The cryptographic credit is an argument of the reading function.
    pub labelling_units: u64,
    /// The largest number of labelled lines of one fold or of the labelled set of a file (P3).
    pub labelled_lines: u64,
    /// The largest total weight of the labelled lines of one read, in bytes (P3).
    pub labelled_bytes_per_read: u64,
}

impl Default for ReadCapacity {
    fn default() -> Self {
        Self {
            formed_bytes_per_read: super::FORMED_BYTES_PER_READ,
            rebuilt_bytes_per_read: 1 << 37,
            stored_bytes_per_frame: 1 << 26,
            decoded_bytes_per_frame: 1 << 26,
            decoded_bytes_per_read: 1 << 36,
            items_per_read: 1 << 26,
            registry_version: 1,
            access: ReadAccess::Whole,
            labelling_units: u64::MAX,
            labelled_lines: 1 << 26,
            labelled_bytes_per_read: 1 << 37,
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
    /// The target of a `stored_reference` is not an earlier ordinary frame of the same type that
    /// carries its own payload and is linked, or its payload is damaged (P1-40c).
    ReferenceTarget,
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
    /// The first typed failure of the payload of a CBOR frame (P3 7.1), with its offset
    /// relative to the start of the decoded payload. Set only for a [`PayloadState::Verified`]
    /// payload, and also when a deeper item follows the failure (P1 6.3a, "Shallow findings"):
    /// the frame is then malformed, not refused for its depth.
    pub typed_failure: Option<HeaderError>,
    /// Whether a [`PayloadState::Unchecked`] payload is that of the target of a stored reference.
    /// The finding of the target identifies the refusal, so the referring frame has none (P1-40c
    /// rule 2).
    pub from_target: bool,
}

/// What the lookup of the target of a `stored_reference` found (P1 3.1a).
#[derive(Clone, Debug)]
pub(super) enum ReferenceTarget<'a> {
    /// The target payload is verified; holds its decoded bytes.
    Verified(Cow<'a, [u8]>),
    /// The target payload is unchecked, and so is that of the referring frame, for the same reason.
    Unchecked(PayloadRefusal),
    /// The lookup failed or the target payload is damaged.
    Damaged,
}

pub(super) struct PayloadFields<'a> {
    /// The frame type when the payload is a CBOR root that the nesting bound applies to.
    cbor_type: Option<u64>,
    storage: Storage<'a>,
    stored: &'a [u8],
    decoded_length: u64,
    digest: &'a [u8; 32],
    content_size: usize,
    /// The content record of the frame; empty for a frame whose envelope is malformed.
    content: &'a [u8],
    signatures_size: usize,
    /// The lookup of the target of a `stored_reference`; `None` when the caller made none.
    target: Option<ReferenceTarget<'a>>,
}

impl<'a> PayloadFields<'a> {
    /// The target that a `stored_reference` names.
    pub(super) const fn reference(&self) -> Option<u64> {
        match self.storage {
            Storage::Reference { target } => Some(target),
            _ => None,
        }
    }

    /// Check a `stored_reference` against the lookup `target` that the caller made in its segment.
    pub(super) fn with_target(mut self, target: ReferenceTarget<'a>) -> Self {
        self.target = Some(target);
        self
    }
}

impl PayloadFields<'_> {
    /// The code of the storage that the reader does not hold ([`Storage::unknown_codec`]).
    pub(super) fn unknown_codec(&self) -> Option<u64> {
        self.storage.unknown_codec()
    }

    /// Check the stored bytes as the payload, whatever the `storage` field holds: the payload
    /// check of a sealed frame decodes nothing (P8 7.2 step 1).
    pub(super) fn stored_plain(mut self) -> Self {
        self.storage = Storage::Plain;
        self
    }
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
            content: frame.content,
            signatures_size: frame.encoded_signatures_size,
            target: None,
        }
    }
}

/// The stored check and the payload fields of a frame of `frame_type` whose envelope is malformed,
/// in a segment of `segment` read at `reader`. A payload field outside its grammar is an error, as is
/// a recognized form other than `stored_plain` on a `string_index` or a `source_index` and a
/// reference that P1-40b refuses: each leaves the payload damaged (P1 5.4, step 0). A fault of
/// another field does not stop the payload check. That of a sealed frame reads the stored bytes as
/// the payload when its storage has a violation of value or none, in a segment of every version that
/// a reader of the type meets (P8 7.2, step 1).
pub(super) fn malformed_payload<'a>(
    data: &'a [u8],
    fields: &[usize; 11],
    frame_type: Option<u64>,
    (segment, reader): (u64, u64),
) -> (Option<bool>, Result<PayloadFields<'a>, HeaderError>) {
    let sealed = reader >= SEALED_REGISTRY && frame_type == Some(SEALED);
    let reference = reference_storage(segment, reader).map(|held| held || sealed);
    let decoded = || Decoder::new(data, fields[4]).uint();
    let mut storage = Decoder::new(data, fields[6]);
    let mut stored = Decoder::new(data, fields[7]);
    let storage = storage.storage(segment > reader, 1, reference);
    let stored = stored.byte_string(None);
    let matches = storage
        .as_ref()
        .ok()
        .and_then(|storage| check_stored_chunks(*storage, byte_chunks(data, fields[7])?));
    let parse = || {
        let storage = match storage {
            Ok(_) if sealed => Storage::Plain,
            Err(error)
                if sealed
                    && matches!(
                        error.reason,
                        MalformedReason::UnregisteredValue | MalformedReason::ForbiddenCombination
                    ) =>
            {
                Storage::Plain
            }
            storage => storage?,
        };
        let refused = match storage {
            Storage::Plain | Storage::Unknown { .. } => false,
            Storage::Reference { .. } => {
                !frame_type.is_some_and(reference_eligible)
                    || decoded()? == 0
                    || !stored.as_ref().is_ok_and(|bytes| bytes.is_empty())
            }
            Storage::Compressed { .. } => {
                holds_string_index(segment, reader)
                    && matches!(frame_type, Some(STRING_INDEX | SOURCE_INDEX))
            }
        };
        if refused {
            return Err(Decoder::new(data, fields[6]).error(MalformedReason::ForbiddenCombination));
        }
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
            content: &[],
            signatures_size: fields[10] - fields[9],
            target: None,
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

#[derive(Clone)]
pub(super) struct PayloadBudget {
    capacity: ReadCapacity,
    total: u64,
    refused: bool,
    prepaid: Option<u64>,
}

impl PayloadBudget {
    pub(super) fn reader_version(&self) -> u64 {
        self.capacity.registry_version
    }

    pub(super) fn new(capacity: ReadCapacity) -> Self {
        Self {
            capacity,
            total: 0,
            refused: false,
            prepaid: None,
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

    /// The decoded bytes that the total of the read has admitted.
    pub(super) fn total(&self) -> u64 {
        self.total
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
        registry: u64,
    ) -> PayloadCheck<'a> {
        let admitted = self.admit(fields);
        let from_target = admitted.is_ok()
            && matches!(fields.storage, Storage::Reference { .. })
            && matches!(fields.target, Some(ReferenceTarget::Unchecked(_)));
        let (state, typed_failure) = match admitted {
            Ok(()) => check_payload(fields, registry, self.capacity.registry_version),
            Err(reason) => (PayloadState::Unchecked(reason), None),
        };
        PayloadCheck {
            stored_matches,
            state,
            typed_failure,
            from_target,
        }
    }
}

impl<'a> PayloadCheck<'a> {
    /// The outcome of the own checks of a `stored_reference` (P1 5.4 steps 5 to 7) over the payload
    /// of `target`, whose refusal for depth does not stand in the end. `None` when the target has
    /// no decoded payload.
    pub(super) fn resolved(
        &self,
        frame: &Frame<'a>,
        target: &Self,
        registry: u64,
        reader: u64,
    ) -> Option<Self> {
        let (PayloadState::Verified(payload) | PayloadState::Deep { payload, .. }) = &target.state
        else {
            return None;
        };
        let fields =
            PayloadFields::from(frame).with_target(ReferenceTarget::Verified(payload.clone()));
        let (state, typed_failure) = check_payload(&fields, registry, reader);
        Some(Self {
            stored_matches: self.stored_matches,
            state,
            typed_failure,
            from_target: false,
        })
    }

    /// Whether the decoded payload of a frame of `frame_type` is a root for the reader of registry
    /// version `reader` and holds an item deeper than the nesting bound, with or without a typed
    /// finding that stands before it.
    pub(super) fn holds_too_deep(&self, frame_type: Option<u64>, reader: u64) -> bool {
        match &self.state {
            PayloadState::Deep { .. } => true,
            PayloadState::Verified(payload) => {
                frame_type.is_some_and(|kind| is_root(kind, reader))
                    && nesting_offset(payload, reader).is_some()
            }
            _ => false,
        }
    }

    /// Refuse the payload for its depth and drop any typed finding: the outcome of a frame that
    /// no rule of a part judges (P1 6.3a, "Shallow findings").
    pub(super) fn refuse_depth(&mut self) {
        self.state = PayloadState::Unchecked(PayloadRefusal::TOO_DEEP);
        self.typed_failure = None;
        self.from_target = false;
    }

    /// Give a `stored_reference` the refusal of its target for depth, unless the steps before the
    /// lookup or the lookup itself decide its outcome (P1-40c). The checks of its length and its
    /// digest come after the state of the target, so they decide nothing here. Returns whether the
    /// refusal is inherited.
    pub(super) fn inherit_depth(&mut self) -> bool {
        let looked_up = matches!(
            self.state,
            PayloadState::Verified(_)
                | PayloadState::Deep { .. }
                | PayloadState::Unchecked(PayloadRefusal::NestingDepth(_))
                | PayloadState::Damaged(
                    PayloadDamage::DecodedLength | PayloadDamage::PayloadDigest
                )
        );
        if looked_up {
            self.refuse_depth();
            self.from_target = true;
        }
        looked_up
    }
}

/// Whether the decoded payload of a frame of `frame_type` is a CBOR root for the reader of
/// registry version `reader` (P1 6.3a).
fn is_root(frame_type: u64, reader: u64) -> bool {
    CBOR_PAYLOAD_TYPES.contains(&frame_type) && frame_type <= last_frame_type(reader)
}

/// The offset of the first item of `decoded` that the bound refuses for a reader of registry
/// version `reader`. The version of the segment decides nothing (P1 6.3a).
fn nesting_offset(decoded: &[u8], reader: u64) -> Option<usize> {
    (reader >= NESTING_REGISTRY_VERSION)
        .then(|| nesting_refusal(decoded, NESTING_LIMIT))
        .flatten()
}

fn check_payload<'a>(
    fields: &PayloadFields<'a>,
    registry: u64,
    reader: u64,
) -> (PayloadState<'a>, Option<HeaderError>) {
    use PayloadDamage::{CodecConstraint, DecodeFailed, DecodedLength};
    let decoded = match fields.storage {
        Storage::Plain if fields.stored.len() as u64 == fields.decoded_length => {
            Cow::Borrowed(fields.stored)
        }
        Storage::Plain => return (PayloadState::Damaged(DecodedLength), None),
        Storage::Reference { .. } => match &fields.target {
            None | Some(ReferenceTarget::Damaged) => {
                return (PayloadState::Damaged(PayloadDamage::ReferenceTarget), None)
            }
            Some(ReferenceTarget::Unchecked(refusal)) => {
                return (PayloadState::Unchecked(*refusal), None)
            }
            Some(ReferenceTarget::Verified(bytes)) => {
                if bytes.len() as u64 != fields.decoded_length {
                    return (PayloadState::Damaged(DecodedLength), None);
                }
                bytes.clone()
            }
        },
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
    let (nesting, failure) = match fields.cbor_type.filter(|&kind| is_root(kind, reader)) {
        Some(frame_type) => judge_cbor(frame_type, &decoded, fields.content, registry, reader),
        None => (None, None),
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

/// The nesting bound and the typed grammar over the decoded CBOR payload of a frame of
/// `frame_type` with the content record `content`: the offset of the first too-deep item, and the
/// first typed failure decided before it. A clear frame and the inner frame of a sealed frame are
/// judged by this one function (P8 7.2, DEPTH).
pub(super) fn judge_cbor(
    frame_type: u64,
    decoded: &[u8],
    content: &[u8],
    registry: u64,
    reader: u64,
) -> (Option<usize>, Option<HeaderError>) {
    let nesting =
        nesting_offset(decoded, reader).filter(|_| !SHALLOW_PAYLOAD_TYPES.contains(&frame_type));
    // A typed failure decided before the first too-deep item stands in place of the refusal
    // (P1 6.3a, "Shallow findings"): the payload stays verified and the frame is malformed.
    // Without a too-deep item the walk covers the whole payload.
    let failure = typed_failure(
        frame_type,
        decoded,
        content,
        nesting.unwrap_or(decoded.len()),
        registry,
        reader,
    );
    (nesting, failure)
}

/// The stored-check bytes of a storage that has none: the inner payload of a sealed record has no
/// stored check, because the cipher authenticates every byte (P8 6.6).
const NO_STORED_CHECK: [u8; 16] = [0; 16];

/// The payload check of the inner payload of a sealed record (P8 7.2 step 9, P1 5.4 steps 3 to 7):
/// `stored` is decoded by `codec`, or taken as the decoded payload when `codec` is `None`, and the
/// decoded length and the payload digest are checked. Steps 1 and 2 of that check, the size limits,
/// are the caller's, and so is the nesting bound on the decoded bytes.
pub(super) fn check_inner<'a>(
    codec: Option<u64>,
    stored: &'a [u8],
    decoded_length: u64,
    digest: &'a [u8; 32],
) -> PayloadState<'a> {
    let storage = match codec {
        None => Storage::Plain,
        Some(codec) => Storage::Compressed {
            codec,
            stored_check: &NO_STORED_CHECK,
        },
    };
    let fields = PayloadFields {
        cbor_type: None,
        storage,
        stored,
        decoded_length,
        digest,
        content_size: 0,
        content: &[],
        signatures_size: 0,
        target: None,
    };
    // INVARIANT: no CBOR type is named, so this check applies no typed grammar and reads neither
    // registry argument. The nesting bound of the inner payload is the caller's (P8 7.2, DEPTH).
    check_payload(&fields, 0, 0).0
}

/// The generated zstd frame header `H(D)` of a decoded length `size` (P1, "The zstd constraint").
pub(super) fn zstd_header(size: u64) -> Vec<u8> {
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
