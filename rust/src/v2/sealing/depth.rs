// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The two roots inside a seal: the inner record and the decoded inner payload (P8 7.2, DEPTH).
//!
//! Each root is judged in the order of its bytes. For a reader of registry version 3 or later, an
//! item deeper than the bound in either refuses the sealed frame for its depth, unless a typed
//! failure is decided by the bytes before that item (P1 6.3a, "Shallow findings").

use super::{
    code::{
        malformed_code, FORBIDDEN_COMBINATION, OUT_OF_RANGE, PADDING, WRONG_LENGTH, WRONG_TYPE,
    },
    crypto::padme,
    inner::{InnerStop, MemberEntry},
};
use crate::v2::{
    attachments::{EXTERNAL, PACK},
    frame::{reference_storage, SNAPSHOT, STORED_REFERENCE, STRUCTURAL_REGISTRY_VERSION},
    framing::{
        walk_item, FramingReason, Stop, CBOR_PAYLOAD_TYPES, NESTING_LIMIT, NESTING_REGISTRY_VERSION,
    },
    payload::judge_cbor,
    sparse::{decode_bindings, decode_suppression},
    typed_judge::id_base_differs,
    Decoder, HeaderError, MalformedReason,
};

/// The `sealed_inner_type` codes above those that are frame types of the same number (P8 3.2).
const INNER_EXTERNAL: u64 = 8;
const INNER_PACK: u64 = 9;
const INNER_SEALED_MEMBERS: u64 = 10;
/// The inner type of a sealed snapshot, which registry version 3 adds (P8 6.8).
const INNER_SNAPSHOT: u64 = 11;
/// The frame types that a rule of this module names.
const FRAME_TERMS: u64 = 1;
const FRAME_BINDINGS: u64 = 6;
const FRAME_SUPPRESS: u64 = 7;
/// The one codec of `sealed_storage` that this reader holds.
const LAST_CODEC: u64 = 1;

/// The registry versions that judge an inner root: the segment's and the reader's.
#[derive(Clone, Copy)]
pub(super) struct Versions {
    pub(super) segment: u64,
    pub(super) reader: u64,
}

impl Versions {
    /// Whether the segment declares a version above the reader's (P1 2.7).
    fn newer(self) -> bool {
        self.segment > self.reader
    }

    /// The nesting bound of the reader, which the version of the segment does not decide.
    fn bound(self) -> Option<usize> {
        (self.reader >= NESTING_REGISTRY_VERSION).then_some(NESTING_LIMIT)
    }
}

/// The type of an inner frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum InnerType {
    /// The frame type that the inner frame has.
    Frame(u64),
    /// A sealed member index, which is no frame type (P8 8.3).
    Members,
    /// A type that only a later registry version holds (P8-33).
    Unknown,
}

/// The fields of an inner record that passes step 8 (P8 7.2).
pub(super) struct Record<'a> {
    pub(super) inner_type: InnerType,
    pub(super) content: &'a [u8],
    pub(super) decoded_length: u64,
    pub(super) digest: &'a [u8; 32],
    /// `None` for a plain payload, and otherwise how it is stored.
    pub(super) codec: Option<u64>,
    /// Whether the reader holds the storage tag. A later one is an unknown codec (P8-32).
    pub(super) known_storage: bool,
    pub(super) payload: &'a [u8],
}

impl Record<'_> {
    /// Whether the storage is `stored_compressed`, whatever its codec.
    fn compressed(&self) -> bool {
        self.known_storage && self.codec.is_some()
    }
}

/// Judge step 8 for the padded plaintext `padded`: the record in the order of its bytes (P8-32),
/// then the padding after it (P8-31), then the field rules of its type (P8-33 and P8-66).
///
/// # Errors
///
/// Returns the first violation, or the refusal for depth when none precedes the first item that
/// is too deep.
pub(super) fn read_record(padded: &[u8], versions: Versions) -> Result<Record<'_>, InnerStop> {
    let malformed = |error: HeaderError| InnerStop::Malformed(malformed_code(error.reason));
    let end = match walk_item(padded, 0, versions.bound()) {
        Ok(end) => end,
        Err(Stop::Depth(refused)) => {
            // A read that needs the refused item or a later byte fails at the end of the prefix.
            return Err(match record_fields(&padded[..refused], versions) {
                Err(error) if error.offset < refused => malformed(error),
                _ => InnerStop::NestingDepth,
            });
        }
        Err(Stop::Delimit(failure)) => {
            let reason = match failure.reason {
                FramingReason::TornTail => WRONG_LENGTH,
                FramingReason::UndelimitableInput => WRONG_TYPE,
            };
            return Err(InnerStop::Malformed(reason));
        }
    };
    let record = record_fields(&padded[..end], versions).map_err(malformed)?;
    if padded.len() != padme(end) || padded[end..].iter().any(|byte| *byte != 0) {
        return Err(InnerStop::Malformed(PADDING));
    }
    match record.inner_type {
        InnerType::Frame(EXTERNAL) if record.decoded_length != 0 => {
            Err(InnerStop::Malformed(OUT_OF_RANGE))
        }
        // A compressed payload is not empty (P1-35), and that of a snapshot is refused before it is
        // decoded (P8-66).
        inner_type
            if record.compressed()
                && (record.decoded_length == 0 || inner_type == InnerType::Frame(SNAPSHOT)) =>
        {
            Err(InnerStop::Malformed(FORBIDDEN_COMBINATION))
        }
        _ => Ok(record),
    }
}

/// The type of an inner record at the cursor (P8-32, P2-57 and P2-63).
fn inner_type(walk: &mut Decoder<'_>, versions: Versions) -> Result<InnerType, HeaderError> {
    let unregistered = walk.error(MalformedReason::UnregisteredValue);
    let forbidden = walk.error(MalformedReason::ForbiddenCombination);
    let holds_snapshot = versions.reader >= STRUCTURAL_REGISTRY_VERSION;
    match walk.uint()? {
        0 => Err(unregistered),
        kind @ FRAME_TERMS..=FRAME_SUPPRESS => Ok(InnerType::Frame(kind)),
        INNER_EXTERNAL => Ok(InnerType::Frame(EXTERNAL)),
        INNER_PACK => Ok(InnerType::Frame(PACK)),
        INNER_SEALED_MEMBERS => Ok(InnerType::Members),
        INNER_SNAPSHOT if holds_snapshot => {
            if versions.segment < STRUCTURAL_REGISTRY_VERSION {
                Err(forbidden)
            } else {
                Ok(InnerType::Frame(SNAPSHOT))
            }
        }
        _ if versions.newer() => Ok(InnerType::Unknown),
        _ => Err(unregistered),
    }
}

/// The fields of `sealed_inner` in the order of their bytes. The shape of `inner_content` is judged
/// here, and its values at step 10 (P8-32, P8-33).
fn record_fields(bytes: &[u8], versions: Versions) -> Result<Record<'_>, HeaderError> {
    let mut walk = Decoder::new(bytes, 0);
    walk.record(6)?;
    let inner_type = inner_type(&mut walk, versions)?;
    let start = walk.offset;
    match inner_type {
        InnerType::Frame(SNAPSHOT) => walk.record(0)?,
        InnerType::Frame(kind) => walk.frame_content(kind, true)?,
        InnerType::Members => {
            walk.record(2)?;
            walk.uint()?;
            walk.uint()?;
        }
        InnerType::Unknown => walk.closed_item()?,
    }
    let content = &bytes[start..walk.offset];
    let decoded_length = walk.uint()?;
    let digest = walk.fixed::<32>()?;
    let (codec, known_storage) = sealed_storage(&mut walk, versions)?;
    Ok(Record {
        inner_type,
        content,
        decoded_length,
        digest,
        codec,
        known_storage,
        payload: walk.byte_string(None)?,
    })
}

/// The codec that `sealed_storage` states, `None` for `stored_plain`, and whether the reader holds
/// the storage tag (P8 6.6, P8-32).
fn sealed_storage(
    walk: &mut Decoder<'_>,
    versions: Versions,
) -> Result<(Option<u64>, bool), HeaderError> {
    let wrong_length = walk.error(MalformedReason::WrongLength);
    let arity = walk.head(4)?;
    if arity == 0 {
        return Err(wrong_length);
    }
    let unregistered = walk.error(MalformedReason::UnregisteredValue);
    let forbidden = walk.error(MalformedReason::ForbiddenCombination);
    match walk.uint()? {
        1 if arity == 1 => Ok((None, true)),
        2 if arity == 2 => {
            let unregistered = walk.error(MalformedReason::UnregisteredValue);
            let codec = walk.uint()?;
            if codec == 0 || codec > LAST_CODEC && !versions.newer() {
                return Err(unregistered);
            }
            Ok((Some(codec), true))
        }
        1 | 2 => Err(wrong_length),
        // An inner record has no `stored_reference` (P1-40b).
        STORED_REFERENCE if reference_storage(versions.segment, versions.reader).is_some() => {
            Err(forbidden)
        }
        tag if tag > STORED_REFERENCE - 1 && versions.newer() => {
            for _ in 1..arity {
                walk.closed_item()?;
            }
            Ok((Some(tag), false))
        }
        _ => Err(unregistered),
    }
}

/// What step 10 makes of the decoded payload of an inner record before the fold judges it.
pub(super) enum Judged {
    /// No failure is decided here.
    Passed,
    /// A typed failure, with its reason.
    Failure(u64),
    /// No typed failure precedes the first item that is too deep.
    Refused,
    /// The first failure is a value that only a later registry version holds (P8-33).
    Newer,
}

/// Judge the depth and the grammar of the decoded payload of an inner frame. `next_id` is the id
/// base that a `terms` frame at this position has to state: a frame with another base is left to
/// the fold, which gives that failure before any other.
pub(super) fn judge_payload(
    record: &Record<'_>,
    payload: &[u8],
    next_id: u128,
    versions: Versions,
) -> Judged {
    let failure = |error: HeaderError| Judged::Failure(malformed_code(error.reason));
    let kind = match record.inner_type {
        InnerType::Unknown => return Judged::Newer,
        // The grammar of a member index names every item and none as deep as the bound, so a deep
        // payload fails the rules of the index.
        InnerType::Members => return Judged::Passed,
        InnerType::Frame(kind) => kind,
    };
    if !CBOR_PAYLOAD_TYPES.contains(&kind) {
        return Judged::Passed;
    }
    let base = u64::try_from(next_id).unwrap_or(u64::MAX);
    if kind == FRAME_TERMS && id_base_differs(record.content, base) {
        return Judged::Passed;
    }
    let (nesting, typed) = judge_cbor(
        kind,
        payload,
        record.content,
        versions.segment,
        versions.reader,
    );
    // The fold judges the payload of a terms, row or pack frame that the bound does not refuse,
    // but for a code below its lower bound, which is malformed in every segment (P2-63).
    let judged_here = |error: &HeaderError| {
        matches!(kind, FRAME_BINDINGS | FRAME_SUPPRESS | SNAPSHOT)
            || versions.newer() && error.reason == MalformedReason::UnregisteredValue
    };
    if let Some(error) = typed.filter(|error| nesting.is_some() || judged_here(error)) {
        return failure(error);
    }
    if nesting.is_some() {
        return Judged::Refused;
    }
    let decoded = match kind {
        FRAME_BINDINGS => decode_bindings(record.content, payload).err(),
        FRAME_SUPPRESS => decode_suppression(record.content, payload).err(),
        _ => None,
    };
    match decoded {
        // The typed grammar has judged every code below its lower bound (P2-63).
        Some(error) if versions.newer() && error.reason == MalformedReason::UnregisteredValue => {
            Judged::Newer
        }
        Some(error) => failure(error),
        None => Judged::Passed,
    }
}

/// The `first` and `count` of the content record of a sealed member index, and the entries of its
/// payload (P8 8.3), each in the order of its bytes.
pub(super) fn read_members(
    content: &[u8],
    payload: &[u8],
) -> Result<((u64, u64), Vec<MemberEntry>), HeaderError> {
    let mut record = Decoder::new(content, 0);
    record.record(2)?;
    let stated = (record.uint()?, record.uint()?);
    let mut walk = Decoder::new(payload, 0);
    let mut entries = Vec::new();
    for _ in 0..walk.head(4)? {
        walk.record(3)?;
        entries.push(MemberEntry {
            digest: *walk.fixed::<32>()?,
            ordinal: walk.uint()?,
            member: walk.uint()?,
        });
    }
    walk.end()?;
    Ok((stated, entries))
}
