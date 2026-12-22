// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The P7 `read_result` of a complete read with the access `whole` or `forward`, encoded
//! deterministically (P7 section 1.1). A forward read is the result of the stream point whose end
//! is declared at the end of the input (P7 3.7, FIELDS BY ACCESS).
//!
//! Forward access records damaged and resynchronised segments, verified and refused
//! frames, and the findings of the stream point without forming a fold. Whole access
//! reports complete linked segments with verified payloads. The encoder returns a
//! typed [`ResultError`] for fields it cannot decide.

mod canonical;
mod forward;
mod framing;
mod index;
mod order;
mod profiles;
mod units;

use std::{borrow::Cow, fmt};

use super::{
    attachments::{BLOB, CHUNK, EXTERNAL, PACK, RECIPE, VALUE},
    fold::{FoldOutcome, FoldRefusal},
    frame::{
        is_closing_index, last_frame_type, Frame, FrameError, Storage, CERTIFICATION, EXECUTABLE,
        INDEX, PARITY, SNAPSHOT, SOURCE_INDEX, STATE_PAGE, STRING_INDEX, STRUCTURAL_INDEX, SUMMARY,
    },
    index::IndexOutcome,
    payload::PayloadCheck,
    rdf::{ProjectionError, RecordFindings},
    read_result::head,
    reader::{
        Authenticity, ClosingFinding, Dispatch, FlagFields, ItemKind, Judgement, LinkState, Opener,
        PayloadDamage, PayloadRefusal, PayloadState, ReadCapacity, ReadInputError, ReadStop,
        UncommittedTail, WireFrame, WireItem, WireRead, WireSegment,
    },
    sealing::{malformed_code, InnerFrame, NotOpened, SealedFinding, SealedOutcome, KEYS, SEALED},
    signature::{KeyInputs, SignatureStatus},
    source_index::SourceIndexClaim,
    summary::SummaryClaims,
    Decoder, Header, MalformedReason, SEALED_REGISTRY,
};

/// The code of the `access` value `whole` (P2, enumerations of the typed result).
const ACCESS_WHOLE: u64 = 1;
/// The code of the `access` value `forward`.
const ACCESS_FORWARD: u64 = 2;
/// The code of the finding `profile_not_checked` (P2, section 6.1).
const PROFILE_NOT_CHECKED: u64 = 48;
/// The code of the frame type `commit`.
const COMMIT: u64 = 14;
/// The frame types that the fold reads as content: terms (1) and rows (2 to 5).
const CONTENT_TYPES: std::ops::RangeInclusive<u64> = 1..=5;
/// The codes of the record frame types `bindings` and `suppress`.
const BINDINGS: u64 = 6;
const SUPPRESS: u64 = 7;
/// The code of the finding `labelling_refused` (P2, section 6.1).
const LABELLING_REFUSED: u64 = 26;
/// The code of the finding `unsupported_registry_version` (P2, section 6.1).
const UNSUPPORTED_REGISTRY_VERSION: u64 = 4;
/// The `integrity_state` codes `damaged` and `not_checked` (P2).
const INTEGRITY_DAMAGED: u64 = 3;
const INTEGRITY_NOT_CHECKED: u64 = 4;
/// The code of the finding `lineage_begins` (P2, section 6.1).
const LINEAGE_BEGINS: u64 = 42;
/// The code of the finding `lineage_mismatch` and its reasons `head` and `ordinal` (P2, section
/// 6.1).
const LINEAGE_MISMATCH: u64 = 43;
const HEAD_REASON: u64 = 55;
const ORDINAL_REASON: u64 = 56;
/// The codes of the findings `malformed_value`, `damaged_frame`, `uncommitted_tail` and
/// `seal_failed` (P2, section 6.1, and P8 3.4).
const MALFORMED_VALUE: u64 = 7;
const DAMAGED_FRAME: u64 = 13;
const UNCOMMITTED_TAIL: u64 = 17;
const SEAL_FAILED: u64 = 52;

/// The implementation claim that a result states (P7 section 5): the fields of the result that the
/// reader reports about itself. Two readers are compared under equal claims (P7-10).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Claim {
    /// The `readers_claim` code: `1` for `second_only`, `2` for `first_and_second`.
    pub readers: u64,
    /// The registry version that the reader implements in full.
    pub registry_version: u64,
    /// The profiles that the reader implements, each with the number of its checks that it runs,
    /// in ascending order of profile and without repeats.
    pub profiles: Vec<(u64, u64)>,
    /// Whether the reader holds the reference encoder of P7 4.4, libzstd 1.5.7 at level 12 and
    /// window log 26 on x86-64. A claim of `true` on a build that does not link that library is
    /// refused when a claimed segment is read, never reported as `encoder_not_held`.
    pub holds_reference_encoder: bool,
}

pub use super::reader::ReadAccess;

impl ReadAccess {
    fn code(self) -> u64 {
        match self {
            Self::Whole => ACCESS_WHOLE,
            Self::Forward => ACCESS_FORWARD,
        }
    }
}

/// The capacity of a read as the result records it: the limits that the reader enforces and the two
/// limits of the rebuilt and formed lengths, which the caller declares.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResultCapacity {
    /// The limits that the reader enforces.
    pub read: ReadCapacity,
    /// The cryptographic credit of the read, which the reading function takes as an argument.
    pub cryptographic_units: u64,
    /// The largest total rebuilt length of one read, in bytes.
    pub rebuilt_bytes_per_read: u64,
    /// The largest total formed length of one read, in bytes.
    pub formed_bytes_per_read: u64,
}

/// A read that the encoder does not judge.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ResultError {
    /// The read holds a feature whose fields this reader does not yet decide.
    Unsupported(&'static str),
    /// A count does not fit in 64 bits.
    OutOfRange(std::num::TryFromIntError),
    /// A nested read of PF-bundle ended without a result (PF-bundle section 4): at a stop of the
    /// work budget that the outer read and its nested reads share, which ends the whole read with
    /// that stop, or at a failure of the read. `name` and `depth` identify the nested file.
    Nested {
        /// The qualified name of the blob that holds the nested file.
        name: (u64, [u8; 32]),
        /// The depth of the nested file.
        depth: u64,
        /// Why the nested read has no result.
        failure: ReadInputError,
    },
}

impl fmt::Display for ResultError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported(feature) => {
                write!(formatter, "the read result of {feature} is not decided yet")
            }
            Self::OutOfRange(_) => write!(formatter, "a count of the read does not fit in 64 bits"),
            Self::Nested { depth, failure, .. } => {
                write!(
                    formatter,
                    "the nested read at depth {depth} has no result: {failure}"
                )
            }
        }
    }
}

impl std::error::Error for ResultError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Unsupported(_) => None,
            Self::OutOfRange(source) => Some(source),
            Self::Nested { failure, .. } => Some(failure),
        }
    }
}

/// The deterministic CBOR that the encoder writes: definite arrays, shortest-form integers and
/// byte strings.
#[derive(Default)]
struct Writer(Vec<u8>);

impl Writer {
    fn uint(&mut self, value: u64) {
        head(0, value, &mut self.0);
    }

    fn array(&mut self, length: usize) -> Result<(), ResultError> {
        head(4, count(length)?, &mut self.0);
        Ok(())
    }

    fn bytes(&mut self, value: &[u8]) -> Result<(), ResultError> {
        head(2, count(value.len())?, &mut self.0);
        self.0.extend_from_slice(value);
        Ok(())
    }

    fn text(&mut self, value: &str) -> Result<(), ResultError> {
        head(3, count(value.len())?, &mut self.0);
        self.0.extend_from_slice(value.as_bytes());
        Ok(())
    }

    fn boolean(&mut self, value: bool) {
        self.0.push(if value { 0xf5 } else { 0xf4 });
    }

    /// An absent option, `[1]`.
    fn absent(&mut self) {
        self.0.extend([0x81, 0x01]);
    }

    /// A present option, `[2, value]`, whose value the caller writes next.
    fn present(&mut self) {
        self.0.extend([0x82, 0x02]);
    }

    fn option_uint(&mut self, value: Option<u64>) {
        match value {
            None => self.absent(),
            Some(value) => {
                self.present();
                self.uint(value);
            }
        }
    }

    fn option_digest(&mut self, digest: Option<&[u8; 32]>) -> Result<(), ResultError> {
        match digest {
            None => self.absent(),
            Some(digest) => {
                self.present();
                self.bytes(digest)?;
            }
        }
        Ok(())
    }

    fn raw(&mut self, encoded: &[u8]) {
        self.0.extend_from_slice(encoded);
    }
}

fn count(value: usize) -> Result<u64, ResultError> {
    u64::try_from(value).map_err(ResultError::OutOfRange)
}

/// The code of the refusal reason of a labelled set that was refused (P2, section 6.1).
fn refusal_reason(refusal: FoldRefusal) -> u64 {
    match refusal {
        FoldRefusal::Size => 85,
        FoldRefusal::Weight => 91,
        FoldRefusal::TermNode => 92,
        FoldRefusal::Width => 32,
    }
}

/// The `content_digest` of a segment: `absent` while the read is held, otherwise that of its fold.
fn held_digest(held: bool, fold: Option<&FoldOutcome>) -> Result<Writer, ResultError> {
    let mut digest = Writer::default();
    if held {
        digest.absent();
    } else {
        content_digest(&mut digest, fold)?;
    }
    Ok(digest)
}

/// The content digest of a fold (P3, the content digest) as an option: the digest of its canonical
/// line sequence when a whole read labelled the fold, else absent. A forward read labels nothing
/// (P7 3.7, R15 and R18), so its digest is absent.
fn content_digest(writer: &mut Writer, fold: Option<&FoldOutcome>) -> Result<(), ResultError> {
    match fold {
        None => {
            writer.absent();
            Ok(())
        }
        Some(fold) if stopped_unformed(fold) => {
            writer.absent();
            Ok(())
        }
        Some(FoldOutcome::NotFormed(_)) => {
            Err(ResultError::Unsupported("a fold that is not formed"))
        }
        Some(FoldOutcome::Labelled(labelling)) => writer.option_digest(Some(&labelling.digest)),
        Some(FoldOutcome::Refused(_)) => writer.option_digest(None),
    }
}

/// A fold that is not formed because the read stopped at `items_per_read` or at a wire depth
/// refusal: its content digest is `absent` and it gives no finding (P7 1.2 and 3.1).
fn stopped_unformed(fold: &FoldOutcome) -> bool {
    matches!(
        fold,
        FoldOutcome::NotFormed(ProjectionError::Framing(
            ReadStop::ItemLimit { .. } | ReadStop::NestingDepth { .. }
        ))
    )
}

/// Forward access never forms, labels or charges a fold (P7 3.7).
fn read_fold<'a>(
    access: ReadAccess,
    fold: Option<&'a FoldOutcome>,
    absent: &'static str,
) -> Result<Option<&'a FoldOutcome>, ResultError> {
    match access {
        ReadAccess::Whole => fold.map(Some).ok_or(ResultError::Unsupported(absent)),
        ReadAccess::Forward => Ok(None),
    }
}

/// One finding record with a code, an optional reason and no subject, position, offset, length or
/// count, as the findings of the opener and of the fold are (P7 1.1 and 1.4).
fn bare_finding(code: u64, reason: Option<u64>) -> Result<Vec<u8>, ResultError> {
    let mut writer = Writer::default();
    writer.array(7)?;
    writer.uint(code);
    writer.option_uint(reason);
    for _ in 0..5 {
        writer.absent();
    }
    Ok(writer.0)
}

/// The finding that a fold adds to its list: `labelling_refused` with the reason of a refused
/// labelled set (P3, P7 1.4).
fn fold_finding(fold: Option<&FoldOutcome>) -> Result<Option<Vec<u8>>, ResultError> {
    match fold {
        None | Some(FoldOutcome::Labelled(_)) => Ok(None),
        Some(fold) if stopped_unformed(fold) => Ok(None),
        Some(FoldOutcome::NotFormed(_)) => {
            Err(ResultError::Unsupported("a fold that is not formed"))
        }
        Some(FoldOutcome::Refused(refusal)) => {
            bare_finding(LABELLING_REFUSED, Some(refusal_reason(*refusal))).map(Some)
        }
    }
}

/// Write a list of finding records.
fn findings(writer: &mut Writer, records: &[Vec<u8>]) -> Result<(), ResultError> {
    writer.array(records.len())?;
    for record in records {
        writer.raw(record);
    }
    Ok(())
}

/// The lineage findings of a segment after the first (P1-24): `lineage_begins` when its `lineage`
/// is absent, and otherwise `lineage_mismatch` with `head` when the head of the previous segment is
/// another digest, then with `ordinal` when the previous segment has a lineage whose `ordinal` plus
/// one is another number.
fn lineage_findings(
    header: &Header<'_>,
    previous: Option<&WireSegment<'_>>,
) -> Result<Vec<Vec<u8>>, ResultError> {
    let Some(previous) = previous else {
        return match header.lineage {
            None => Ok(Vec::new()),
            // A lineage that stands in the first segment has no previous segment to follow and
            // is `lineage_mismatch` with `ordinal` (P1-24; P2 6.1).
            Some(_) => Ok(vec![bare_finding(LINEAGE_MISMATCH, Some(ORDINAL_REASON))?]),
        };
    };
    let Some(lineage) = header.lineage else {
        return Ok(vec![bare_finding(LINEAGE_BEGINS, None)?]);
    };
    // After a previous opener that is `unreadable` or `links_unavailable` neither field is
    // compared and no finding is made (P1-24).
    let (Some(before), Some(_)) = (framing::header(previous), previous.opener.state().1) else {
        return Ok(Vec::new());
    };
    let Some(head) = previous.head else {
        return Err(ResultError::Unsupported(
            "a lineage after a segment whose head is not known",
        ));
    };
    let mut found = Vec::new();
    if head.as_slice() != lineage.previous_head {
        found.push(bare_finding(LINEAGE_MISMATCH, Some(HEAD_REASON))?);
    }
    if before
        .lineage
        .is_some_and(|earlier| earlier.ordinal.checked_add(1) != Some(lineage.ordinal))
    {
        found.push(bare_finding(LINEAGE_MISMATCH, Some(ORDINAL_REASON))?);
    }
    Ok(found)
}

/// Whether the lineage of a readable segment after `previous` is CHECKED (P1): `lineage` is
/// `present`, the previous segment's opener is `readable`, and `found`, the lineage findings of the
/// segment, hold no `lineage_mismatch`.
fn lineage_checked(
    header: &Header<'_>,
    previous: Option<&WireSegment<'_>>,
    found: &[Vec<u8>],
) -> Result<bool, ResultError> {
    let mismatch = [
        bare_finding(LINEAGE_MISMATCH, Some(HEAD_REASON))?,
        bare_finding(LINEAGE_MISMATCH, Some(ORDINAL_REASON))?,
    ];
    Ok(header.lineage.is_some()
        && previous.is_some_and(|previous| {
            framing::header(previous).is_some() && previous.opener.state().1.is_some()
        })
        && !found.iter().any(|record| mismatch.contains(record)))
}

fn capacity(
    writer: &mut Writer,
    capacity: &ResultCapacity,
    access: ReadAccess,
) -> Result<(), ResultError> {
    let read = &capacity.read;
    writer.array(11)?;
    for value in [
        read.stored_bytes_per_frame,
        read.decoded_bytes_per_frame,
        read.labelling_units,
        capacity.cryptographic_units,
        read.labelled_lines,
        read.decoded_bytes_per_read,
        read.items_per_read,
        capacity.rebuilt_bytes_per_read,
        capacity.formed_bytes_per_read,
        read.labelled_bytes_per_read,
        access.code(),
    ] {
        writer.uint(value);
    }
    Ok(())
}

/// The two key lists of the inputs as the sets they are: each without repeats, in ascending
/// bytewise order of its deterministic encoding (P7-38).
fn inputs(writer: &mut Writer, keys: &KeyInputs<'_>) -> Result<(), ResultError> {
    let mut trusted: Vec<Vec<u8>> = keys
        .trusted_keys
        .iter()
        .map(|key| {
            let mut one = Writer::default();
            one.bytes(key)?;
            Ok(one.0)
        })
        .collect::<Result<_, ResultError>>()?;
    trusted.sort();
    trusted.dedup();
    let mut held: Vec<Vec<u8>> = keys
        .held_keys
        .iter()
        .map(|key| {
            let mut one = Writer::default();
            one.array(3)?;
            one.bytes(&key.key_id)?;
            one.uint(key.algorithm);
            one.bytes(&key.public_key)?;
            Ok(one.0)
        })
        .collect::<Result<_, ResultError>>()?;
    held.sort();
    held.dedup();
    writer.array(2)?;
    for list in [trusted, held] {
        writer.array(list.len())?;
        for element in list {
            writer.raw(&element);
        }
    }
    Ok(())
}

/// The fold state of a frame (P7 1.3, FOLD).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FoldState {
    /// The frame contributes to the fold.
    Folded,
    /// A commit or a checked closing index.
    NotContent,
    /// The frame is not folded, with the code of its opaque reason (P2).
    Opaque(u64),
}

/// The opaque reasons that a `keys` or sealed frame gets (P2 and P8 3.6).
const OPAQUE_DAMAGED: u64 = 1;
const OPAQUE_MALFORMED: u64 = 2;
/// The opaque reason `unknown_frame_type` (P2).
const OPAQUE_UNKNOWN_FRAME_TYPE: u64 = 3;
/// The opaque reason `chain_break` (P2).
const OPAQUE_CHAIN_BREAK: u64 = 6;
/// The codes of the findings `chain_break` and `healed_link` (P2, section 6.1).
const CHAIN_BREAK: u64 = 11;
const HEALED_LINK: u64 = 12;
const OPAQUE_EXCEEDS_CAPACITY: u64 = 7;
const OPAQUE_UNKNOWN_CODEC: u64 = 8;
const OPAQUE_MISSING_KEY: u64 = 9;

impl FoldState {
    fn write(self, writer: &mut Writer) -> Result<(), ResultError> {
        match self {
            Self::Folded => {
                writer.array(1)?;
                writer.uint(1);
            }
            Self::NotContent => {
                writer.array(1)?;
                writer.uint(2);
            }
            Self::Opaque(reason) => {
                writer.array(2)?;
                writer.uint(3);
                writer.uint(reason);
            }
        }
        Ok(())
    }
}

/// The inner frame of an opened sealed frame as the clear frame of its inner type at the position,
/// link and stored check of the sealed frame, with the inner content record and the verified inner
/// payload (P8 6.7). `None` for any other frame, for a sealed member index and for an inner frame
/// that a rule of step 10 leaves unfolded. The typed grammar of the inner payload is judged by the
/// decoding of its type.
fn inner_view<'f>(frame: &'f WireFrame<'_>) -> Option<WireFrame<'f>> {
    let (Some(SealedOutcome::Opened(inner)), Ok(envelope)) = (&frame.sealed, &frame.envelope)
    else {
        return None;
    };
    let kind = inner.frame_type.filter(|_| inner.unfolded.is_none())?;
    Some(WireFrame {
        position: frame.position,
        frame_type: Some(kind),
        transparent: frame.transparent,
        envelope: Ok(Frame {
            frame_type: kind,
            content: &inner.content,
            ..envelope.clone()
        }),
        malformed_content: None,
        link: frame.link,
        payload: PayloadCheck {
            stored_matches: frame.payload.stored_matches,
            state: PayloadState::Verified(Cow::Borrowed(&inner.payload)),
            typed_failure: None,
        },
        judgement: None,
        unknown_type_stops_fold: false,
        flags: frame.flags,
        detached: frame.detached,
        signatures: Vec::new(),
        sealed: None,
    })
}

/// The fold state of an opened sealed frame, whose inner frame the fold reads as a clear frame of
/// its type (P8 6.7).
fn opened_fold(inner: &InnerFrame) -> Result<FoldState, ResultError> {
    if inner.unfolded.is_some() {
        return Ok(FoldState::Opaque(OPAQUE_MALFORMED));
    }
    match inner.frame_type {
        None => Ok(FoldState::Folded),
        Some(kind) if CONTENT_TYPES.contains(&kind) || kind == PACK => Ok(FoldState::Folded),
        Some(_) => Err(ResultError::Unsupported(
            "a sealed frame whose inner frame is a rule outside terms, rows and packs",
        )),
    }
}

/// The fold state of a frame (P7 1.3), or the error of a frame that the encoder does not judge.
fn fold_state(frame: &WireFrame<'_>) -> Result<FoldState, ResultError> {
    match (frame.frame_type, &frame.sealed) {
        // A snapshot, a certification, a summary, a state page, an executable and a source index add nothing to the
        // fold (P10 4.1; P11 1; P5 4.5 and 4.7; P12-4); their payloads are judged by the caller.
        (
            Some(
                COMMIT | PARITY | SNAPSHOT | CERTIFICATION | SUMMARY | STATE_PAGE | EXECUTABLE
                | SOURCE_INDEX | STRING_INDEX,
            ),
            None,
        ) => Ok(FoldState::NotContent),
        (Some(code), None) if CONTENT_TYPES.contains(&code) => Ok(FoldState::Folded),
        (Some(KEYS), Some(SealedOutcome::KeysApplied { .. })) => Ok(FoldState::Folded),
        (Some(KEYS), Some(SealedOutcome::KeysRefused)) => Ok(FoldState::Opaque(OPAQUE_MALFORMED)),
        (Some(SEALED), Some(SealedOutcome::Opened(inner))) => opened_fold(inner),
        (Some(SEALED), Some(SealedOutcome::NotOpened(reason))) => {
            Ok(FoldState::Opaque(match reason {
                NotOpened::Malformed | NotOpened::MalformedPayload => OPAQUE_MALFORMED,
                NotOpened::Damaged => OPAQUE_DAMAGED,
                NotOpened::MissingKey => OPAQUE_MISSING_KEY,
                NotOpened::ExceedsCapacity | NotOpened::PayloadCapacity => OPAQUE_EXCEEDS_CAPACITY,
                NotOpened::UnknownCodec => OPAQUE_UNKNOWN_CODEC,
            }))
        }
        (Some(KEYS | SEALED), _) => Err(ResultError::Unsupported(
            "a keys or sealed frame whose outcome is not decided",
        )),
        // A type of the reader's version that this encoder does not judge here. A type that the
        // reader does not hold is decided before the fold state.
        _ => Err(ResultError::Unsupported(
            "a frame type that the whole-read encoder does not judge",
        )),
    }
}

/// The `unchecked_reason` `access` (P2).
const UNCHECKED_ACCESS: u64 = 6;
/// The `unchecked_reason` `not_claimed` (P2).
const UNCHECKED_NOT_CLAIMED: u64 = 5;
/// The `unchecked_reason` `exceeds_capacity` (P2).
const UNCHECKED_EXCEEDS_CAPACITY: u64 = 2;
/// The `unchecked_reason` `encoder_not_held` (P2).
const UNCHECKED_ENCODER_NOT_HELD: u64 = 4;
/// The `unchecked_reason` `unknown_codec` (P2).
const UNCHECKED_UNKNOWN_CODEC: u64 = 1;

/// The state of a payload that the encoder judges, as its tag and the reason of an unchecked one:
/// verified (1), damaged (2) for a sealed frame that the cipher, the commitment or its inner
/// payload refused (P8 7.2 steps 6, 7 and 9), or unchecked (3) for an inner payload above the
/// capacity of the read.
fn payload_state(frame: &WireFrame<'_>) -> Result<(u64, Option<u64>), ResultError> {
    let check = &frame.payload;
    match (&check.state, check.stored_matches) {
        (PayloadState::Verified(_), _) => Ok(match frame.sealed {
            Some(SealedOutcome::NotOpened(NotOpened::Damaged | NotOpened::MalformedPayload)) => {
                (2, None)
            }
            Some(SealedOutcome::NotOpened(NotOpened::PayloadCapacity)) => {
                (3, Some(UNCHECKED_EXCEEDS_CAPACITY))
            }
            _ => (1, None),
        }),
        // The payload of a frame whose envelope is malformed is damaged; P7 1.2 gives that
        // state no finding beside the `malformed_value` of the frame. A payload that disagrees
        // with its digest is damaged, with `damaged_frame` at its frame (P7 7.3, `R7`).
        (
            PayloadState::Damaged(
                PayloadDamage::MalformedFields
                | PayloadDamage::CodecConstraint
                | PayloadDamage::PayloadDigest
                | PayloadDamage::DecodedLength
                | PayloadDamage::DecodeFailed,
            ),
            _,
        ) => Ok((2, None)),
        (PayloadState::Damaged(_), _) => Err(ResultError::Unsupported("a damaged payload")),
        (PayloadState::Unchecked(PayloadRefusal::UnknownCodec), _) if frame.sealed.is_none() => {
            Ok((3, Some(UNCHECKED_UNKNOWN_CODEC)))
        }
        (
            PayloadState::Unchecked(
                PayloadRefusal::StoredSize(_)
                | PayloadRefusal::DecodedSize(_)
                | PayloadRefusal::TotalDecoded(_),
            ),
            _,
        ) if frame.sealed.is_none() => Ok((3, Some(UNCHECKED_EXCEEDS_CAPACITY))),
        (PayloadState::Unchecked(_), _) => Err(ResultError::Unsupported("an unchecked payload")),
        (PayloadState::Deep { .. }, _) => Err(ResultError::Unsupported(
            "a payload nested deeper than the bound",
        )),
    }
}

/// One finding record with its position, and the offset and length of its item when it states
/// them (P7 1.1).
fn positioned_finding(finding: &SealedFinding, item: &WireItem) -> Result<Vec<u8>, ResultError> {
    let mut writer = Writer::default();
    writer.array(7)?;
    writer.uint(finding.code);
    writer.option_uint(finding.reason);
    writer.absent();
    writer.option_uint(Some(count(finding.position)?));
    if finding.item {
        writer.option_uint(Some(count(item.offset)?));
        writer.option_uint(Some(count(item.end - item.offset)?));
    } else {
        writer.absent();
        writer.absent();
    }
    writer.option_uint(finding.count);
    Ok(writer.0)
}

/// The findings of one frame in the order of P7 1.4: by the step that produced them, then by their
/// encoding. A frame has one position, so no other key is needed.
fn frame_findings(
    segment: &WireSegment<'_>,
    frame: &WireFrame<'_>,
    item: &WireItem,
    place: Place<'_>,
    mut found: Vec<(u8, Vec<u8>)>,
) -> Result<Vec<Vec<u8>>, ResultError> {
    for finding in segment
        .sealed_findings
        .iter()
        .filter(|finding| finding.position == frame.position)
    {
        found.push((finding.step, positioned_finding(finding, item)?));
    }
    if frame.frame_type == Some(COMMIT) {
        if let Some(check) = segment.commits.as_ref().ok().and_then(|report| {
            report
                .checks
                .iter()
                .find(|check| check.position == frame.position)
        }) {
            if !check.count_matches {
                let finding = SealedFinding {
                    count: Some(check.ordinary_position),
                    ..SealedFinding::at_position(frame.position, 15)
                };
                found.push((13, positioned_finding(&finding, item)?));
            }
            if !check.root_matches {
                let finding = SealedFinding::at_position(frame.position, 16);
                found.push((13, positioned_finding(&finding, item)?));
            }
        }
    }
    if let Some(tail) = place.tail.filter(|tail| tail.position == frame.position) {
        let finding = SealedFinding {
            count: Some(tail.count),
            ..SealedFinding::at_position(frame.position, UNCOMMITTED_TAIL).at_step(13)
        };
        found.push((finding.step, positioned_finding(&finding, item)?));
    }
    // The findings of the step PROFILE CHECKS (P7 `R21`).
    for (_, record) in place
        .profile
        .iter()
        .filter(|(position, _)| *position == frame.position)
    {
        found.push((21, record.clone()));
    }
    found.sort();
    Ok(found.into_iter().map(|(_, record)| record).collect())
}

/// P6 coverage and authentication are computed after the last link decision.
fn signature_results(
    writer: &mut Writer,
    frame: &WireFrame<'_>,
    records: &mut forward::Records,
) -> Result<(), ResultError> {
    writer.array(frame.signatures.len())?;
    for result in &frame.signatures {
        let status = match result.status {
            SignatureStatus::Valid => 1,
            SignatureStatus::Invalid => 2,
            SignatureStatus::Unverified => 3,
        };
        let reason = result.reason.map(forward::signature_reason);
        if reason.is_some() {
            records.findings.push((
                20,
                forward::subject(
                    frame.position,
                    if status == 2 { 40 } else { 41 },
                    reason,
                    3,
                    result.algorithm,
                )?,
            ));
        }
        writer.array(7)?;
        writer.uint(status);
        writer.option_uint(reason);
        writer.uint(result.algorithm);
        writer.bytes(&result.key_id)?;
        writer.uint(result.coverage_first);
        writer.uint(result.coverage_end);
        writer.boolean(result.authenticated);
    }
    Ok(())
}

/// What a frame needs of its place in the segment, including the uncommitted tail
/// that its position begins.
#[derive(Clone, Copy)]
struct Place<'k> {
    tail: Option<UncommittedTail>,
    /// The ordinal of the segment in the file, and the findings of the file's fold about the
    /// entries of its record frames.
    records: (usize, &'k RecordFindings),
    access: ReadAccess,
    registry: u64,
    whole_prefix: bool,
    /// The findings of the step PROFILE CHECKS that name a frame of the segment, each with the
    /// position of its frame (P7 `R21`).
    profile: &'k [(usize, Vec<u8>)],
}

/// The findings of a plain frame whose payload is damaged by its digest or its decoded length:
/// `stored_check_mismatch` at step 6 when its stored check also mismatches, then `damaged_frame` with
/// that reason at step 7 (P1, the stored check and the payload check; P7 1.4 `R6` and `R7`; P7
/// 7.3). Returns whether the frame has them. A sealed frame is not decided here.
fn payload_digest_damage(
    frame: &WireFrame<'_>,
    item: &WireItem,
    found: &mut Vec<(u8, Vec<u8>)>,
) -> Result<bool, ResultError> {
    if frame.sealed.is_some()
        || !matches!(
            frame.payload.state,
            PayloadState::Damaged(PayloadDamage::PayloadDigest | PayloadDamage::DecodedLength)
        )
    {
        return Ok(false);
    }
    checked_payload(frame, item, found)?;
    Ok(true)
}

/// The fold of a plain frame whose stored payload does not decode, or whose payload the capacity of
/// the read refuses (P1, the payload check; P7 1.3, FOLD, rule 1): `damaged_frame` with
/// `decode_failed` and `opaque` with `damaged`, or `exceeds_capacity` with the size that the
/// refused limit names and `opaque` with `exceeds_capacity`, at step 7. `None` for any other
/// payload. A sealed frame is not decided here. A stored check that mismatches reports at step 6.
fn refused_payload(
    frame: &WireFrame<'_>,
    item: &WireItem,
    found: &mut Vec<(u8, Vec<u8>)>,
) -> Result<Option<FoldState>, ResultError> {
    let fold = match frame.payload.state {
        PayloadState::Damaged(PayloadDamage::DecodeFailed) => OPAQUE_DAMAGED,
        PayloadState::Unchecked(
            PayloadRefusal::StoredSize(_)
            | PayloadRefusal::DecodedSize(_)
            | PayloadRefusal::TotalDecoded(_),
        ) => OPAQUE_EXCEEDS_CAPACITY,
        _ => return Ok(None),
    };
    if frame.sealed.is_some() {
        return Err(ResultError::Unsupported(
            "a refused or undecodable payload of a sealed frame",
        ));
    }
    // The stored check reports at step 6 and the refusal at step 7 (P7 3.2 `R6` and `R7`).
    checked_payload(frame, item, found)?;
    Ok(Some(FoldState::Opaque(fold)))
}

/// The fold of a frame whose envelope is malformed (P1 6.7, test 1): the frame carries
/// `malformed_value` with the reason of its first failure, its payload check still reports at step
/// 7, and its fold state is `opaque` with `malformed`, which the precedence of P2 places before the
/// reason of any payload check (P7 1.3, FOLD, rule 1). The ids of a `terms` frame stay reserved
/// (P3-6). A frame of a type that the registry version of its segment does not hold, and a frame
/// that is not plain, is not decided here.
fn malformed_envelope(
    frame: &WireFrame<'_>,
    item: &WireItem,
    error: &FrameError,
    registry: u64,
    reader: u64,
    found: &mut Vec<(u8, Vec<u8>)>,
    context: &mut forward::Context,
) -> Result<FoldState, ResultError> {
    if frame.link.state == LinkState::Healed || frame.detached || frame.unknown_type_stops_fold {
        return Err(ResultError::Unsupported("a frame that is not plain"));
    }
    // A type of the reader's version that the version of the segment does not hold is
    // `forbidden_combination`; a type of no version the reader holds is `unregistered_value`
    // (P1 2.7, cases (a); P2-57).
    let mut reason = error.reason;
    if let Some(kind) = frame.frame_type {
        let held_by_reader = kind <= last_frame_type(reader);
        if kind > last_frame_type(registry)
            && held_by_reader
            && reason == MalformedReason::UnregisteredValue
        {
            reason = MalformedReason::ForbiddenCombination;
        }
        // A type that no version of the reader holds, whose flags are well typed, is judged at
        // element 1 whatever else is malformed (P1 3.3): the finding precedes the malformed value.
        if !held_by_reader
            && frame.flags == FlagFields::Typed
            && reason != MalformedReason::UnregisteredValue
        {
            found.push((4, forward::subject(frame.position, 5, Some(2), 2, kind)?));
        }
    }
    let finding = SealedFinding {
        item: true,
        reason: Some(malformed_code(reason)),
        ..SealedFinding::at_position(frame.position, MALFORMED_VALUE)
    };
    found.push((4, positioned_finding(&finding, item)?));
    payload_digest_damage(frame, item, found)?;
    refused_payload(frame, item, found)?;
    context.break_chain(frame);
    context.reserve_malformed(frame);
    Ok(FoldState::Opaque(OPAQUE_MALFORMED))
}

/// The finding of the link check of a frame whose envelope is well formed: `chain_break` when its
/// link state is `broken` and `healed_link` when it is `healed`, at step 5 (P7 3.2 `R5`).
fn link_finding(
    frame: &WireFrame<'_>,
    item: &WireItem,
    found: &mut Vec<(u8, Vec<u8>)>,
) -> Result<(), ResultError> {
    let code = match frame.link.state {
        LinkState::Linked => return Ok(()),
        LinkState::Healed => HEALED_LINK,
        LinkState::Broken => CHAIN_BREAK,
    };
    let finding = SealedFinding {
        item: true,
        ..SealedFinding::at_position(frame.position, code)
    };
    found.push((5, positioned_finding(&finding, item)?));
    Ok(())
}

/// The findings of the stored check and the payload check of `frame`, and the opaque reason that
/// its payload gives it (P1, the stored check and the payload check; P7 3.2 `R6` and `R7`).
fn checked_payload(
    frame: &WireFrame<'_>,
    item: &WireItem,
    found: &mut Vec<(u8, Vec<u8>)>,
) -> Result<Option<u64>, ResultError> {
    let mut checks = forward::Records::default();
    let reason = checks.payload(frame, item)?;
    found.append(&mut checks.findings);
    Ok(reason)
}

/// The fold of an ordinary frame whose link state is `broken`. Its stored check and payload check
/// still run and report (P7 3.2 `R6` and `R7`); its content is not interpreted (P7 3.3 `R11`). It
/// is `opaque` with `malformed` and carries no `chain_break` when the payload check gives it a
/// `malformed_value`, and is otherwise `opaque` with `chain_break`, which the precedence of P2
/// places before `damaged`, `unknown_codec` and `exceeds_capacity` (P1 5.2, step 4; P7 1.3, FOLD,
/// rule 1). The terms before it are hidden from the rows after it, and the ids of a `terms` frame
/// stay reserved (P3 2.1 and 2.8). A sealed frame, and a payload whose fields or reference target
/// fail, are not decided here.
fn broken_frame(
    frame: &WireFrame<'_>,
    item: &WireItem,
    found: &mut Vec<(u8, Vec<u8>)>,
    context: &mut forward::Context,
) -> Result<FoldState, ResultError> {
    if frame.sealed.is_some()
        || matches!(
            frame.payload.state,
            PayloadState::Damaged(PayloadDamage::MalformedFields | PayloadDamage::ReferenceTarget)
                | PayloadState::Deep { .. }
        )
    {
        return Err(ResultError::Unsupported(
            "a broken frame that is sealed or whose payload fields or reference target fail",
        ));
    }
    let reason = checked_payload(frame, item, found)?;
    context.break_chain(frame);
    if let (Some(1), Ok(envelope)) = (frame.frame_type, &frame.envelope) {
        context.reserve(envelope.content);
    }
    if reason == Some(OPAQUE_MALFORMED) {
        return Ok(FoldState::Opaque(OPAQUE_MALFORMED));
    }
    link_finding(frame, item, found)?;
    Ok(FoldState::Opaque(OPAQUE_CHAIN_BREAK))
}

/// A parity frame that the later-version case handles is a frame of unknown type: `opaque`, with
/// the findings of its payload check alone when its payload has not verified, and with
/// `unknown_enumeration_value` with `unknown_frame_type` once it has (P1, THE EXCEPTION OF PARITY
/// FRAMES, clause (ii); P7 3.3 `R11`). The fold goes on.
fn later_parity(
    frame: &WireFrame<'_>,
    item: &WireItem,
    found: &mut Vec<(u8, Vec<u8>)>,
) -> Result<FoldState, ResultError> {
    if let Some(reason) = checked_payload(frame, item, found)? {
        return Ok(FoldState::Opaque(reason));
    }
    found.push((11, forward::subject(frame.position, 5, Some(2), 2, PARITY)?));
    Ok(FoldState::Opaque(OPAQUE_UNKNOWN_FRAME_TYPE))
}

/// A verified payload whose stored check mismatches reports `stored_check_mismatch` at step 6 and
/// is judged as any verified payload is (P1 5.3; P7 3.2 `R6`).
fn stored_mismatch(
    frame: &WireFrame<'_>,
    item: &WireItem,
    found: &mut Vec<(u8, Vec<u8>)>,
) -> Result<(), ResultError> {
    if frame.sealed.is_none()
        && frame.payload.stored_matches == Some(false)
        && matches!(frame.payload.state, PayloadState::Verified(_))
    {
        checked_payload(frame, item, found)?;
    }
    Ok(())
}

fn whole_frame(
    segment: &WireSegment<'_>,
    frame: &WireFrame<'_>,
    item: &WireItem,
    place: Place<'_>,
    found: &mut Vec<(u8, Vec<u8>)>,
    context: &mut forward::Context,
) -> Result<FoldState, ResultError> {
    if item.kind != ItemKind::Frame {
        return Err(ResultError::Unsupported("a malformed frame"));
    }
    // The fold state of a judged parity frame is always `not_content`, damaged or not, and its
    // damage is the one finding `parity_damaged` (P7 1.3, FOLD; P5 6.6).
    if frame.frame_type == Some(PARITY) && frame.judgement.is_some() {
        return Ok(FoldState::NotContent);
    }
    if let Err(error) = &frame.envelope {
        let registry = segment.opener.state().0.min(place.registry);
        return malformed_envelope(frame, item, error, registry, place.registry, found, context);
    }
    let Some(frame_type) = frame.frame_type else {
        return Err(ResultError::Unsupported("a frame without a type"));
    };
    if frame.frame_type == Some(PARITY)
        && frame.judgement.is_none()
        && frame.link.state != LinkState::Broken
    {
        return later_parity(frame, item, found);
    }
    // A detached frame has its own checks and nothing more (P5 7.2, RESUMPTION): it is judged as
    // any frame is, and the doubt of its segment decides the ids it names (P3 2.8).
    if (frame.transparent && !matches!(frame.frame_type, Some(PARITY | STATE_PAGE)))
        || frame.unknown_type_stops_fold
        || (frame.frame_type == Some(PARITY) && frame.judgement != Some(Judgement::Verified))
    {
        return Err(ResultError::Unsupported("a frame that is not plain"));
    }
    if frame.link.state == LinkState::Broken {
        return broken_frame(frame, item, found, context);
    }
    link_finding(frame, item, found)?;
    // A frame of a type that the reader's version does not hold and whose `critical` is false
    // carries `unknown_enumeration_value` with `unknown_frame_type` and subject `[2, frame_type]`,
    // and is `opaque` with `unknown_frame_type` unless an earlier reason applies; the fold goes on
    // (P2-58; P2-30; P7 1.3, FOLD, rule 1). A critical one stops the fold before this point.
    let unknown = frame_type > last_frame_type(place.registry);
    if unknown {
        let Ok(envelope) = &frame.envelope else {
            return Err(ResultError::Unsupported("a malformed frame"));
        };
        if envelope.critical {
            return Err(ResultError::Unsupported(
                "a critical frame of an unknown type that does not stop the fold",
            ));
        }
        found.push((
            4,
            forward::subject(frame.position, 5, Some(2), 2, frame_type)?,
        ));
    }
    // A payload outside the constraint of its codec gives the frame `malformed_value` with
    // `codec_constraint`, and the frame is `opaque` with `malformed` (P1, the payload check; P7 1.3,
    // FOLD, rule 1). The ids of a `terms` frame so left out stay reserved (P3 2.1).
    if matches!(
        frame.payload.state,
        PayloadState::Damaged(PayloadDamage::CodecConstraint)
    ) && frame.sealed.is_none()
    {
        checked_payload(frame, item, found)?;
        if let (1, Ok(envelope)) = (frame_type, &frame.envelope) {
            context.reserve(envelope.content);
        }
        return Ok(FoldState::Opaque(OPAQUE_MALFORMED));
    }
    // A plain frame whose payload disagrees with its digest is `opaque` with `damaged` (P7 1.3,
    // FOLD, rule 1; P7 7.3 `R12`). The ids of a `terms` frame so left out stay reserved (P3 2.1).
    if payload_digest_damage(frame, item, found)? {
        if let (1, Ok(envelope)) = (frame_type, &frame.envelope) {
            context.reserve(envelope.content);
        }
        return Ok(FoldState::Opaque(OPAQUE_DAMAGED));
    }
    stored_mismatch(frame, item, found)?;
    // A plain frame whose codec the reader does not hold is `opaque` with `unknown_codec` and
    // carries `unknown_enumeration_value` with the codec as its subject (P1 3.3; P7 1.3, FOLD).
    if let (PayloadState::Unchecked(PayloadRefusal::UnknownCodec), Ok(envelope)) =
        (&frame.payload.state, &frame.envelope)
    {
        let (Storage::Compressed { codec, .. } | Storage::Unknown { tag: codec, .. }) =
            envelope.storage
        else {
            return Err(ResultError::Unsupported(
                "an unknown codec without a storage code",
            ));
        };
        if frame.sealed.is_some() || frame.payload.stored_matches == Some(false) {
            return Err(ResultError::Unsupported(
                "an unknown codec of a sealed frame or with a failed stored check",
            ));
        }
        if frame_type == 1 {
            context.reserve(envelope.content);
        }
        found.push((7, forward::subject(frame.position, 5, Some(1), 1, codec)?));
        return Ok(FoldState::Opaque(OPAQUE_UNKNOWN_CODEC));
    }
    if !matches!(frame_type, INDEX | STRUCTURAL_INDEX) {
        if let Some(fold) = refused_payload(frame, item, found)? {
            if let (1, Ok(envelope)) = (frame_type, &frame.envelope) {
                context.reserve(envelope.content);
            }
            return Ok(fold);
        }
    }
    if unknown {
        return Ok(FoldState::Opaque(OPAQUE_UNKNOWN_FRAME_TYPE));
    }
    let fold = match frame_type {
        INDEX | STRUCTURAL_INDEX => index::judge(segment, frame, item, place, found, context)?,
        // A unit or a declaration is folded; a unit is checked against its digest and a recipe or
        // a value is rebuilt at UNITS AND VALUES, which leave its fold state alone (P7 1.3, FOLD,
        // rule 1; P4 6). An `external` frame declares without bytes (P4-18).
        // A record frame is folded once its payload passes the checks of P3 7.1 and P3-46.
        CHUNK | BLOB | RECIPE | VALUE | EXTERNAL | PACK | BINDINGS | SUPPRESS => FoldState::Folded,
        _ => fold_state(frame)?,
    };
    Ok(fold)
}

/// The payload state of a frame that `forward::Context::judge` decides (P7 1.2): `damaged` for
/// any damage, `unchecked` with `unknown_codec` or `exceeds_capacity` for a refused payload, and
/// `verified` for a verified payload whose stored check mismatches.
fn judged_payload(frame: &WireFrame<'_>) -> Result<(u64, Option<u64>), ResultError> {
    Ok(match frame.payload.state {
        PayloadState::Damaged(_) => (2, None),
        PayloadState::Unchecked(PayloadRefusal::UnknownCodec) => (3, Some(UNCHECKED_UNKNOWN_CODEC)),
        PayloadState::Unchecked(_) => (3, Some(UNCHECKED_EXCEEDS_CAPACITY)),
        PayloadState::Verified(_) if frame.payload.stored_matches == Some(false) => (1, None),
        _ => payload_state(frame)?,
    })
}

/// The fold state of a frame of a whole read that the fold reaches, with the judgement of its
/// content, its units and declarations and its records (P7 1.3, FOLD; P7 `R14` to `R17`).
fn whole_content(
    segment: &WireSegment<'_>,
    frame: &WireFrame<'_>,
    item: &WireItem,
    place: Place<'_>,
    context: &mut forward::Context,
    records: &mut forward::Records,
) -> Result<FoldState, ResultError> {
    records.parity(segment, frame, true)?;
    let mut fold = if frame.unknown_type_stops_fold {
        context.stop(frame, records)?
    } else {
        whole_frame(segment, frame, item, place, &mut records.findings, context)?
    };
    // An opened sealed frame is judged as the clear frame of its inner type at its
    // position (P8 6.7): the terms and rows of its inner frame enter the dictionary and
    // the rows of the segment, and the members of its sealed pack the unit index (P8-40).
    let inner = inner_view(frame);
    let view = inner.as_ref().unwrap_or(frame);
    if let (Some(kind @ 1..=5), FoldState::Folded) = (view.frame_type, &fold) {
        fold = context.content(kind, view, item, records)?;
    }
    if let (
        Some(
            SNAPSHOT | CERTIFICATION | SUMMARY | STATE_PAGE | EXECUTABLE | SOURCE_INDEX
            | STRING_INDEX,
        ),
        FoldState::NotContent,
    ) = (frame.frame_type, &fold)
    {
        fold = context.carrier(segment, frame, item, records)?;
    }
    if let (Some(SEALED), Some(PACK), FoldState::Folded) =
        (frame.frame_type, view.frame_type, &fold)
    {
        context.sealed_pack(segment, frame, item, records)?;
    }
    if let (Some(BLOB), FoldState::Folded) = (frame.frame_type, &fold) {
        fold = context.declaration(BLOB, frame, item, records)?;
    }
    if let (Some(kind @ (RECIPE | VALUE | PACK)), FoldState::Folded) = (frame.frame_type, &fold) {
        fold = context.declarations(kind, segment, frame, item, records)?;
    }
    if let (Some(BLOB | RECIPE | EXTERNAL | PACK), FoldState::Folded) = (frame.frame_type, &fold) {
        forward::Context::conflicts(frame, item, place, records)?;
    }
    if let (Some(CHUNK | BLOB), FoldState::Folded) = (frame.frame_type, &fold) {
        context.unit(segment, frame, item, records)?;
    }
    if let (Some(kind @ (BINDINGS | SUPPRESS)), FoldState::Folded) = (frame.frame_type, &fold) {
        fold = context.records(kind, frame, item, place, records)?;
    }
    context.check_order(view, item, &fold, records)?;
    Ok(fold)
}

/// One frame result, including independent observations of damaged or refused bytes.
fn frame(
    writer: &mut Writer,
    segment: &WireSegment<'_>,
    frame: &WireFrame<'_>,
    place: Place<'_>,
    context: &mut forward::Context,
    failures: &mut canonical::Failures,
) -> Result<FoldState, ResultError> {
    let item = segment
        .items
        .get(frame.position)
        .ok_or(ResultError::Unsupported("a frame without an item"))?;
    let mut records = forward::Records::default();
    let (fold, payload) = match place.access {
        // A frame after the stop of the fold keeps the findings of its envelope, link, stored and
        // payload checks, and is `opaque` with `stopped` unless `malformed` or `chain_break`
        // precedes it; a critical frame of an unknown type keeps its own `unsupported_critical`
        // (P7 1.3, FOLD, rule 1; P7 3.2 `R4` and `R7`; P7 3.3 `R11`). Its content is not judged,
        // so forward access judges it as whole access does.
        ReadAccess::Whole if context.stopped => (
            context.judge(segment, frame, item, place, &mut records)?,
            judged_payload(frame)?,
        ),
        ReadAccess::Whole => (
            whole_content(segment, frame, item, place, context, &mut records)?,
            payload_state(frame)?,
        ),
        ReadAccess::Forward => (
            context.judge(segment, frame, item, place, &mut records)?,
            judged_payload(frame)?,
        ),
    };
    let valid = segment
        .commits
        .as_ref()
        .ok()
        .and_then(|report| {
            report
                .checks
                .iter()
                .find(|check| check.position == frame.position)
        })
        .is_some_and(|check| check.valid);
    context.totals.run_frame(frame, &fold, valid);
    context.observe(frame, &fold, place.registry);
    writer.array(11)?;
    writer.uint(count(frame.position)?);
    writer.uint(count(item.offset)?);
    writer.uint(count(item.end - item.offset)?);
    writer.option_uint(frame.frame_type);
    writer.uint(match frame.link.state {
        LinkState::Linked => 1,
        LinkState::Healed => 2,
        LinkState::Broken => 3,
    });
    writer.array(1 + usize::from(payload.1.is_some()))?; // payload: verified, damaged, unchecked
    writer.uint(payload.0);
    if let Some(reason) = payload.1 {
        writer.uint(reason);
    }
    writer.option_uint(
        frame
            .payload
            .stored_matches
            .map(|matches| if matches { 1 } else { 2 }),
    );
    signature_results(writer, frame, &mut records)?;
    fold.write(writer)?;
    writer.array(records.rebuilds.len())?;
    for &(member, state) in &records.rebuilds {
        writer.array(2)?;
        writer.option_uint(member);
        state.write(writer)?;
    }
    let findings = frame_findings(segment, frame, item, place, records.findings)?;
    let rebuilds = (records.value_refused, records.rebuilds.as_slice());
    note_failure(failures, frame, &fold, rebuilds, &findings)?;
    self::findings(writer, &findings)?;
    Ok(fold)
}

/// Note what `frame`, with its fold state `fold`, its rebuild states `rebuilds` after whether a
/// `value` declaration among them is refused, and its findings `findings`, gives the canonical
/// check of its segment (P7 4.6): whether it is not folded, whether it is a frame other than
/// `parity` that is not folded, is healed or has a counted finding, and the facts that the
/// capacity rule and the refusals of the check read.
fn note_failure(
    failures: &mut canonical::Failures,
    frame: &WireFrame<'_>,
    fold: &FoldState,
    (value_refused, rebuilds): (bool, &[(Option<u64>, units::Rebuilt)]),
    findings: &[Vec<u8>],
) -> Result<(), ResultError> {
    if value_refused {
        failures.facts.insert(canonical::Fact::ValueRefused);
    }
    if rebuilds
        .iter()
        .any(|&(_, state)| state == units::Rebuilt::Refused)
    {
        failures.facts.insert(canonical::Fact::RebuildRefused);
    }
    let opaque = matches!(fold, FoldState::Opaque(_));
    if opaque {
        failures.unfolded.push(frame.position);
    }
    let mut counted = opaque || frame.link.state == LinkState::Healed;
    for record in findings {
        let (code, reason) = finding_code(record)?;
        counted |= counted_finding(code, reason);
        if code == EXCEEDS_CAPACITY && reason == Some(TOTAL_FORMED) {
            failures.facts.insert(canonical::Fact::FormedRefused);
        }
        if code == CONFLICTING_DECLARATION {
            failures.facts.insert(canonical::Fact::Conflicting);
        }
    }
    if counted && frame.frame_type != Some(PARITY) {
        failures.counted.push(frame.position);
    }
    Ok(())
}

/// The finding codes and reasons that the canonical check reads (P2, section 6.1).
const EXCEEDS_CAPACITY: u64 = 20;
const TOTAL_FORMED: u64 = 90;
const CONFLICTING_DECLARATION: u64 = 45;

/// Whether a finding of a frame other than `parity` makes it a difference of the structure level
/// (P7 4.6): a finding of `P1`, `P3`, `P4` or `P5`, other than `stored_check_mismatch`,
/// `index_claim_failed` with `index_offsets`, `index_locator` or `index_digest`,
/// `uncommitted_tail`, `unprotected_tail`, the findings of RESOLUTION and `missing_dependency` with
/// `blob`, `frame`, `state` or `state_unavailable`.
fn counted_finding(code: u64, reason: Option<u64>) -> bool {
    match code {
        // malformed_value, damaged_frame, commit_count_mismatch, commit_root_mismatch,
        // declared_order_violated, forward_reference, position_constraint, ill_formed_term,
        // opaque_term and unreferenced_unit.
        7 | 13 | 15 | 16 | 21..=25 | 44 => true,
        // index_claim_failed, but for index_offsets, index_digest and index_locator.
        18 => !matches!(reason, Some(19 | 20 | 23)),
        // missing_dependency with chunk or value.
        19 => matches!(reason, Some(24 | 26)),
        _ => false,
    }
}

/// The `code` and `reason` of an encoded finding record (P7 1.1).
fn finding_code(record: &[u8]) -> Result<(u64, Option<u64>), ResultError> {
    let mut cursor = Decoder::new(record, 0);
    let unreadable = |_error| ResultError::Unsupported("a finding record that does not decode");
    cursor.record(7).map_err(unreadable)?;
    let code = cursor.uint().map_err(unreadable)?;
    let reason = cursor.option(Decoder::uint).map_err(unreadable)?;
    Ok((code, reason))
}

/// The frames of a segment, in item order, after the check of its shape.
fn plain_frames<'s, 'a>(segment: &'s WireSegment<'a>) -> Result<&'s [WireFrame<'a>], ResultError> {
    if segment.items.iter().skip(1).any(|item| {
        !matches!(
            item.kind,
            ItemKind::Frame
                | ItemKind::Offsets
                | ItemKind::Locator
                | ItemKind::DamagedRegion
                | ItemKind::Malformed(_)
                | ItemKind::Unknown(_)
        )
    }) {
        return Err(ResultError::Unsupported("an item that is not a frame"));
    }
    if let Some(finding) = segment.sealing_gap {
        return Err(ResultError::Unsupported(finding));
    }
    Ok(&segment.frames)
}

/// What a segment adds to the counts of the file: the frames that are not folded, and the sealed
/// frames among them (P7 1.2, `left_out`, and 1.3, VISIBILITY).
#[derive(Clone, Copy, Debug, Default)]
struct Unfolded {
    frames: u64,
    sealed: u64,
    suppress: u64,
    untrusted: u64,
}

/// The integrity of a segment (P7 1.3): `damaged` when a frame carries `malformed_value`,
/// `damaged_frame` or `seal_failed`, `intact` otherwise.
fn integrity(segment: &WireSegment<'_>) -> u64 {
    let damaged = segment
        .sealed_findings
        .iter()
        .any(|finding| matches!(finding.code, MALFORMED_VALUE | DAMAGED_FRAME | SEAL_FAILED));
    let unchecked = segment.frames.iter().any(|frame| {
        matches!(
            frame.sealed,
            Some(SealedOutcome::NotOpened(NotOpened::PayloadCapacity))
        )
    });
    if damaged
        || segment
            .items
            .iter()
            .any(|item| matches!(item.kind, ItemKind::Malformed(_) | ItemKind::DamagedRegion))
        || segment.frames.iter().any(|frame| {
            !frame.transparent
                && (frame.link.state == LinkState::Broken
                    || frame.envelope.is_err()
                    || matches!(frame.payload.state, PayloadState::Damaged(_)))
        })
        || segment
            .closing_findings
            .iter()
            .any(|finding| matches!(finding, ClosingFinding::Malformed { .. }))
        || segment
            .indexes
            .iter()
            .any(|index| matches!(index.outcome, IndexOutcome::MalformedPayload(_)))
    {
        3
    } else if unchecked
        || segment.frames.iter().any(|frame| {
            !frame.transparent && matches!(frame.payload.state, PayloadState::Unchecked(_))
        })
    {
        2
    } else {
        1
    }
}

/// A canonical claim is unchecked under forward access (P7 3.7 R22).
fn canonical(writer: &mut Writer, claimed: bool) -> Result<(), ResultError> {
    let reason = if claimed {
        UNCHECKED_ACCESS
    } else {
        UNCHECKED_NOT_CLAIMED
    };
    canonical_unchecked(writer, claimed, [reason; 3])
}

/// A `canonical_result` whose three levels are `unchecked` with the reasons `reasons`, in the
/// order structure, labelling, storage, and which has no first difference (P7 4.6).
fn canonical_unchecked(
    writer: &mut Writer,
    claimed: bool,
    reasons: [u64; 3],
) -> Result<(), ResultError> {
    writer.array(5)?;
    writer.boolean(claimed);
    for reason in reasons {
        writer.array(2)?;
        writer.uint(2);
        writer.uint(reason);
    }
    writer.absent();
    Ok(())
}

/// Whether the payload of `frame` is `unchecked` for capacity: the reasons `stored_size`,
/// `decoded_size` and `total_decoded` (P7 4.6, CAPACITY).
pub(crate) fn unchecked_for_capacity(frame: &WireFrame<'_>) -> bool {
    matches!(
        frame.payload.state,
        PayloadState::Unchecked(
            PayloadRefusal::StoredSize(_)
                | PayloadRefusal::DecodedSize(_)
                | PayloadRefusal::TotalDecoded(_)
        )
    )
}

/// The canonical check of a segment read with the access `whole` (P7 4.6, P7-23), and its first
/// difference: `claimed` when the header's `canonical` names the form that the reader holds. A
/// claimed segment of a whole read that stopped at `items_per_read` or the wire depth bound is
/// `unchecked` with `exceeds_capacity` at every level. Otherwise the capacity rule applies to
/// structure when some frame's payload is `unchecked` for capacity, some rebuild is refused or
/// some `terms` frame is refused by the total formed length; to labelling when some content frame
/// is `opaque` for capacity, some `value` declaration is refused or a `terms` frame is refused by
/// the total formed length (the index whose payload is `unchecked` for capacity is judged by
/// [`canonical::write`]); and to storage when some frame's payload is `unchecked` for capacity.
/// Under the access `forward` the check is not run.
fn canonical_check(
    writer: &mut Writer,
    segment: &canonical::Segment<'_, '_>,
) -> Result<Option<canonical::Difference>, ResultError> {
    let claimed = segment.header.canonical == Some(super::CANONICAL_FORM);
    if segment.reader.access == ReadAccess::Forward || !claimed {
        canonical(writer, claimed)?;
        return Ok(None);
    }
    if segment.fold.is_some_and(stopped_unformed) {
        canonical_unchecked(writer, true, [UNCHECKED_EXCEEDS_CAPACITY; 3])?;
        return Ok(None);
    }
    let frames = segment.frames;
    let failures = segment.failures;
    let payload = frames.iter().any(unchecked_for_capacity);
    // A content frame whose envelope holds and whose payload is refused for capacity is `opaque`
    // with `exceeds_capacity` (P7 1.3, FOLD).
    let content = frames.iter().any(|frame| {
        frame.envelope.is_ok()
            && frame.sealed.is_none()
            && frame
                .frame_type
                .is_some_and(|kind| CONTENT_TYPES.contains(&kind))
            && unchecked_for_capacity(frame)
    });
    let formed = failures.has(canonical::Fact::FormedRefused);
    let capacity = canonical::Capacity {
        structure: payload || formed || failures.has(canonical::Fact::RebuildRefused),
        labelling: content || formed || failures.has(canonical::Fact::ValueRefused),
        storage: payload,
    };
    if capacity.structure && capacity.labelling {
        writer.array(5)?;
        writer.boolean(true);
        for _ in 0..2 {
            writer.array(2)?;
            writer.uint(2);
            writer.uint(UNCHECKED_EXCEEDS_CAPACITY);
        }
        canonical::storage_level(writer, segment, capacity.storage)?;
        writer.absent();
        return Ok(None);
    }
    canonical::write(writer, segment, capacity)
}

/// Under an opener that is not `readable` the reader only delimits the following items, and
/// counts for VISIBILITY those that pass the envelope test with `frame_type` `suppress` or, for a
/// reader of registry version 2 or later, `sealed` (P7 3, R3). An `unreadable` opener gives its
/// `malformed_value` and the integrity `damaged`; a `links_unavailable` one, a readable header or
/// resync item without `h0`, gives its fields as read, `unsupported_registry_version`,
/// `lineage_begins` after the first segment when its `lineage` is absent, and the integrity
/// `not_checked` (P7 1.2 and 1.3).
fn unjudged_segment(
    writer: &mut Writer,
    file: &File<'_>,
    ordinal: usize,
    previous: Option<&WireSegment<'_>>,
    segment: &WireSegment<'_>,
) -> Result<Judged, ResultError> {
    let item = segment
        .items
        .first()
        .ok_or(ResultError::Unsupported("a segment without an opener"))?;
    writer.array(18)?;
    writer.uint(count(ordinal)?);
    writer.uint(count(item.offset)?);
    writer.uint(count(segment.end_offset - item.offset)?);
    framing::opener(writer, segment, file.input, file.reader.registry)?;
    let mut found = Vec::new();
    let integrity = match (&segment.opener, framing::header(segment)) {
        (Opener::Header(Err(error)) | Opener::Resync(Err(error)), _) => {
            for _ in 0..4 {
                writer.absent();
            }
            let finding = SealedFinding::at_item(
                0,
                MALFORMED_VALUE,
                super::sealing::malformed_code(error.reason),
            );
            found.push(positioned_finding(&finding, item)?);
            INTEGRITY_DAMAGED
        }
        (_, Some(header)) => {
            writer.absent();
            writer.option_uint(Some(header.registry_version));
            writer.option_uint(Some(header.hash_algorithm));
            writer.option_uint(header.profile);
            if header.registry_version > file.claim.registry_version {
                found.push(bare_finding(UNSUPPORTED_REGISTRY_VERSION, None)?);
            }
            if previous.is_some() && header.lineage.is_none() {
                found.push(bare_finding(LINEAGE_BEGINS, None)?);
            }
            INTEGRITY_NOT_CHECKED
        }
        (_, None) => {
            return Err(ResultError::Unsupported(
                "a readable opener without a header",
            ))
        }
    };
    for value in [integrity, 3, 0, 0, 0] {
        writer.uint(value);
    }
    writer.array(0)?;
    canonical(writer, false)?;
    writer.absent();
    writer.array(0)?;
    framing::item_findings(segment, &mut found)?;
    let typed = |frame_type: u64| {
        let found = segment.items.iter().skip(1).filter(|delimited| {
            file.input
                .get(delimited.offset..delimited.end)
                .is_some_and(|bytes| enveloped_type(bytes) == Some(frame_type))
        });
        count(found.count())
    };
    let sealed = if file.claim.registry_version >= SEALED_REGISTRY {
        typed(SEALED)?
    } else {
        0
    };
    Ok(Judged {
        unfolded: Unfolded {
            frames: count(segment.items.len() - 1)?,
            suppress: typed(SUPPRESS)?,
            sealed,
            ..Unfolded::default()
        },
        findings: found,
        profile: Vec::new(),
        canonical: None,
    })
}

/// The `frame_type` of an item that passes the envelope test (it begins with `8b 02`, P1 3.1),
/// when its element 1 is a `uint` below 24 in its one form; such an item has that type by value
/// (P1, A FRAME ITEM HAS A TYPE ONLY BY A VALUE). Every type that VISIBILITY counts is below 24.
fn enveloped_type(item: &[u8]) -> Option<u64> {
    match item {
        [0x8b, 0x02, code, ..] if *code < 24 => Some(u64::from(*code)),
        _ => None,
    }
}

/// Frame decisions determine the integrity field preceding the frames.
fn frame_results(
    writer: &mut Writer,
    segment: &WireSegment<'_>,
    frames: &[WireFrame<'_>],
    mut place: Place<'_>,
    context: &mut forward::Context,
) -> Result<(Unfolded, canonical::Failures), ResultError> {
    writer.array(frames.len())?;
    let mut unfolded = Unfolded::default();
    let mut failures = canonical::Failures::default();
    for item in frames {
        place.whole_prefix = unfolded.frames == 0;
        let state = self::frame(writer, segment, item, place, context, &mut failures)?;
        if item.frame_type == Some(7) {
            if matches!(state, FoldState::Opaque(_)) {
                unfolded.suppress += 1;
            } else if segment
                .authenticated_positions
                .binary_search(&item.position)
                .is_err()
            {
                unfolded.untrusted += 1;
            }
        }
        if matches!(state, FoldState::Opaque(_)) {
            unfolded.frames += 1;
            // Under registry version 1 `unopened_sealed` is 0 (P7 1.3, VISIBILITY).
            unfolded.sealed +=
                u64::from(item.frame_type == Some(SEALED) && place.registry >= SEALED_REGISTRY);
        }
    }
    Ok((unfolded, failures))
}

/// A `segment_result` written up to its `findings`, which stand apart until the checks over the
/// whole file have run after the closing phase of every segment (P7 `R21`).
struct Judged {
    unfolded: Unfolded,
    /// The findings of the segment before the step PROFILE CHECKS, in the order of P7 1.4.
    findings: Vec<Vec<u8>>,
    /// The findings of the step PROFILE CHECKS for the segment alone, without a `position`.
    profile: Vec<Vec<u8>>,
    /// The finding `canonical_violated` of the segment, which its canonical check gives after the
    /// step PROFILE CHECKS (P7-24).
    canonical: Option<Vec<u8>>,
}

struct File<'a> {
    reader: canonical::Reader,
    input: &'a [u8],
    claim: &'a Claim,
    records: &'a RecordFindings,
    totals: forward::Totals,
    /// The number of segments of the file.
    segments: usize,
}

/// Count anchored and authenticated ordinary frames separately from transparent positions.
fn segment_counts(
    writer: &mut Writer,
    segment: &WireSegment<'_>,
    frames: &[WireFrame<'_>],
    committed: u64,
) -> Result<(), ResultError> {
    writer.uint(match segment.authenticity {
        Authenticity::Authenticated => 1,
        Authenticity::PartlyAuthenticated => 2,
        Authenticity::Unauthenticated => 3,
    });
    let transparent: Vec<_> = frames.iter().filter(|frame| frame.transparent).collect();
    let anchored = frames
        .iter()
        .filter(|frame| !frame.transparent && frame.link.effective_identifier.is_some())
        .take_while(|frame| !frame.detached && frame.link.state != LinkState::Broken)
        .count();
    writer.uint(count(anchored)?);
    writer.uint(committed); // committed frames
    writer.uint(segment.authenticated_frames);
    writer.array(transparent.len())?;
    for frame in transparent {
        writer.uint(count(frame.position)?);
    }
    Ok(())
}

/// The step PROFILE CHECKS of a segment whose header outcome is `readable` (P7 `R21`): the checks
/// of the segment alone of the profile that `header` declares, whose lineage findings are
/// `lineage`. The checks over the whole file run once all segments are read.
fn profile_checks(
    file: &File<'_>,
    header: &Header<'_>,
    previous: Option<&WireSegment<'_>>,
    segment: &WireSegment<'_>,
    lineage: &[Vec<u8>],
) -> Result<profiles::Checked, ResultError> {
    let Some(profile) = header.profile else {
        return Ok(profiles::Checked::default());
    };
    let place = profiles::SegmentFile {
        canonical: header.canonical,
        segments: file.segments,
        first: previous.is_none(),
        lineage_checked: lineage_checked(header, previous, lineage)?,
    };
    profiles::segment(profile, file.claim, file.reader.access, segment, place)
}

/// One `segment_result` of a segment (P7 1.1).
fn segment(
    writer: &mut Writer,
    file: &mut File<'_>,
    ordinal: usize,
    previous: Option<&WireSegment<'_>>,
    segment: &WireSegment<'_>,
) -> Result<Judged, ResultError> {
    let access = file.reader.access;
    let claim = file.claim;
    let (Some(header), Some(identifier)) = (framing::header(segment), segment.opener.state().1)
    else {
        file.totals.no_run();
        return unjudged_segment(writer, file, ordinal, previous, segment);
    };
    let mut segment_findings = Vec::new();
    if header.registry_version > claim.registry_version {
        segment_findings.push(bare_finding(UNSUPPORTED_REGISTRY_VERSION, None)?);
    }
    let lineage = lineage_findings(&header, previous)?;
    segment_findings.extend(lineage.iter().cloned());
    index::closing(segment, &mut segment_findings)?;
    framing::item_findings(segment, &mut segment_findings)?;
    let mut profile = profile_checks(file, &header, previous, segment, &lineage)?;
    let frames = match access {
        ReadAccess::Whole => plain_frames(segment)?,
        ReadAccess::Forward => &segment.frames,
    };
    let Ok(commits) = &segment.commits else {
        return Err(ResultError::Unsupported(
            "a segment whose commits cannot be read",
        ));
    };
    let fold = read_fold(access, segment.fold.as_ref(), "a segment without a fold")?;
    let offset = segment.items.first().map_or(0, |item| item.offset);
    writer.array(18)?;
    writer.uint(count(ordinal)?);
    writer.uint(count(offset)?);
    writer.uint(count(segment.end_offset - offset)?);
    framing::opener(writer, segment, file.input, file.reader.registry)?;
    writer.option_digest(Some(&identifier))?;
    writer.option_uint(Some(header.registry_version));
    writer.option_uint(Some(header.hash_algorithm));
    writer.option_uint(header.profile);
    let mut encoded = Writer::default();
    let mut context = forward::Context::default();
    context.totals = std::mem::take(&mut file.totals);
    context.totals.begin_run(
        ordinal,
        header.lineage.is_none() || matches!(segment.opener, Opener::Resync(_)),
        lineage_checked(&header, previous, &lineage)?,
    );
    let place = Place {
        tail: commits.uncommitted_tail,
        records: (ordinal, file.records),
        access,
        registry: claim.registry_version,
        whole_prefix: true,
        profile: &profile.frames,
    };
    context.newer = header.registry_version > place.registry;
    context.reader_registry = place.registry;
    context.set_access(access, commits.last_valid_position);
    context.set_doubt(
        segment
            .items
            .iter()
            .position(|item| crate::v2::rdf::doubts(item.kind)),
    );
    let (mut unfolded, failures) =
        frame_results(&mut encoded, segment, frames, place, &mut context)?;
    file.totals = context.totals;
    let digest = held_digest(context.held, fold)?;
    writer.uint(integrity(segment).max(u64::from(context.integrity)));
    segment_counts(writer, segment, frames, commits.committed_frames)?;
    let checked = canonical::Segment {
        input: file.input,
        header: &header,
        wire: segment,
        ordinal,
        frames,
        fold,
        reader: file.reader,
        failures: &failures,
    };
    let canonical = canonical_check(writer, &checked)?
        .map(|difference| violated(&checked, claim, &mut profile.segment, difference))
        .transpose()?;
    writer.raw(&digest.0);
    writer.raw(&encoded.0);
    unfolded.frames += count(
        segment
            .items
            .iter()
            .skip(1)
            .filter(|item| framing::opaque(item.kind))
            .count(),
    )?;
    segment_findings.extend(fold_finding(fold)?);
    Ok(Judged {
        unfolded,
        findings: segment_findings,
        profile: profile.segment,
        canonical,
    })
}

/// The code of the finding `canonical_violated` (P2, section 6.1).
const CANONICAL_VIOLATED: u64 = 27;

/// The finding `canonical_violated` of the first difference `difference` of a segment: its reason
/// `64` plus the `canonical_check` code and its `position` the item position (P2-40, P7-24). It
/// stands in the segment's list when no frame stands at that position (P7 1.4). A segment that
/// declares PF-dist adds the violation of its check `1` to the profile findings `profile`.
fn violated(
    segment: &canonical::Segment<'_, '_>,
    claim: &Claim,
    profile: &mut Vec<Vec<u8>>,
    difference: canonical::Difference,
) -> Result<Vec<u8>, ResultError> {
    profile.extend(profiles::not_canonical(
        segment.header.profile,
        claim,
        segment.reader.access,
    )?);
    if segment
        .frames
        .iter()
        .any(|frame| frame.position == difference.position)
    {
        return Err(ResultError::Unsupported(
            "the finding canonical_violated at a frame, which stands in the frame's list",
        ));
    }
    let mut writer = Writer::default();
    writer.array(7)?;
    writer.uint(CANONICAL_VIOLATED);
    writer.option_uint(Some(64 + difference.check));
    writer.absent();
    writer.option_uint(Some(count(difference.position)?));
    for _ in 0..3 {
        writer.absent();
    }
    Ok(writer.0)
}

/// The `end` of a file (P7 1.2) of the last segment `segment`: `no_commit` when it holds no valid
/// commit, `after_commit` when ordinary frames follow the last one and `at_valid_commit` otherwise.
fn file_end(segment: &WireSegment<'_>, reader: u64) -> Result<u64, ResultError> {
    let Ok(commits) = &segment.commits else {
        return Err(ResultError::Unsupported(
            "a segment whose commits cannot be read",
        ));
    };
    Ok(if commits.last_valid_position.is_none() {
        4
    } else if commits.uncommitted_tail.is_some()
        // An ordinary frame without an effective identifier is no leaf of the tail, and it still
        // stands after the commit (P7 1.2, rule 5).
        || segment.frames.iter().any(|frame| {
            Some(frame.position) > commits.last_valid_position
                && !frame.transparent
                && frame.link.effective_identifier.is_none()
                && !is_closing_index(frame.frame_type, segment.opener.state().0.min(reader))
        })
        || segment.items.iter().enumerate().any(|(position, item)| {
            framing::opaque(item.kind) && Some(position) > commits.last_valid_position
        })
    {
        3
    } else if segment.frames.iter().any(|frame| {
        Some(frame.position) == commits.last_valid_position
            && frame
                .signatures
                .iter()
                .any(|signature| signature.authenticated)
    }) {
        1
    } else {
        2
    })
}

/// The `read_result` of the read `read` with the access `access` of the bytes that `inputs` and
/// `capacity` describe, encoded deterministically (P7 1.1 and P7-1). For `forward` it is the result
/// of the stream point whose end is declared at the end of the input.
///
/// A header that declares PF-bundle, under a claim of it, has the nested reads of PF-bundle
/// section 4 made under the shared allowance, with the same claim, capacity limits and `keys`;
/// they decide the findings of the profile. The result is the outer `read_result` alone; use
/// [`encode_read_result_with_nested`] for the list `nested_results` beside it.
///
/// # Errors
///
/// Returns [`ResultError::Unsupported`] for a read whose fields this reader does not yet decide,
/// [`ResultError::OutOfRange`] when a count does not fit in 64 bits, and
/// [`ResultError::Nested`] when a nested read ends at a stop of the shared work budget, which
/// is then the outcome of the whole read, or fails.
pub fn encode_read_result(
    read: &WireRead<'_>,
    claim: &Claim,
    capacity_record: &ResultCapacity,
    keys: &KeyInputs<'_>,
) -> Result<Vec<u8>, ResultError> {
    Ok(encode_read_result_with_nested(read, claim, capacity_record, keys)?.0)
}

/// The outer `read_result` of `read`, as [`encode_read_result`] gives it, and the list
/// `nested_results` that PF-bundle section 4 delivers beside it: one deterministic CBOR array of
/// the records `[name, depth, read_result]`, one for each nested file that is read, by ascending
/// depth and, within a depth, by ascending encoded blob name. The list is empty when no nested
/// file is read. The findings of the profile checks of each nested result are those that its
/// checks give once every nested read has been made.
///
/// # Errors
///
/// The errors of [`encode_read_result`].
pub fn encode_read_result_with_nested(
    read: &WireRead<'_>,
    claim: &Claim,
    capacity_record: &ResultCapacity,
    keys: &KeyInputs<'_>,
) -> Result<(Vec<u8>, Vec<u8>), ResultError> {
    let delivered = std::cell::RefCell::new(Vec::new());
    let outer = profiles::Outer {
        claim,
        capacity: capacity_record,
        keys,
        tree: None,
        delivered: &delivered,
    };
    let result = encode(read, claim, capacity_record, keys, Some(&outer))?.0;
    let records = delivered.into_inner();
    let mut list = Writer::default();
    list.array(records.len())?;
    for record in &records {
        list.raw(record);
    }
    Ok((result, list.0))
}

/// The claims of the summaries that `read` holds and the verdict of each after the comparison of
/// `R19` (P5-23c), in file order. A claim that a reader of the file answers a question from is used
/// only when its verdict is [`ClaimVerdict::Verified`](super::summary::ClaimVerdict::Verified). The nested reads of PF-bundle are not
/// made.
///
/// # Errors
///
/// The errors of [`encode_read_result`].
pub fn summary_claims(
    read: &WireRead<'_>,
    claim: &Claim,
    capacity_record: &ResultCapacity,
    keys: &KeyInputs<'_>,
) -> Result<Vec<SummaryClaims>, ResultError> {
    Ok(encode(read, claim, capacity_record, keys, None)?.1.claims)
}

/// The claims of the source indexes that `read` holds and the verdict of each after the comparison
/// of `R19` (P5-23h), in file order. A reader that narrows a scan with an index uses it only when
/// its verdict is [`ClaimVerdict::Verified`](super::summary::ClaimVerdict::Verified). The nested
/// reads of PF-bundle are not made.
///
/// # Errors
///
/// The errors of [`encode_read_result`].
pub fn source_index_claims(
    read: &WireRead<'_>,
    claim: &Claim,
    capacity_record: &ResultCapacity,
    keys: &KeyInputs<'_>,
) -> Result<Vec<SourceIndexClaim>, ResultError> {
    Ok(encode(read, claim, capacity_record, keys, None)?
        .1
        .source_claims)
}

/// The `readers_claim` code of a reader of both generations (P9).
const FIRST_AND_SECOND: u64 = 2;

/// The six fields of a `read_result` before its `file_result`: the claim, the capacity, the
/// absent `marks` and the key inputs (P7 1.1).
fn claim_fields(
    writer: &mut Writer,
    claim: &Claim,
    capacity_record: &ResultCapacity,
    keys: &KeyInputs<'_>,
) -> Result<(), ResultError> {
    writer.uint(claim.readers);
    writer.uint(claim.registry_version);
    writer.array(claim.profiles.len())?;
    for &(profile, checks) in &claim.profiles {
        writer.array(2)?;
        writer.uint(profile);
        writer.uint(checks);
    }
    capacity(writer, capacity_record, capacity_record.read.access)?;
    writer.absent(); // marks
    inputs(writer, keys)
}

/// The result of this crate's first-generation reader (S1) over `input`, in that reader's own
/// form (P9-3, P9-4): the deterministic CBOR array `[nquads, diagnostics]`, where `nquads` is the
/// text of the folded graph in N-Quads and each diagnostic is `[code, detail, frame_index]`, the
/// index being `null` when the diagnostic names no frame. No rule of the second generation applies.
fn first_generation_result(input: &[u8]) -> Result<Vec<u8>, ResultError> {
    let graph = crate::reader::read(input, true, None);
    let mut writer = Writer::default();
    writer.array(2)?;
    writer.text(&crate::nquads::to_nquads(&graph))?;
    writer.array(graph.diagnostics.len())?;
    for diagnostic in &graph.diagnostics {
        writer.array(3)?;
        writer.text(&diagnostic.code)?;
        writer.text(&diagnostic.detail)?;
        match diagnostic.frame_index {
            Some(index) => writer.uint(count(index)?),
            None => writer.0.push(0xf6),
        }
    }
    Ok(writer.0)
}

/// The `read_result` of `read`, with the totals that its encoding kept. `outer` is what the nested
/// reads of PF-bundle take of an outer read; a nested read, for which it is `None`, makes none and
/// gives no finding of that profile.
fn encode(
    read: &WireRead<'_>,
    claim: &Claim,
    capacity_record: &ResultCapacity,
    keys: &KeyInputs<'_>,
    outer: Option<&profiles::Outer<'_>>,
) -> Result<(Vec<u8>, forward::Totals), ResultError> {
    let access = capacity_record.read.access;
    if read.sealing_refused.is_some() {
        return Err(ResultError::Unsupported(
            "a sealing input that is refused, which is no read result",
        ));
    }
    if claim.readers == FIRST_AND_SECOND && read.dispatch == Some(Dispatch::FirstGeneration) {
        // P9-3: the file goes to the first-generation reader, whose result is returned unchanged.
        let mut writer = Writer::default();
        writer.array(7)?;
        claim_fields(&mut writer, claim, capacity_record, keys)?;
        writer.array(2)?;
        writer.uint(1);
        writer.bytes(&first_generation_result(read.input)?)?;
        return Ok((writer.0, forward::Totals::default()));
    }
    let boundaries = framing::Boundaries::forward(read, &capacity_record.read, claim.readers)?;
    // A file without a segment has no fold and its content digest is `absent` (P7 1.2 and `R1`).
    let file_fold = if read.segments.is_empty() {
        None
    } else {
        read_fold(
            access,
            read.file_fold.as_ref(),
            "a read without a fold of the file",
        )?
    };
    let mut writer = Writer::default();
    writer.array(7)?;
    claim_fields(&mut writer, claim, capacity_record, keys)?;
    writer.array(7)?; // file_result, second generation
    writer.uint(2);
    writer.array(read.segments.len())?;
    let mut unfolded = Unfolded::default();
    let mut file = File {
        reader: canonical::Reader {
            access,
            registry: read.reader_registry,
            labelling_units: capacity_record.read.labelling_units,
            formed_bytes_per_read: capacity_record.formed_bytes_per_read,
            holds_reference_encoder: claim.holds_reference_encoder,
        },
        input: read.input,
        claim,
        records: &read.record_findings,
        totals: forward::Totals::default(),
        segments: read.segments.len(),
    };
    file.totals.limit = capacity_record.formed_bytes_per_read;
    file.totals.values.limit = capacity_record.rebuilt_bytes_per_read;
    let mut judged = Vec::with_capacity(read.segments.len());
    for (ordinal, item) in read.segments.iter().enumerate() {
        let previous = ordinal
            .checked_sub(1)
            .and_then(|index| read.segments.get(index));
        let mut body = Writer::default();
        let done = segment(&mut body, &mut file, ordinal, previous, item)?;
        unfolded.frames += done.unfolded.frames;
        unfolded.sealed += done.unfolded.sealed;
        unfolded.suppress += done.unfolded.suppress;
        unfolded.untrusted += done.unfolded.untrusted;
        judged.push((body.0, done));
    }
    // The checks over the whole file run once, after the closing phase of every segment, and
    // stand in the list of the last segment that declares their profile (P7 `R21`).
    let mut whole_file =
        profiles::whole_file(read, claim, access, &file.totals, unfolded.untrusted, outer)?;
    for (ordinal, (body, done)) in judged.into_iter().enumerate() {
        writer.raw(&body);
        let mut profile = done.profile;
        profile.extend(whole_file.remove(&ordinal).unwrap_or_default());
        profile.sort();
        let mut found = done.findings;
        found.extend(profile);
        found.extend(done.canonical);
        findings(&mut writer, &found)?;
    }
    let mut file_findings = boundaries.findings;
    file_findings.extend(fold_finding(file_fold)?);
    findings(&mut writer, &file_findings)?;
    if file.totals.held {
        writer.absent();
    } else {
        content_digest(&mut writer, file_fold)?;
    }
    if unfolded.sealed == 0 && unfolded.suppress == 0 {
        writer.array(2)?;
        writer.uint(1);
        writer.uint(unfolded.untrusted);
    } else {
        writer.array(4)?;
        writer.uint(2);
        writer.uint(unfolded.suppress);
        writer.uint(unfolded.sealed);
        writer.uint(unfolded.untrusted);
    }
    let last = read
        .segments
        .last()
        .map(|segment| file_end(segment, claim.registry_version))
        .transpose()?;
    writer.uint(boundaries.end.or(last).unwrap_or(4)); // end
    writer.uint(unfolded.frames + boundaries.left_out); // left out
    Ok((writer.0, file.totals))
}
