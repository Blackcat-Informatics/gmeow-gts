// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The key table of a segment and the opening of its sealed frames (P8 sections 4.2 to 4.3, 6, 7.2
//! and 9.4).
//!
//! The opening runs in the content phase, after the wire phase has delimited every frame and
//! checked its link and its payload against the ciphertext. Frames are visited in ascending
//! position: a `keys` frame is applied whole or not at all, the segment key of a key entry is
//! resolved once, before the first sealed frame under it opens (tag `1`), and each opening is
//! debited before its decryption (tag `2`).
//!
//! The findings of P8 3.4 and 7.2 that an opening produces are recorded in
//! [`WireSegment::sealed_findings`].

use std::collections::HashMap;

use ciborium::value::Value;

use super::{
    code::{
        SealedFinding, AEAD, CODEC_CONSTRAINT, COMMITMENT, DAMAGED_FRAME, EXCEEDS_CAPACITY,
        FAILED_OPENINGS, FORBIDDEN_COMBINATION, INCONSISTENT_COUNTS, INDEX_CLAIM_FAILED,
        KEY_CONFLICT, MALFORMED_VALUE, NESTING_DEPTH, OUT_OF_RANGE, PAYLOAD_DIGEST, SEALED_MEMBERS,
        SEALED_ORDINAL, SEAL_FAILED, SEGMENT_KEY_NOT_HELD, UNORDERED_OR_REPEATED,
        UNREFERENCED_UNIT, UNWRAP_FAILED, WRONG_LENGTH, WRONG_TYPE,
    },
    crypto::{associated_data, OpenFailure, SealKeys, AES256_GCM_SIV},
    hpke::{unwrap, wrap_info, HPKE_BASE_XWING, WRAPPED_LENGTH},
    inner::{
        first_item, judge, pair, uint, InnerDetail, InnerFrame, InnerLimits, InnerStop, UnreadInner,
    },
    input::ValidatedSealing,
    members,
    xwing::CIPHERTEXT_LENGTH,
};
use crate::v2::{
    attachments::named_units,
    budget::{primitive_charge, ReadStopped, Stage, WorkBudget},
    frame::{Frame, Storage},
    framing::NESTING_REFUSED_DEPTH,
    index::{before_stop, FoldStop},
    payload::{PayloadBudget, PayloadState},
    reader::{LinkState, WireFrame, WireSegment},
    Decoder, HeaderError,
};

/// The frame type `keys` (P8 3.1).
pub const KEYS: u64 = 17;
/// The frame type `sealed` (P8 3.1).
pub const SEALED: u64 = 18;
/// The registry version that this part implements.
const SEALING_REGISTRY: u64 = 2;
/// `max_key_context`, `max_failed_openings` and the bounds of `len(C)` (P8 7.1 and 6.1).
const MAX_KEY_CONTEXT: usize = 64;
const MAX_FAILED_OPENINGS: u64 = 1 << 10;
const MIN_CIPHERTEXT: usize = 17;
const MAX_CIPHERTEXT: usize = (1 << 27) + 16;
/// The `base` and `per_block` of the tag-1 and tag-2 charges (P7 2.2).
const UNWRAP_CHARGE: (u128, u128) = (32, 1);
const OPENING_CHARGE: (u128, u128) = (8, 1);

/// Why a sealed frame is not opened: the opaque reason of P8 7.2 that it gets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NotOpened {
    /// A rule of the clear content or of the inner record is broken (`malformed`).
    Malformed,
    /// A rule of the inner record is broken and its payload is damaged (`malformed`): the
    /// compressed inner payload breaks the codec constraint.
    MalformedPayload,
    /// The container, the cipher or the commitment refuses the frame (`damaged`).
    Damaged,
    /// No usable segment key is at hand (`missing_key`).
    MissingKey,
    /// The frame is above the reader's capacity or the failed openings of its key
    /// (`exceeds_capacity`).
    ExceedsCapacity,
    /// The inner payload is above the capacity of the reader (`exceeds_capacity`, payload state
    /// `unchecked`).
    PayloadCapacity,
    /// The reader does not hold this codec, or storage tag, of the inner payload (`unknown_codec`).
    UnknownCodec(u64),
    /// The inner type, or a member kind of a sealed pack, is one that the reader does not know, in a
    /// segment of a later registry version than the reader's (`unsupported_critical`). It stops the
    /// fold of the segment (P8-33).
    UnknownInner,
}

impl NotOpened {
    /// The opaque reason, as the outcome of the frame names it.
    #[must_use]
    pub const fn describe(self) -> &'static str {
        match self {
            Self::Malformed | Self::MalformedPayload => {
                "a sealed frame that is opaque with malformed"
            }
            Self::Damaged => "a sealed frame that is opaque with damaged",
            Self::MissingKey => "a sealed frame that is opaque with missing_key",
            Self::ExceedsCapacity | Self::PayloadCapacity => {
                "a sealed frame that is opaque with exceeds_capacity"
            }
            Self::UnknownCodec(_) => "a sealed frame that is opaque with unknown_codec",
            Self::UnknownInner => "a sealed frame that is opaque with unsupported_critical",
        }
    }
}

/// What the opening decided about one `keys` or `sealed` frame.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SealedOutcome {
    /// A `keys` frame that the key table applied. `recipient_findings` is set when a recipient
    /// entry of the frame broke a rule of P8 9.3 and was not tried.
    KeysApplied {
        /// Whether a recipient entry of the frame was refused.
        recipient_findings: bool,
    },
    /// A `keys` frame that is judged and not applied (P8-13).
    KeysRefused,
    /// A sealed frame that opened to its inner frame. A rule of step 10 can still leave the inner
    /// frame unfolded ([`InnerFrame::unfolded`]), and the sealed frame is then opaque.
    Opened(InnerFrame),
    /// A sealed frame that is not opened.
    NotOpened(NotOpened),
}

#[derive(Clone, Debug)]
struct Recipient {
    suite: u64,
    key_id: [u8; 32],
    encapsulation: [u8; CIPHERTEXT_LENGTH],
    wrapped: [u8; WRAPPED_LENGTH],
}

#[derive(Clone, Debug)]
struct KeyEntry {
    key_id: [u8; 32],
    cipher: u64,
    context: Vec<u8>,
    recipients: Vec<Recipient>,
}

/// The reader's state of the opening across the segments of one read.
pub(in crate::v2) struct Opening<'r, 'w> {
    pub(in crate::v2) sealing: &'r ValidatedSealing,
    pub(in crate::v2) work: &'r mut WorkBudget<'w>,
    pub(in crate::v2) payload_budget: &'r mut PayloadBudget,
    pub(in crate::v2) decoded_bytes_per_frame: u64,
    /// The failed openings of each segment key within the read (P8-37).
    pub(in crate::v2) failed: &'r mut HashMap<[u8; 32], u64>,
}

/// The segment key of a key entry, resolved once for the read (P8 9.4).
type Resolution = Option<[u8; 32]>;

/// The elements of a deterministic array that `grammar` reads and that fills `bytes` whole, or the
/// reason that P1 gives.
fn whole_array(
    bytes: &[u8],
    grammar: impl FnOnce(&mut Decoder<'_>) -> Result<(), HeaderError>,
) -> Result<Vec<Value>, u64> {
    match first_item(bytes, grammar)? {
        (Value::Array(items), length) if length == bytes.len() => Ok(items),
        (Value::Array(_), _) => Err(WRONG_LENGTH),
        _ => Err(WRONG_TYPE),
    }
}

/// The payload of a `keys` frame: its key entries, then its recipient entries (P8 4.2). A cipher or
/// a suite that the reader does not hold is one in a segment of a `newer` registry version than the
/// reader's, and `unregistered_value` in any other (P8-59).
fn keys_payload(cursor: &mut Decoder<'_>, newer: bool) -> Result<(), HeaderError> {
    let last = |held| if newer { u64::MAX } else { held };
    cursor.record(2)?;
    for _ in 0..cursor.head(4)? {
        cursor.record(3)?;
        cursor.fixed::<32>()?;
        cursor.code(last(AES256_GCM_SIV))?;
        cursor.byte_string(None)?;
    }
    for _ in 0..cursor.head(4)? {
        cursor.record(5)?;
        cursor.code(last(HPKE_BASE_XWING))?;
        cursor.fixed::<32>()?;
        cursor.fixed::<32>()?;
        cursor.byte_string(None)?;
        cursor.byte_string(None)?;
    }
    Ok(())
}

/// The content record `[key_index, sealed_index, opening_nonce]` of a sealed frame (P8 6.1).
fn sealed_content(cursor: &mut Decoder<'_>) -> Result<(), HeaderError> {
    cursor.record(3)?;
    cursor.uint()?;
    cursor.uint()?;
    cursor.fixed::<32>().map(|_| ())
}

/// A `bytes32` field, or the reason that P1 gives.
fn bytes32(value: &Value) -> Result<[u8; 32], u64> {
    match value {
        Value::Bytes(bytes) => bytes.as_slice().try_into().map_err(|_cause| WRONG_LENGTH),
        _ => Err(WRONG_TYPE),
    }
}

/// The `key_index` that a sealed frame's content gives, whenever it can be read: no other field of
/// the content or of the envelope decides it, nor the link, payload or outcome of the frame (P8 4.3,
/// P8-49 and P8-61).
pub(super) fn sealed_key_index(frame: &WireFrame<'_>) -> Option<u64> {
    if frame.frame_type != Some(SEALED) {
        return None;
    }
    let mut content = Decoder::new(frame.written_content()?, 0);
    if content.head(4).ok()? == 0 {
        return None;
    }
    content.uint().ok()
}

fn key_entry(value: &Value) -> Result<KeyEntry, u64> {
    let Value::Array(fields) = value else {
        return Err(WRONG_TYPE);
    };
    let [key_id, cipher, context] = fields.as_slice() else {
        return Err(WRONG_LENGTH);
    };
    let (Some(cipher), Value::Bytes(context)) = (uint(cipher), context) else {
        return Err(WRONG_TYPE);
    };
    Ok(KeyEntry {
        key_id: bytes32(key_id)?,
        cipher,
        context: context.clone(),
        recipients: Vec::new(),
    })
}

/// One recipient entry as its fields (P8 4.2), before the rules of 9.3.
struct Row {
    suite: u64,
    recipient_key_id: [u8; 32],
    target: [u8; 32],
    encapsulation: Vec<u8>,
    wrapped: Vec<u8>,
}

fn recipient_row(value: &Value) -> Result<Row, u64> {
    let Value::Array(fields) = value else {
        return Err(WRONG_TYPE);
    };
    let [suite, id, target, Value::Bytes(encapsulation), Value::Bytes(wrapped)] = fields.as_slice()
    else {
        return Err(if fields.len() == 5 {
            WRONG_TYPE
        } else {
            WRONG_LENGTH
        });
    };
    let Some(suite) = uint(suite) else {
        return Err(WRONG_TYPE);
    };
    Ok(Row {
        suite,
        recipient_key_id: bytes32(id)?,
        target: bytes32(target)?,
        encapsulation: encapsulation.clone(),
        wrapped: wrapped.clone(),
    })
}

/// The reason that the rules of P8 9.3 give one recipient entry, or `None` when it is admitted.
/// The rules are judged in the order `P8-48`, the target, the first use, `P8-57`.
fn recipient_reason(
    row: &Row,
    ids: &[[u8; 32]],
    sealed_indexes: &[u64],
    ordered: bool,
) -> Option<u64> {
    if row.encapsulation.len() != CIPHERTEXT_LENGTH || row.wrapped.len() != WRAPPED_LENGTH {
        return Some(WRONG_LENGTH);
    }
    let Some(target) = ids.iter().position(|id| *id == row.target) else {
        return Some(OUT_OF_RANGE);
    };
    if u64::try_from(target).is_ok_and(|index| sealed_indexes.contains(&index)) || !ordered {
        return Some(UNORDERED_OR_REPEATED);
    }
    None
}

/// The recipient entries that the rules of P8 9.3 admit, in list order, and the reason of each
/// entry that they refuse, in list order. No rule is judged on an entry of a suite that the reader
/// does not hold, which is not tried and still precedes the next entry in the list (P8-59).
fn admit_recipients(
    rows: &[Row],
    key_id: [u8; 32],
    table: &[KeyEntry],
    sealed_indexes: &[u64],
) -> (Vec<Recipient>, Vec<u64>) {
    let mut ids: Vec<[u8; 32]> = table.iter().map(|entry| entry.key_id).collect();
    ids.push(key_id);
    let mut admitted = Vec::new();
    let mut reasons = Vec::new();
    let mut previous: Option<([u8; 32], [u8; 32])> = None;
    for row in rows {
        let pair = (row.recipient_key_id, row.target);
        let ordered = previous.is_none_or(|before| pair > before);
        previous = Some(pair);
        if row.suite != HPKE_BASE_XWING {
            continue;
        }
        if let Some(reason) = recipient_reason(row, &ids, sealed_indexes, ordered) {
            reasons.push(reason);
        } else {
            let mut encapsulation = [0; CIPHERTEXT_LENGTH];
            encapsulation.copy_from_slice(&row.encapsulation);
            let mut wrapped = [0; WRAPPED_LENGTH];
            wrapped.copy_from_slice(&row.wrapped);
            admitted.push(Recipient {
                suite: row.suite,
                key_id: row.recipient_key_id,
                encapsulation,
                wrapped,
            });
        }
    }
    (admitted, reasons)
}

/// What the judgement of one `keys` frame gives (P8-59, P8-61, 9.3).
enum Verdict {
    /// The frame is not judged: its link is broken or its payload is not verified.
    Unjudged,
    /// The frame breaks a rule and is not applied (P8-13), with the reason of its one finding.
    Refused(u64),
    /// The frame is applied; `reasons` holds the reason of each recipient entry that was refused.
    Applied { entry: KeyEntry, reasons: Vec<u64> },
}

/// Judge one `keys` frame in the order of P8-59 and then its recipient entries (P8 9.3). `newer` is
/// whether the segment is of a later registry version than the reader's.
fn judge_keys(
    frame: &WireFrame<'_>,
    newer: bool,
    table: &[KeyEntry],
    sealed_indexes: &[u64],
    following: Option<&WireFrame<'_>>,
) -> Verdict {
    let Ok(envelope) = &frame.envelope else {
        return Verdict::Unjudged;
    };
    if frame.link.state == LinkState::Broken {
        return Verdict::Unjudged;
    }
    let PayloadState::Verified(decoded) = &frame.payload.state else {
        return Verdict::Unjudged;
    };
    match keys_verdict(envelope, (decoded, newer), table, sealed_indexes, following) {
        Ok((entry, reasons)) => Verdict::Applied { entry, reasons },
        Err(reason) => Verdict::Refused(reason),
    }
}

/// The rules of `P8-59` after the payload is verified: the key entry that the frame applies and
/// the reasons of its refused recipient entries, or the reason of the one violation. The payload
/// comes with whether the segment is of a later registry version than the reader's.
fn keys_verdict(
    envelope: &Frame<'_>,
    (decoded, newer): (&[u8], bool),
    table: &[KeyEntry],
    sealed_indexes: &[u64],
    following: Option<&WireFrame<'_>>,
) -> Result<(KeyEntry, Vec<u64>), u64> {
    if !matches!(envelope.storage, Storage::Plain) {
        return Err(FORBIDDEN_COMBINATION);
    }
    let counts = whole_array(envelope.content, pair)?;
    let [entry_count, recipient_count] = counts.as_slice() else {
        return Err(WRONG_LENGTH);
    };
    let (Some(entry_count), Some(recipient_count)) = (uint(entry_count), uint(recipient_count))
    else {
        return Err(WRONG_TYPE);
    };
    if entry_count
        .checked_add(recipient_count)
        .is_none_or(|sum| sum < 1)
    {
        return Err(OUT_OF_RANGE);
    }
    let payload = whole_array(decoded, |cursor| keys_payload(cursor, newer))?;
    let [Value::Array(entries), Value::Array(recipients)] = payload.as_slice() else {
        return Err(if payload.len() == 2 {
            WRONG_TYPE
        } else {
            WRONG_LENGTH
        });
    };
    let keys = entries
        .iter()
        .map(key_entry)
        .collect::<Result<Vec<_>, _>>()?;
    let rows = recipients
        .iter()
        .map(recipient_row)
        .collect::<Result<Vec<_>, _>>()?;
    if u64::try_from(keys.len()) != Ok(entry_count)
        || u64::try_from(rows.len()) != Ok(recipient_count)
    {
        return Err(INCONSISTENT_COUNTS);
    }
    if keys.iter().any(|key| key.context.len() > MAX_KEY_CONTEXT) {
        return Err(WRONG_LENGTH);
    }
    let mut seen: Vec<[u8; 32]> = table.iter().map(|entry| entry.key_id).collect();
    for key in &keys {
        if seen.contains(&key.key_id) {
            return Err(UNORDERED_OR_REPEATED);
        }
        seen.push(key.key_id);
    }
    let index = u64::try_from(table.len()).map_err(|_cause| OUT_OF_RANGE)?;
    let [key] = keys.as_slice() else {
        return Err(UNORDERED_OR_REPEATED);
    };
    if following.and_then(sealed_key_index) != Some(index) || sealed_indexes.contains(&index) {
        return Err(UNORDERED_OR_REPEATED);
    }
    let (recipients, reasons) = admit_recipients(&rows, key.key_id, table, sealed_indexes);
    let mut entry = key.clone();
    entry.recipients = recipients;
    Ok((entry, reasons))
}

/// The state of the opening of one segment.
struct SegmentState {
    h0: [u8; 32],
    table: Vec<KeyEntry>,
    resolved: HashMap<usize, Resolution>,
    /// The first sealed frame under each key index, and the number of sealed frames under it.
    under: HashMap<u64, (usize, u64)>,
    findings: Vec<SealedFinding>,
    /// The registry version of the segment and that of the reader.
    registry: u64,
    reader: u64,
    /// The segment is of a registry version above the reader's.
    newer: bool,
    /// The inner frame of the sealed frame just judged, when it is not read.
    unread: Option<UnreadInner>,
}

/// The first sealed frame under each key index and the number of sealed frames under it, judged on
/// the envelopes alone (P8 4.3).
fn frames_under(frames: &[WireFrame<'_>]) -> HashMap<u64, (usize, u64)> {
    let mut under: HashMap<u64, (usize, u64)> = HashMap::new();
    for frame in frames {
        if let Some(index) = sealed_key_index(frame) {
            under
                .entry(index)
                .and_modify(|(_, count)| *count += 1)
                .or_insert((frame.position, 1));
        }
    }
    under
}

impl Opening<'_, '_> {
    /// Resolve the segment key of the key entry at `index`, once for the read (P8 9.4): the key
    /// the reader holds for the entry is a candidate, and so is each recipient entry that it holds
    /// a recipient key for, debited at tag `1` before its unwrap. The findings stand at the first
    /// sealed frame under the entry.
    fn resolve(
        &mut self,
        state: &mut SegmentState,
        index: usize,
    ) -> Result<Resolution, ReadStopped> {
        if let Some(resolved) = state.resolved.get(&index) {
            return Ok(*resolved);
        }
        let entry = state.table[index].clone();
        let mut candidates: Vec<[u8; 32]> = Vec::new();
        let mut failures = 0_usize;
        if entry.cipher == AES256_GCM_SIV {
            candidates.extend(self.sealing.segment_keys.get(&entry.key_id));
            for recipient in &entry.recipients {
                let Some(seed) = self
                    .sealing
                    .recipient_seeds
                    .get(&(recipient.suite, recipient.key_id))
                else {
                    continue;
                };
                self.work.debit(
                    Stage::SealedKeyResolution,
                    primitive_charge(UNWRAP_CHARGE.0, UNWRAP_CHARGE.1, recipient.wrapped.len()),
                )?;
                let info = wrap_info(&state.h0, recipient.suite, &recipient.key_id, &entry.key_id);
                match unwrap(seed, &info, &recipient.encapsulation, &recipient.wrapped) {
                    Some(key) => candidates.push(key),
                    None => failures += 1,
                }
            }
        }
        candidates.sort_unstable();
        candidates.dedup();
        let (first, count) = u64::try_from(index)
            .ok()
            .and_then(|key| state.under.get(&key).copied())
            .unwrap_or_default();
        state.findings.extend(std::iter::repeat_n(
            SealedFinding::at_position(first, UNWRAP_FAILED),
            failures,
        ));
        let resolved = match candidates.as_slice() {
            [key] => Some(*key),
            [] => {
                state.findings.push(SealedFinding {
                    count: Some(count),
                    ..SealedFinding::at_position(first, SEGMENT_KEY_NOT_HELD)
                });
                None
            }
            _ => {
                state
                    .findings
                    .push(SealedFinding::at_position(first, KEY_CONFLICT));
                None
            }
        };
        state.resolved.insert(index, resolved);
        Ok(resolved)
    }

    /// Open the sealed frame `frame` of ordinal `ordinal` by the steps of P8 7.2.
    fn open(
        &mut self,
        state: &mut SegmentState,
        frame: &WireFrame<'_>,
        ordinal: u64,
    ) -> Result<SealedOutcome, ReadStopped> {
        let Ok(envelope) = &frame.envelope else {
            return Ok(SealedOutcome::NotOpened(NotOpened::Malformed));
        };
        if !matches!(frame.payload.state, PayloadState::Verified(_)) {
            return Ok(SealedOutcome::NotOpened(match frame.payload.state {
                PayloadState::Unchecked(_) => NotOpened::ExceedsCapacity,
                _ => NotOpened::Damaged,
            }));
        }
        let (key_index, sv) = match clear_content(envelope, state.table.len(), ordinal) {
            Ok(content) => content,
            Err(reason) => {
                state.findings.push(SealedFinding::at_item(
                    frame.position,
                    MALFORMED_VALUE,
                    reason,
                ));
                return Ok(SealedOutcome::NotOpened(NotOpened::Malformed));
            }
        };
        let Some(segment_key) = self.resolve(state, key_index)? else {
            return Ok(SealedOutcome::NotOpened(NotOpened::MissingKey));
        };
        if self.failed.get(&segment_key).copied().unwrap_or(0) >= MAX_FAILED_OPENINGS {
            state.findings.push(SealedFinding {
                count: Some(MAX_FAILED_OPENINGS),
                ..SealedFinding::at_item(frame.position, EXCEEDS_CAPACITY, FAILED_OPENINGS)
            });
            return Ok(SealedOutcome::NotOpened(NotOpened::ExceedsCapacity));
        }
        let entry = &state.table[key_index];
        let ad = associated_data(
            &state.h0,
            &entry.key_id,
            &entry.context,
            u64::try_from(key_index).unwrap_or(u64::MAX),
            ordinal,
        );
        self.work.debit(
            Stage::SealedOpening,
            primitive_charge(
                OPENING_CHARGE.0,
                OPENING_CHARGE.1,
                envelope.stored_payload.len(),
            ),
        )?;
        let keys = SealKeys::derive(&segment_key);
        match keys.open(&ad, &sv, envelope.stored_payload) {
            Ok(padded) => Ok(self.inner(state, frame.position, &padded, ordinal)),
            Err(failure) => {
                *self.failed.entry(segment_key).or_default() += 1;
                let reason = match failure {
                    OpenFailure::Aead => AEAD,
                    OpenFailure::Commitment => COMMITMENT,
                };
                state
                    .findings
                    .push(SealedFinding::at_item(frame.position, SEAL_FAILED, reason));
                Ok(SealedOutcome::NotOpened(NotOpened::Damaged))
            }
        }
    }

    /// Judge the padded plaintext and make the inner frame (P8 6.5, 6.6 and 7.2 steps 8 to 10).
    fn inner(
        &mut self,
        state: &mut SegmentState,
        position: usize,
        padded: &[u8],
        ordinal: u64,
    ) -> SealedOutcome {
        let limits = InnerLimits {
            registry: state.registry,
            reader: state.reader,
            decoded_bytes_per_frame: self.decoded_bytes_per_frame,
            budget: self.payload_budget,
            ordinal,
        };
        let at_item = |code, reason| SealedFinding::at_item(position, code, reason);
        match judge(padded, limits) {
            Ok(frame) => {
                if let Some(reason) = frame.unfolded {
                    state.findings.push(at_item(MALFORMED_VALUE, reason));
                }
                SealedOutcome::Opened(frame)
            }
            Err(InnerStop::Malformed(reason)) => {
                state.findings.push(at_item(MALFORMED_VALUE, reason));
                SealedOutcome::NotOpened(NotOpened::Malformed)
            }
            Err(InnerStop::CodecConstraint) => {
                state
                    .findings
                    .push(at_item(MALFORMED_VALUE, CODEC_CONSTRAINT));
                SealedOutcome::NotOpened(NotOpened::MalformedPayload)
            }
            Err(InnerStop::Damaged(reason)) => {
                state.findings.push(at_item(DAMAGED_FRAME, reason));
                SealedOutcome::NotOpened(NotOpened::Damaged)
            }
            Err(InnerStop::Capacity { reason, count }) => {
                state.findings.push(SealedFinding {
                    count: Some(count),
                    ..at_item(EXCEEDS_CAPACITY, reason)
                });
                SealedOutcome::NotOpened(NotOpened::PayloadCapacity)
            }
            Err(InnerStop::DeepPayload(unread)) => {
                state.unread = Some(unread);
                state.findings.push(SealedFinding {
                    count: Some(NESTING_REFUSED_DEPTH),
                    ..at_item(EXCEEDS_CAPACITY, NESTING_DEPTH)
                });
                SealedOutcome::NotOpened(NotOpened::PayloadCapacity)
            }
            Err(InnerStop::UnknownCodec(codec)) => {
                SealedOutcome::NotOpened(NotOpened::UnknownCodec(codec))
            }
            Err(InnerStop::UnknownValue(unread)) => {
                state.unread = Some(unread);
                SealedOutcome::NotOpened(NotOpened::UnknownInner)
            }
        }
    }
}

/// The clear content of a sealed frame (P8-19 to P8-22), judged in the order of their numbers: its
/// `key_index` and `sv`, or the reason of the first violation.
fn clear_content(
    envelope: &Frame<'_>,
    table: usize,
    ordinal: u64,
) -> Result<(usize, [u8; 32]), u64> {
    let fields = whole_array(envelope.content, sealed_content)?;
    let [key_index, claimed, sv] = fields.as_slice() else {
        return Err(WRONG_LENGTH);
    };
    let (Some(key_index), Some(claimed)) = (uint(key_index), uint(claimed)) else {
        return Err(WRONG_TYPE);
    };
    let sv = bytes32(sv)?;
    if !matches!(envelope.storage, Storage::Plain) {
        return Err(FORBIDDEN_COMBINATION);
    }
    let key_index = usize::try_from(key_index)
        .ok()
        .filter(|index| *index < table)
        .ok_or(OUT_OF_RANGE)?;
    if claimed != ordinal {
        return Err(SEALED_ORDINAL);
    }
    if !(MIN_CIPHERTEXT..=MAX_CIPHERTEXT).contains(&envelope.stored_payload.len()) {
        return Err(OUT_OF_RANGE);
    }
    Ok((key_index, sv))
}

/// Apply the `keys` frames of `segment` and open its sealed frames, in ascending position (P8
/// 4.3 and 7.2). Each frame's outcome is stored in [`WireFrame::sealed`], and the findings of the
/// opening, of the packs and of the member indexes in [`WireSegment::sealed_findings`].
///
/// A segment whose opener has no identifier, a segment of registry version `1` and a reader of
/// registry version `1` open no frame: to that reader a sealed frame is a frame of an unknown type.
///
/// # Errors
///
/// Returns the [`ReadStopped`] of the first debit that fails or of an observed signal.
pub(in crate::v2) fn open_segment(
    opening: &mut Opening<'_, '_>,
    segment: &mut WireSegment<'_>,
) -> Result<(), ReadStopped> {
    let reader = opening.payload_budget.reader_version();
    let Some(mut open) = SegmentOpening::begin(segment, reader) else {
        return Ok(());
    };
    for at in 0..segment.frames.len() {
        open.frame(opening, segment, at)?;
    }
    open.finish(segment);
    Ok(())
}

/// The opening of one segment, frame by frame in ascending position (P8 7.2).
pub(in crate::v2) struct SegmentOpening {
    state: SegmentState,
    sealed_indexes: Vec<u64>,
    ordinal: u64,
    /// Where the fold of the segment stops, over the frames decided before this point (P7 `R11`).
    stop: FoldStop,
}

impl SegmentOpening {
    /// Begin the opening of `segment`, or `None` when it has no opener identifier or a registry
    /// below the sealing registry, or when the registry `reader` of the read is below it. A segment
    /// that a resync recovers opens under its resync opener as under a header (P7 3.8).
    pub(in crate::v2) fn begin(segment: &WireSegment<'_>, reader: u64) -> Option<Self> {
        let (registry, Some(h0)) = segment.opener.state() else {
            return None;
        };
        if registry < SEALING_REGISTRY || reader < SEALING_REGISTRY {
            return None;
        }
        Some(Self {
            state: SegmentState {
                h0,
                table: Vec::new(),
                resolved: HashMap::new(),
                under: frames_under(&segment.frames),
                findings: Vec::new(),
                registry,
                reader,
                newer: registry > reader,
                unread: None,
            },
            sealed_indexes: Vec::new(),
            ordinal: 0,
            stop: FoldStop::new(registry > reader),
        })
    }

    /// Decide the frame at `at`. The frames of a segment are decided in ascending position. A frame
    /// after the one that stops the fold is not judged, applied or opened (P7 `R11`).
    pub(in crate::v2) fn frame(
        &mut self,
        opening: &mut Opening<'_, '_>,
        segment: &mut WireSegment<'_>,
        at: usize,
    ) -> Result<(), ReadStopped> {
        let frame = &segment.frames[at];
        let this_ordinal = self.ordinal;
        if !frame.transparent && frame.link.effective_identifier.is_some() {
            self.ordinal += 1;
        }
        let outcome = match frame.frame_type {
            _ if self.stop.stopped() => None,
            Some(KEYS) => {
                let following = segment.frames[at + 1..]
                    .iter()
                    .find(|next| !next.transparent);
                keys_outcome(&mut self.state, frame, &self.sealed_indexes, following)
            }
            Some(SEALED) => {
                self.sealed_indexes.extend(sealed_key_index(frame));
                if frame.transparent || frame.link.state == LinkState::Broken {
                    None
                } else {
                    Some(opening.open(&mut self.state, frame, this_ordinal)?)
                }
            }
            _ => None,
        };
        segment.frames[at].sealed = outcome;
        segment.frames[at].unread = self.state.unread.take();
        self.stop.observe(&segment.frames[at]);
        Ok(())
    }

    /// Judge the units of the segment once its frames are decided and record its findings.
    pub(in crate::v2) fn finish(mut self, segment: &mut WireSegment<'_>) {
        judge_units(&mut self.state, segment);
        segment.sealed_findings = self.state.findings;
    }
}

/// Judge the packs and the member indexes of the segment once its sealed frames are opened (P4-24,
/// P4-41, P8-62, P8-44 and P8-45). A `chunk` member of a sealed pack is referenced when a clear
/// frame, a sealed `blob` member or an entry of a sealed `recipe` or `value` member of the segment
/// names its digest. Only the units of a folded frame are judged (P7 `R14`).
fn judge_units(state: &mut SegmentState, segment: &mut WireSegment<'_>) {
    let folded = before_stop(&segment.frames, state.newer);
    let mut referenced = named_units(folded, state.newer);
    referenced.extend(
        folded
            .iter()
            .filter_map(|frame| match &frame.sealed {
                Some(SealedOutcome::Opened(InnerFrame {
                    detail: InnerDetail::Pack(pack),
                    unfolded: None,
                    ..
                })) => Some(pack),
                _ => None,
            })
            .flat_map(|pack| pack.units.iter().filter(|unit| unit.blob))
            .map(|unit| unit.digest),
    );
    // The digests that the entries of the sealed recipes and values name are referenced (P4-41).
    referenced.extend(
        folded
            .iter()
            .filter_map(|frame| match &frame.sealed {
                Some(SealedOutcome::Opened(InnerFrame {
                    detail: InnerDetail::Pack(pack),
                    unfolded: None,
                    ..
                })) => Some(pack),
                _ => None,
            })
            .flat_map(|pack| pack.named.iter().copied()),
    );
    for frame in folded {
        let Some(SealedOutcome::Opened(InnerFrame {
            detail: InnerDetail::Pack(pack),
            unfolded: None,
            ..
        })) = &frame.sealed
        else {
            continue;
        };
        for _ in pack.units.iter().filter(|unit| unit.damaged) {
            state.findings.push(
                SealedFinding::at_item(frame.position, DAMAGED_FRAME, PAYLOAD_DIGEST).at_step(14),
            );
        }
        for _ in pack
            .units
            .iter()
            .filter(|unit| !unit.blob && !referenced.contains(&unit.digest))
        {
            state
                .findings
                .push(SealedFinding::at_position(frame.position, UNREFERENCED_UNIT).at_step(14));
        }
    }
    let judgement = members::judge(&segment.frames);
    for frame in &mut segment.frames {
        if !judgement.broken.contains(&frame.position) {
            continue;
        }
        if let Some(SealedOutcome::Opened(inner)) = &mut frame.sealed {
            inner.unfolded = Some(UNORDERED_OR_REPEATED);
            state.findings.push(SealedFinding::at_item(
                frame.position,
                MALFORMED_VALUE,
                UNORDERED_OR_REPEATED,
            ));
        }
    }
    state
        .findings
        .extend(judgement.claims.iter().map(|position| {
            SealedFinding::with_reason(*position, INDEX_CLAIM_FAILED, SEALED_MEMBERS).at_step(19)
        }));
}

/// The outcome of one `keys` frame; an applied frame adds its entry to the table.
fn keys_outcome(
    state: &mut SegmentState,
    frame: &WireFrame<'_>,
    sealed_indexes: &[u64],
    following: Option<&WireFrame<'_>>,
) -> Option<SealedOutcome> {
    match judge_keys(frame, state.newer, &state.table, sealed_indexes, following) {
        Verdict::Unjudged => None,
        Verdict::Refused(reason) => {
            state.findings.push(SealedFinding::at_item(
                frame.position,
                MALFORMED_VALUE,
                reason,
            ));
            Some(SealedOutcome::KeysRefused)
        }
        Verdict::Applied { entry, reasons } => {
            state.table.push(entry);
            state.findings.extend(
                reasons
                    .iter()
                    .map(|reason| SealedFinding::at_item(frame.position, MALFORMED_VALUE, *reason)),
            );
            Some(SealedOutcome::KeysApplied {
                recipient_findings: !reasons.is_empty(),
            })
        }
    }
}
