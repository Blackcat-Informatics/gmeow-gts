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
//! [`WireSegment::sealed_findings`]. A feature of a sealed read that the result encoder does not
//! decide yet is recorded in [`WireSegment::sealing_gap`], so that no result is encoded for it.

use std::collections::HashMap;

use ciborium::value::Value;

use super::{
    code::{
        malformed_code, SealedFinding, AEAD, CODEC_CONSTRAINT, CODEC_SUBJECT, COMMITMENT,
        DAMAGED_FRAME, EXCEEDS_CAPACITY, FAILED_OPENINGS, FORBIDDEN_COMBINATION,
        INCONSISTENT_COUNTS, INDEX_CLAIM_FAILED, KEY_CONFLICT, MALFORMED_VALUE, NESTING_DEPTH,
        OUT_OF_RANGE, PAYLOAD_DIGEST, SEALED_MEMBERS, SEALED_ORDINAL, SEAL_FAILED,
        SEGMENT_KEY_NOT_HELD, UNKNOWN_CODEC, UNKNOWN_ENUMERATION_VALUE, UNORDERED_OR_REPEATED,
        UNREFERENCED_UNIT, UNWRAP_FAILED, WRONG_LENGTH, WRONG_TYPE,
    },
    crypto::{associated_data, OpenFailure, SealKeys, AES256_GCM_SIV},
    depth::Versions,
    hpke::{unwrap, wrap_info, HPKE_BASE_XWING, WRAPPED_LENGTH},
    inner::{first_item, judge, uint, InnerDetail, InnerFrame, InnerLimits, InnerStop},
    input::ValidatedSealing,
    members,
    xwing::CIPHERTEXT_LENGTH,
};
use crate::v2::{
    attachments::named_units,
    budget::{primitive_charge, ReadStopped, Stage, WorkBudget},
    frame::{Frame, Storage},
    framing::NESTING_REFUSED_DEPTH,
    payload::{PayloadBudget, PayloadState},
    rdf::reserved_ids,
    reader::{LinkState, WireFrame, WireSegment},
    Decoder, HeaderError,
};

/// The frame type code of a `terms` frame.
const FRAME_TERMS: u64 = 1;

/// The step of reading that judges the flags of a frame type (P7 3.2, `R4`).
const ITEMS_STEP: u8 = 4;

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
    /// The inner payload is above the capacity of the reader, or an inner root nests deeper than
    /// the bound (`exceeds_capacity`, payload state `unchecked`).
    PayloadCapacity,
    /// The codec of the inner payload is not one that this reader holds (`unknown_codec`, payload
    /// state `unchecked`).
    UnknownCodec,
    /// The inner type is one that only a later registry version holds (`unsupported_critical`);
    /// the fold of the segment stops at the frame.
    UnsupportedCritical,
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
            Self::UnknownCodec => "a sealed frame that is opaque with unknown_codec",
            Self::UnsupportedCritical => "a sealed frame that is opaque with unsupported_critical",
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

/// The elements of a deterministic array that fills `bytes` whole, or the reason that P1 gives.
fn whole_array(bytes: &[u8]) -> Result<Vec<Value>, u64> {
    match first_item(bytes)? {
        (Value::Array(items), length) if length == bytes.len() => Ok(items),
        (Value::Array(_), _) => Err(WRONG_LENGTH),
        _ => Err(WRONG_TYPE),
    }
}

/// A `bytes32` field, or the reason that P1 gives.
fn bytes32(value: &Value) -> Result<[u8; 32], u64> {
    match value {
        Value::Bytes(bytes) => bytes.as_slice().try_into().map_err(|_cause| WRONG_LENGTH),
        _ => Err(WRONG_TYPE),
    }
}

/// The `key_index` that a sealed frame's content gives, read from its envelope alone (P8 4.3 and
/// P8-61): the first field of the content record, whatever the fields after it hold. `None` for a
/// frame of another type and for a content without an unsigned integer in that place.
pub(super) fn sealed_key_index(frame: &WireFrame<'_>) -> Option<u64> {
    if frame.frame_type != Some(SEALED) {
        return None;
    }
    let content = frame
        .envelope
        .as_ref()
        .map_or(frame.malformed_content, |envelope| Some(envelope.content))?;
    let mut record = Decoder::new(content, 0);
    if record.head(4).ok()? == 0 {
        return None;
    }
    record.uint().ok()
}

/// One recipient entry as its fields (P8 4.2), before the rules of 9.3.
struct Row {
    suite: u64,
    recipient_key_id: [u8; 32],
    target: [u8; 32],
    encapsulation: Vec<u8>,
    wrapped: Vec<u8>,
}

/// The key entries and the recipient entries of the payload of a `keys` frame (P8 4.2), in the
/// order of its bytes. The grammar names every item and none as deep as the nesting bound, so it
/// fails on a deeper payload before the item that is too deep (P1 6.3a).
/// A cipher or a suite that the reader does not hold is no violation in a segment of a later
/// registry version (`newer`, P8-59).
fn keys_payload(payload: &[u8], newer: bool) -> Result<(Vec<KeyEntry>, Vec<Row>), HeaderError> {
    let mut walk = Decoder::new(payload, 0);
    walk.record(2)?;
    let mut keys = Vec::new();
    for _ in 0..walk.head(4)? {
        walk.record(3)?;
        keys.push(KeyEntry {
            key_id: *walk.fixed::<32>()?,
            cipher: walk.registry_code(AES256_GCM_SIV, newer)?,
            context: walk.byte_string(None)?.to_vec(),
            recipients: Vec::new(),
        });
    }
    let mut rows = Vec::new();
    for _ in 0..walk.head(4)? {
        walk.record(5)?;
        rows.push(Row {
            suite: walk.registry_code(HPKE_BASE_XWING, newer)?,
            recipient_key_id: *walk.fixed::<32>()?,
            target: *walk.fixed::<32>()?,
            encapsulation: walk.byte_string(None)?.to_vec(),
            wrapped: walk.byte_string(None)?.to_vec(),
        });
    }
    walk.end()?;
    Ok((keys, rows))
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
    let used = u64::try_from(target).is_ok_and(|index| sealed_indexes.contains(&index));
    (used || !ordered).then_some(UNORDERED_OR_REPEATED)
}

/// The recipient entries that the rules of P8 9.3 admit, in list order, and the reason of each
/// entry that they refuse, in list order.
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
        // No rule of 9.3 is judged on an entry of a suite of a later registry version (P8-59).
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

/// The next item after the first frame of `frames` that is not a transparent frame, or `None` when
/// there is none or when it is not a frame (P8-61). A gap in the positions is an item of another
/// kind, a damaged region included.
fn following_item<'f, 'a>(frames: &'f [WireFrame<'a>]) -> Option<&'f WireFrame<'a>> {
    frames
        .windows(2)
        .take_while(|pair| pair[0].position + 1 == pair[1].position)
        .map(|pair| &pair[1])
        .find(|next| !next.transparent)
}

/// Judge one `keys` frame in the order of P8-59 and then its recipient entries (P8 9.3).
fn judge_keys(
    frame: &WireFrame<'_>,
    table: &[KeyEntry],
    sealed_indexes: &[u64],
    following: Option<&WireFrame<'_>>,
    newer: bool,
) -> Verdict {
    let Ok(envelope) = &frame.envelope else {
        return Verdict::Unjudged;
    };
    if frame.link.state == LinkState::Broken {
        return Verdict::Unjudged;
    }
    if wrong_keys_flags(envelope) {
        return Verdict::Refused(FORBIDDEN_COMBINATION);
    }
    let PayloadState::Verified(decoded) = &frame.payload.state else {
        return Verdict::Unjudged;
    };
    match keys_verdict(envelope, decoded, table, sealed_indexes, following, newer) {
        Ok((entry, reasons)) => Verdict::Applied { entry, reasons },
        Err(reason) => Verdict::Refused(reason),
    }
}

/// The rules of `P8-59` after the payload is verified: the key entry that the frame applies and
/// the reasons of its refused recipient entries, or the reason of the one violation.
fn keys_verdict(
    envelope: &Frame<'_>,
    decoded: &[u8],
    table: &[KeyEntry],
    sealed_indexes: &[u64],
    following: Option<&WireFrame<'_>>,
    newer: bool,
) -> Result<(KeyEntry, Vec<u64>), u64> {
    if !matches!(envelope.storage, Storage::Plain) {
        return Err(FORBIDDEN_COMBINATION);
    }
    let counts = whole_array(envelope.content)?;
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
    let (keys, rows) =
        keys_payload(decoded, newer).map_err(|error| malformed_code(error.reason))?;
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
    /// The registry version that the opener of the segment states.
    registry: u64,
    table: Vec<KeyEntry>,
    resolved: HashMap<usize, Resolution>,
    /// The first sealed frame under each key index, and the number of sealed frames under it.
    under: HashMap<u64, (usize, u64)>,
    findings: Vec<SealedFinding>,
    gap: Option<&'static str>,
    /// The number of term ids that the `terms` frames decided so far reserve, which is the id
    /// base that the next one has to state (P3 2.1).
    next_id: u128,
}

impl SegmentState {
    /// Reserve the ids of the `terms` frame at `frame`, clear or opened, when its runs are well
    /// formed (P3 2.1).
    fn reserve(&mut self, frame: &WireFrame<'_>, outcome: Option<&SealedOutcome>) {
        let content = match (frame.frame_type, outcome) {
            (Some(FRAME_TERMS), _) => frame
                .envelope
                .as_ref()
                .map_or(frame.malformed_content, |envelope| Some(envelope.content)),
            (_, Some(SealedOutcome::Opened(inner))) if inner.frame_type == Some(FRAME_TERMS) => {
                Some(inner.content.as_slice())
            }
            _ => None,
        };
        if let Some(length) = content.and_then(|content| reserved_ids(content, self.next_id)) {
            self.next_id += length;
        }
    }
}

impl SegmentState {
    /// Record a feature that the result encoder does not decide yet; the first one is kept.
    fn gap(&mut self, feature: &'static str) {
        self.gap.get_or_insert(feature);
    }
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
            state.gap("a finding of a sealed frame whose payload does not verify");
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
        let versions = Versions {
            segment: state.registry,
            reader: self.payload_budget.reader_version(),
        };
        let limits = InnerLimits {
            versions,
            next_id: state.next_id,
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
                state
                    .findings
                    .push(at_item(DAMAGED_FRAME, reason).at_step(7));
                SealedOutcome::NotOpened(NotOpened::Damaged)
            }
            Err(InnerStop::Capacity { reason, count }) => {
                state.findings.push(SealedFinding {
                    count: Some(count),
                    ..at_item(EXCEEDS_CAPACITY, reason).at_step(7)
                });
                SealedOutcome::NotOpened(NotOpened::PayloadCapacity)
            }
            Err(InnerStop::UnsupportedCritical) => {
                SealedOutcome::NotOpened(NotOpened::UnsupportedCritical)
            }
            Err(InnerStop::NestingDepth) => {
                state.findings.push(SealedFinding {
                    count: Some(NESTING_REFUSED_DEPTH),
                    ..at_item(EXCEEDS_CAPACITY, NESTING_DEPTH).at_step(7)
                });
                SealedOutcome::NotOpened(NotOpened::PayloadCapacity)
            }
            Err(InnerStop::UnknownCodec(codec)) => {
                state.findings.push(SealedFinding {
                    subject: Some((CODEC_SUBJECT, codec)),
                    item: false,
                    ..at_item(UNKNOWN_ENUMERATION_VALUE, UNKNOWN_CODEC).at_step(7)
                });
                SealedOutcome::NotOpened(NotOpened::UnknownCodec)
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
    let fields = whole_array(envelope.content)?;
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
    /// Whether a critical frame of a type that the reader does not hold, clear or inner, stopped the
    /// fold. No key is admitted and no frame is opened after it (P7 `R11`).
    stopped: bool,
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
                registry,
                table: Vec::new(),
                resolved: HashMap::new(),
                under: frames_under(&segment.frames),
                findings: Vec::new(),
                gap: None,
                next_id: 0,
            },
            sealed_indexes: Vec::new(),
            ordinal: 0,
            stopped: false,
        })
    }

    /// Decide the frame at `at`. The frames of a segment are decided in ascending position.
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
            Some(KEYS) if self.stopped => {
                let refused = frame.link.state != LinkState::Broken
                    && frame.envelope.as_ref().is_ok_and(wrong_keys_flags);
                refused.then(|| refuse_keys(&mut self.state, frame, FORBIDDEN_COMBINATION))
            }
            Some(KEYS) => {
                let following = following_item(&segment.frames[at..]);
                keys_outcome(
                    &mut self.state,
                    frame,
                    &self.sealed_indexes,
                    following,
                    opening.payload_budget.reader_version(),
                )
            }
            Some(SEALED) => {
                self.sealed_indexes.extend(sealed_key_index(frame));
                if self.stopped || frame.transparent || frame.link.state == LinkState::Broken {
                    None
                } else {
                    Some(opening.open(&mut self.state, frame, this_ordinal)?)
                }
            }
            _ => None,
        };
        // An unknown inner type stops the fold as an unknown critical frame does (P8-33).
        segment.frames[at].unknown_type_stops_fold |= matches!(
            outcome,
            Some(SealedOutcome::NotOpened(NotOpened::UnsupportedCritical))
        );
        self.stopped |= segment.frames[at].unknown_type_stops_fold;
        self.state.reserve(&segment.frames[at], outcome.as_ref());
        segment.frames[at].sealed = outcome;
        Ok(())
    }

    /// Judge the units of the segment once its frames are decided and record its findings.
    pub(in crate::v2) fn finish(mut self, segment: &mut WireSegment<'_>) {
        judge_units(&mut self.state, segment);
        segment.sealed_findings = self.state.findings;
        segment.sealing_gap = self.state.gap;
    }
}

/// Judge the packs and the member indexes of the segment once its sealed frames are opened (P4-24,
/// P4-41, P8-62, P8-44 and P8-45). A `chunk` member of a sealed pack is referenced when a clear
/// frame, a sealed `blob` member or an entry of a sealed `recipe` or `value` member of the segment
/// names its digest.
fn judge_units(state: &mut SegmentState, segment: &mut WireSegment<'_>) {
    let mut referenced = named_units(&segment.frames);
    referenced.extend(
        segment
            .frames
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
        segment
            .frames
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
    for frame in &segment.frames {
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

/// Whether the flags of a `keys` frame are not those that its type fixes (P8-6).
pub(in crate::v2) fn wrong_keys_flags(envelope: &Frame<'_>) -> bool {
    envelope.transparent || envelope.critical
}

/// Refuse the `keys` frame `frame` for `reason` and record the finding.
fn refuse_keys(state: &mut SegmentState, frame: &WireFrame<'_>, reason: u64) -> SealedOutcome {
    let finding = SealedFinding::at_item(frame.position, MALFORMED_VALUE, reason);
    // The flags of the type are judged at the step ITEMS of reading (P7 3.2; P8-19).
    let flags = frame.envelope.as_ref().is_ok_and(wrong_keys_flags);
    state.findings.push(if flags {
        finding.at_step(ITEMS_STEP)
    } else {
        finding
    });
    SealedOutcome::KeysRefused
}

/// The outcome of one `keys` frame; an applied frame adds its entry to the table.
fn keys_outcome(
    state: &mut SegmentState,
    frame: &WireFrame<'_>,
    sealed_indexes: &[u64],
    following: Option<&WireFrame<'_>>,
    reader: u64,
) -> Option<SealedOutcome> {
    let newer = state.registry > reader;
    match judge_keys(frame, &state.table, sealed_indexes, following, newer) {
        Verdict::Unjudged => None,
        Verdict::Refused(reason) => Some(refuse_keys(state, frame, reason)),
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
