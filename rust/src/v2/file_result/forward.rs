// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Decisions made on an ordinary frame as its link becomes final (P7 3.7).

mod postings;
mod summary;

use std::collections::{BTreeMap, BTreeSet, HashSet};

use super::{
    count, fold_state, framing, index, inner_view, positioned_finding,
    units::{self, Rebuilt, Units, Values, UNITS_STEP},
    FoldState, Place, ReadAccess, ResultError, SealedFinding, WireFrame, WireItem, WireSegment,
    Writer, BINDINGS, CERTIFICATION, CHAIN_BREAK, COMMIT, HEALED_LINK, INDEX, KEYS,
    MALFORMED_VALUE, OPAQUE_CHAIN_BREAK, OPAQUE_DAMAGED, OPAQUE_MALFORMED,
    OPAQUE_UNKNOWN_FRAME_TYPE, OPAQUE_UNSUPPORTED_CRITICAL, PARITY, SEALED, SNAPSHOT,
    STRUCTURAL_INDEX, SUPPRESS,
};
use crate::v2::{
    attachments::{
        decode_attachment, decode_external, decode_pack, unit_digest, Attachment, Reference, BLOB,
        CHUNK, EXTERNAL, PACK, RECIPE, VALUE,
    },
    certification,
    frame::{
        is_closing_index, last_frame_type, Storage, EXECUTABLE, SOURCE_INDEX, STATE_PAGE,
        STRING_INDEX, SUMMARY,
    },
    index::{fails_after_stop, terms_record, IndexOutcome},
    rdf::{decode_terms, reserved_ids, terms_content, LiteralShape, TermsFault, WireTerm},
    read_result,
    reader::{FlagFields, LinkState, PayloadDamage, PayloadRefusal, PayloadState},
    sealing::{malformed_code, SealedOutcome},
    signature::SignatureReason,
    source_index::SourceIndexClaim,
    sparse::{decode_bindings, decode_rows, decode_suppression, Dictionary, Entry, Leaf, Node},
    summary::SummaryClaims,
    typed_judge::{id_base_differs, later_value},
    HeaderError,
};

/// The codes of the findings `forward_reference` and `opaque_term` (P2, section 6.1).
const FORWARD_REFERENCE: u64 = 22;
/// The code of the finding `missing_dependency`, and its reason `state_unavailable` (P2).
const MISSING_DEPENDENCY: u64 = 19;
const STATE_UNAVAILABLE: u64 = 88;
const OPAQUE_TERM: u64 = 25;
/// The opaque reason `stopped` (P2).
const OPAQUE_STOPPED: u64 = 5;
/// The code of the finding `conflicting_declaration` (P2, section 6.1).
const CONFLICTING_DECLARATION: u64 = 45;
/// The code of the finding `seal_scope_violated` (P8 3.4).
const SEAL_SCOPE_VIOLATED: u64 = 53;

/// The frame that a `stored_reference` names, when it stands before `frame` (P1 3.1a).
fn reference_target<'s, 'a>(
    segment: &'s WireSegment<'a>,
    frame: &WireFrame<'a>,
) -> Option<&'s WireFrame<'a>> {
    let Storage::Reference { target } = frame.envelope.as_ref().ok()?.storage else {
        return None;
    };
    let at = *segment.ordinary.get(usize::try_from(target).ok()?)?;
    segment
        .frames
        .get(at)
        .filter(|target| target.position < frame.position)
}

/// The finding code of the link of `frame`: `healed_link` whatever the frame holds, and
/// `chain_break` for a broken link only without a `malformed_value` beside it (P1 5.2 step 4,
/// P1-62). A frame with a broken link can carry that of its envelope or the `codec_constraint` of
/// its payload check.
fn link_finding(frame: &WireFrame<'_>) -> Option<u64> {
    let malformed = frame.envelope.is_err()
        || matches!(
            frame.payload.state,
            PayloadState::Damaged(PayloadDamage::CodecConstraint)
        );
    match frame.link.state {
        LinkState::Linked => None,
        LinkState::Healed => Some(HEALED_LINK),
        LinkState::Broken => (!malformed).then_some(CHAIN_BREAK),
    }
}

/// Whether the payload of the index `frame` fails before its first item deeper than the nesting
/// bound. The check of the wire read records such a failure, and of the stops of the fold it knows
/// those of a clear frame. An inner value stops the fold only once its sealed frame is opened
/// (P8-33), so in a segment that holds such a frame (`place.sealed`) the payload of an index after the
/// stop is read again. The index itself is refused there whatever it claims (P8-28).
fn index_fails(
    segment: &WireSegment<'_>,
    frame: &WireFrame<'_>,
    place: Place<'_>,
    stopped: bool,
) -> bool {
    let recorded = segment.indexes.iter().any(|check| {
        check.position == frame.position
            && matches!(check.outcome, IndexOutcome::MalformedPayload(_))
    });
    recorded
        || stopped
            && place.sealed
            && matches!(segment.opener.state(), (registry, Some(opener))
                if fails_after_stop(frame, registry, place.registry, &opener))
}

#[derive(Default)]
pub(super) struct Context {
    /// The positions of the frames whose payload is refused for its depth in the end.
    depth_refused: BTreeSet<usize>,
    pub(super) stopped: bool,
    pub(super) integrity: u8,
    dictionary: Dictionary,
    hidden_before: u64,
    /// The position of the last valid commit of the segment under whole access: a frame below it
    /// is not subject to the rule after a broken link (P3-117).
    exempt_below: Option<usize>,
    opaque: HashSet<u64>,
    declarations: HashSet<Reference>,
    /// A row of the segment names an unreadable id, so the fold of the segment holds it.
    pub(super) held: bool,
    /// The number of rows that the fold accepts from the `quads` frames so far, for each predicate
    /// id (P5 4.1, `statistics`).
    pub(super) accepted: BTreeMap<u64, u64>,
    /// The registry version of the segment is newer than the reader's.
    pub(super) newer: bool,
    /// The type of the envelope that holds the frame under judgement, when it is the inner frame of
    /// a sealed frame.
    holder: Option<u64>,
    pub(super) totals: Totals,
    order: super::order::Order,
    /// The access of the read: `whole` rebuilds values and resolves the terms that name them
    /// against the whole file (P3 2.6).
    access: ReadAccess,
    /// The unit index of the segment and the pairs its own declarations provide (P4 6.1).
    units: Units,
    /// The ids of the terms that are readable in the fold of the file and unreadable in the own
    /// fold of the segment, whose value stands in another segment (P3 5.1, WHICH FOLD).
    own_opaque: HashSet<u64>,
    /// The position of the first item of the segment that puts its dictionary in doubt: an opaque
    /// item that is not a frame, or a damaged region (P3 2.8, THE DICTIONARY IN DOUBT).
    doubt: Option<usize>,
    /// The pairs of the current `terms` frame of a whole read that no declaration provides, each
    /// one `missing_dependency` with `value` (P3-92).
    missing_pairs: usize,
    /// The summaries of the segment: the ordinary position, the row frames that they cover and
    /// the digests of the terms that their claims test (P5 4.5).
    summaries: summary::Summaries,
    /// The registry version of the reader.
    pub(super) reader_registry: u64,
}

#[derive(Default)]
pub(super) struct Totals {
    pub(super) limit: u64,
    formed: u64,
    /// A `terms` frame of the read was refused by the total: every later one is (P3-102).
    refused: bool,
    /// A fold of the read holds a row, so the labelled set of the file has no content digest.
    pub(super) held: bool,
    missing: HashSet<Reference>,
    /// The values of the read: its total rebuilt length and the candidates of each pair.
    pub(super) values: Values,
    /// The commits of the read and the run of the current segment (P3 7.2).
    states: States,
    /// The rebuild states of the declarations of each blob in the folded frames of the read, by
    /// the digest of its name (P4 6.3).
    pub(super) blobs: BTreeMap<[u8; 32], BlobRebuild>,
    /// The rebuild state of the declarations of a blob at each frame of the read, by the segment
    /// ordinal and position of the frame and the digest of the name.
    pub(super) declared: BTreeMap<(usize, usize, [u8; 32]), BlobRebuild>,
    /// Where the bytes of each blob stand that a verified declaration in the folded frames of the
    /// read gives, by the digest of its name: the units of the first such declaration in file
    /// order, each as the ordinal of its segment and its location there (P4 6.2).
    pub(super) kept: BTreeMap<[u8; 32], Vec<(usize, units::Location)>>,
    /// The ordinal of the segment being read.
    ordinal: usize,
    /// The claims of the summaries of the read, in file order, with their verdicts (P5-23c).
    pub(super) claims: Vec<SummaryClaims>,
    /// The claims of the source indexes of the read, in file order, with their verdicts (P5-23h).
    pub(super) source_claims: Vec<SourceIndexClaim>,
}

/// Where a commit that names a state stands: its segment, its position there, and the first
/// segment of its run (P3 7.2).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct StatePlace {
    pub(super) segment: usize,
    pub(super) position: usize,
    pub(super) first: usize,
}

/// What the declarations of one blob in the folded frames of a read decide about its bytes (P4,
/// "Rebuilding a blob or a value"): whether one is verified, and whether one is refused by the
/// total rebuilt length of the read or not run.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct BlobRebuild {
    pub(super) verified: bool,
    pub(super) unchecked: bool,
}

/// The commits that name a state to the reader, and the run of the segment being read (P3 7.2).
#[derive(Default)]
struct States {
    /// The effective identifiers of the commit frames read so far.
    seen: HashSet<[u8; 32]>,
    /// The effective identifiers of the commits that name a state, each with the place of the
    /// first such commit in file order, to which a `state` referent resolves (P3 7.2).
    names: BTreeMap<[u8; 32], StatePlace>,
    /// The run of the current segment is defined.
    defined: bool,
    /// The first segment of the run of the current segment, when the run is defined.
    first: usize,
    /// Every ordinary frame of the run so far is linked or healed and folded or not content.
    clean: bool,
}

impl Totals {
    /// The total formed length that the read has admitted, in bytes (P3-102).
    pub(super) fn formed(&self) -> u64 {
        self.formed
    }

    /// Begin the run of the segment at `ordinal`: a segment without a lineage, or opened by a
    /// resync item, is its own run, a segment whose lineage is checked continues the run of the
    /// previous segment, and any other segment has no run (P3 7.2).
    pub(super) fn begin_run(&mut self, ordinal: usize, alone: bool, continues: bool) {
        self.ordinal = ordinal;
        if alone {
            self.states.defined = true;
            self.states.clean = true;
            self.states.first = ordinal;
        } else {
            self.states.defined = self.states.defined && continues;
        }
    }

    /// The place of the commit to which a `state` referent of `identifier` resolves: the first
    /// commit in file order of that effective identifier that names a state (P3 7.2).
    pub(super) fn state(&self, identifier: &[u8; 32]) -> Option<StatePlace> {
        self.states.names.get(identifier).copied()
    }

    /// End the run for a segment whose opener is not readable.
    pub(super) fn no_run(&mut self) {
        self.states.defined = false;
    }

    /// Take in the frame `frame` with its fold state `fold` after it is judged. A commit that is
    /// valid, whose own fold is `not_content`, whose run is defined, whose run holds no frame that
    /// is broken or not folded, and whose fold has no unreadable term beside a refused rebuild,
    /// names a state (P3 7.2).
    pub(super) fn run_frame(&mut self, frame: &WireFrame<'_>, fold: &FoldState, valid: bool) {
        if frame.transparent {
            return;
        }
        let clean = frame.link.state != LinkState::Broken
            && matches!(fold, FoldState::Folded | FoldState::NotContent);
        if let (Some(14), Some(identifier)) = (frame.frame_type, frame.link.effective_identifier) {
            self.states.seen.insert(identifier);
            if valid
                && clean
                && self.states.defined
                && self.states.clean
                && !(self.held && self.values.refused)
            {
                self.states.names.entry(identifier).or_insert(StatePlace {
                    segment: self.ordinal,
                    position: frame.position,
                    first: self.states.first,
                });
            }
        }
        self.states.clean &= clean;
    }
}

#[derive(Default)]
pub(super) struct Records {
    pub(super) findings: Vec<(u8, Vec<u8>)>,
    pub(super) rebuilds: Vec<(Option<u64>, Rebuilt)>,
    /// Some `value` declaration of the frame has the rebuild state `refused`.
    pub(super) value_refused: bool,
}

pub(super) fn subject(
    position: usize,
    code: u64,
    reason: Option<u64>,
    tag: u64,
    value: u64,
) -> Result<Vec<u8>, ResultError> {
    let mut writer = Writer::default();
    writer.array(7)?;
    writer.uint(code);
    writer.option_uint(reason);
    writer.present();
    writer.array(2)?;
    writer.uint(tag);
    writer.uint(value);
    writer.option_uint(Some(count(position)?));
    for _ in 0..3 {
        writer.absent();
    }
    Ok(writer.0)
}

pub(super) fn signature_reason(reason: SignatureReason) -> u64 {
    match reason {
        SignatureReason::UnknownSignatureAlgorithm => 53,
        SignatureReason::KeyNotHeld => 54,
        SignatureReason::KeyMismatch => 57,
        SignatureReason::ValueLength => 58,
        SignatureReason::NonCanonicalScalar => 59,
        SignatureReason::SmallOrderKey => 60,
        SignatureReason::SmallOrderNonce => 61,
        SignatureReason::EquationFailed => 62,
        SignatureReason::CompositeClassicalFailed => 63,
        SignatureReason::CompositePostQuantumFailed => 64,
    }
}

impl Records {
    /// The parity findings that stand at `frame`. The repair findings of step 9 stand only under
    /// whole access, which runs the repair steps (P5 section 7).
    pub(super) fn parity(
        &mut self,
        segment: &WireSegment<'_>,
        frame: &WireFrame<'_>,
        whole: bool,
    ) -> Result<(), ResultError> {
        for finding in &segment.parity_findings {
            let step = read_result::step(finding.code);
            if finding.position == Some(frame.position) && (whole || step != 9) {
                self.findings.push((step, framing::parity(finding)?));
            }
        }
        Ok(())
    }

    pub(super) fn item(
        &mut self,
        frame: &WireFrame<'_>,
        item: &WireItem,
        step: u8,
        code: u64,
        reason: Option<u64>,
        total: Option<u64>,
    ) -> Result<(), ResultError> {
        let finding = SealedFinding {
            item: true,
            reason,
            count: total,
            ..SealedFinding::at_position(frame.position, code)
        };
        self.findings
            .push((step, positioned_finding(&finding, item)?));
        Ok(())
    }

    /// The findings of the stored check and the payload check of `frame` (P1, the stored check and
    /// the payload check), and the opaque reason that its payload gives it: `malformed` for a
    /// payload outside the codec constraint, `damaged`, `unknown_codec` or `exceeds_capacity`.
    pub(super) fn payload(
        &mut self,
        frame: &WireFrame<'_>,
        item: &WireItem,
    ) -> Result<Option<u64>, ResultError> {
        if frame.payload.stored_matches == Some(false) {
            self.item(frame, item, 6, 14, None, None)?;
        }
        match frame.payload.state {
            PayloadState::Verified(_) => Ok(None),
            PayloadState::Damaged(PayloadDamage::MalformedFields) => Ok(Some(2)),
            PayloadState::Damaged(PayloadDamage::CodecConstraint) => {
                // A malformed envelope has given the item its one `malformed_value` (P1-9).
                if frame.envelope.is_ok() {
                    self.item(frame, item, 7, 7, Some(11), None)?;
                }
                Ok(Some(2))
            }
            PayloadState::Damaged(damage) => {
                let reason = match damage {
                    PayloadDamage::PayloadDigest => 12,
                    PayloadDamage::DecodedLength => 13,
                    PayloadDamage::ReferenceTarget => 103,
                    _ => 16,
                };
                self.item(frame, item, 7, 13, Some(reason), None)?;
                Ok(Some(1))
            }
            // The finding of the target of a reference identifies the refusal (P1-40c).
            PayloadState::Unchecked(PayloadRefusal::UnknownCodec) if frame.payload.from_target => {
                Ok(Some(8))
            }
            PayloadState::Unchecked(_) if frame.payload.from_target => Ok(Some(7)),
            PayloadState::Unchecked(PayloadRefusal::UnknownCodec) => {
                if let Some(codec) = frame.unknown_codec {
                    self.findings
                        .push((7, subject(frame.position, 5, Some(1), 1, codec)?));
                }
                Ok(Some(8))
            }
            PayloadState::Unchecked(_) | PayloadState::Deep { .. } => {
                // No typed failure stands before the item that is too deep (P1 6.3a).
                let refusal = match frame.payload.state {
                    PayloadState::Unchecked(refusal) => refusal,
                    _ => PayloadRefusal::TOO_DEEP,
                };
                let (reason, total) = match refusal {
                    PayloadRefusal::StoredSize(size) => (31, size),
                    PayloadRefusal::DecodedSize(size) => (30, size),
                    PayloadRefusal::TotalDecoded(size) => (86, size),
                    PayloadRefusal::NestingDepth(depth) => (100, depth),
                    PayloadRefusal::UnknownCodec => unreachable!("handled above"),
                };
                self.item(frame, item, 7, 20, Some(reason), Some(total))?;
                Ok(Some(7))
            }
        }
    }
}

impl Context {
    /// Set the access of the read for a segment whose last valid commit is at `last_valid`; only
    /// whole access ends the rule after a broken link at a valid commit (P3-117).
    pub(super) fn set_access(&mut self, access: ReadAccess, last_valid: Option<usize>) {
        self.access = access;
        self.exempt_below = last_valid.filter(|_| access == ReadAccess::Whole);
    }

    /// Put the dictionary of the segment in doubt from the item at `position` (P3-116).
    pub(super) fn set_doubt(&mut self, position: Option<usize>) {
        self.doubt = position;
    }

    /// Whether `frame` stands where the dictionary of its segment is in doubt.
    fn in_doubt(&self, frame: &WireFrame<'_>) -> bool {
        self.doubt.is_some_and(|at| frame.position > at)
    }

    /// Whether the id `id`, below the next id of the dictionary, names an unreadable term for a row
    /// of `frame` (P3 2.8): every such id does for a frame in doubt, an id that a `terms` frame
    /// before a broken frame reserves does after it, and so does an id whose term is unreadable.
    fn unreadable(&self, id: u64, frame: &WireFrame<'_>) -> bool {
        self.unreadable_at(id, frame.position, self.hidden_before)
    }

    /// Whether the id `id` is unreadable for a frame at `position` when the ids below
    /// `hidden_before` are hidden by an earlier broken link.
    fn unreadable_at(&self, id: u64, position: usize, hidden_before: u64) -> bool {
        self.hidden_at(id, position, hidden_before)
            || self.opaque.contains(&id)
            || self.dictionary.resolved_id(id).is_none()
    }

    /// Whether the doubt or an earlier broken link makes the id `id` unreadable for a frame at
    /// `position`, whatever its definition is (P3 2.8, item 7).
    fn hidden_at(&self, id: u64, position: usize, hidden_before: u64) -> bool {
        self.doubt.is_some_and(|at| position > at)
            || (id < hidden_before && self.exempt_below.is_none_or(|commit| position > commit))
    }

    /// The view of a frame whose decoded payload holds an item deeper than the nesting bound, or
    /// `None` when the frame is judged as read. The payload check has judged the typed failures
    /// that the frame alone decides. This settles its result with what only the fold of the
    /// segment knows: the running count of terms, the last summary interval and the end of the
    /// fold (P1 6.3a, "Shallow findings"). A value of a newer registry version is no failure
    /// (P1 2.7), so the refusal stands over it.
    pub(super) fn settle_depth<'a>(
        &mut self,
        segment: &WireSegment<'a>,
        frame: &WireFrame<'a>,
        place: Place<'_>,
    ) -> Option<WireFrame<'a>> {
        let reader = place.registry;
        let target = reference_target(segment, frame);
        let mut view = None;
        // P1-40c: a reference that finds its target has the refusal that the target has in the end.
        if let Some(target) = target {
            if self.depth_refused.contains(&target.position) {
                let mut inherited = frame.clone();
                if !inherited.payload.inherit_depth() {
                    return None;
                }
                self.refuse_depth(&inherited);
                return Some(inherited);
            }
            if let (PayloadState::Unchecked(PayloadRefusal::NestingDepth(_)), Ok(envelope)) =
                (&frame.payload.state, &frame.envelope)
            {
                let registry = segment.opener.state().0;
                let resolved = frame
                    .payload
                    .resolved(envelope, &target.payload, registry, reader);
                if let Some(payload) = resolved {
                    let mut own = frame.clone();
                    own.payload = payload;
                    if own.link.state == LinkState::Broken
                        && own.payload.holds_too_deep(own.frame_type, reader)
                    {
                        own.payload.refuse_depth();
                    }
                    view = Some(own);
                }
            }
        }
        let judged = view.as_ref().unwrap_or(frame);
        let refused = match &judged.payload.state {
            // The wire read refuses a frame whose content no rule of a part judges.
            PayloadState::Unchecked(PayloadRefusal::NestingDepth(_)) => true,
            PayloadState::Deep { .. } => {
                !index_fails(segment, judged, place, self.stopped)
                    && (self.stopped || !self.content_fails(judged))
            }
            // After the fold of the segment stopped, no rule of a part judges a frame, except those
            // of an index.
            PayloadState::Verified(_) => {
                self.stopped
                    && !matches!(judged.frame_type, Some(INDEX | STRUCTURAL_INDEX))
                    && judged.payload.holds_too_deep(judged.frame_type, reader)
            }
            _ => false,
        };
        if refused {
            let mut stands = view.unwrap_or_else(|| frame.clone());
            stands.payload.refuse_depth();
            self.refuse_depth(&stands);
            return Some(stands);
        }
        if let PayloadState::Deep { payload, .. } = &judged.payload.state {
            let payload = payload.clone();
            let mut verified = view.unwrap_or_else(|| frame.clone());
            verified.payload.state = PayloadState::Verified(payload);
            return Some(verified);
        }
        view
    }

    /// Whether the payload of the frame at `position` is refused for its depth in the end.
    pub(super) fn refused_for_depth(&self, position: usize) -> bool {
        self.depth_refused.contains(&position)
    }

    /// Record that the payload of `frame` is refused for its depth.
    fn refuse_depth(&mut self, frame: &WireFrame<'_>) {
        self.depth_refused.insert(frame.position);
        if !frame.transparent {
            self.integrity = self.integrity.max(2);
        }
    }

    /// Whether the content record of a deep frame fails a rule that only the fold can judge: the
    /// id base of a `terms` frame and the interval of a `summary`.
    fn content_fails(&self, frame: &WireFrame<'_>) -> bool {
        let Ok(envelope) = &frame.envelope else {
            return false;
        };
        match frame.frame_type {
            Some(1) => id_base_differs(envelope.content, u128::from(self.dictionary.next())),
            Some(SUMMARY) => self.summary_interval(envelope.content).is_err(),
            _ => false,
        }
    }

    /// A broken link hides the terms that precede the frame from the rows that follow it.
    pub(super) fn break_chain(&mut self, frame: &WireFrame<'_>) {
        if frame.link.state == LinkState::Broken && !frame.transparent {
            self.hidden_before = self.dictionary.next();
        }
    }

    /// The checks of a frame that precede its content, in both accesses: the envelope, the link, the
    /// stored check, the payload check and the grammar of the decoded payload (P7 3.2 and 3.3).
    /// Returns the fold state that they give the frame, or `None` for a frame whose content is
    /// judged. The ids of a `terms` frame that is not read stay reserved (P3 2.1).
    pub(super) fn admit(
        &mut self,
        segment: &WireSegment<'_>,
        frame: &WireFrame<'_>,
        item: &WireItem,
        place: Place<'_>,
        records: &mut Records,
    ) -> Result<Option<FoldState>, ResultError> {
        let fold = self.before_content(segment, frame, item, place, records)?;
        if fold.is_some() {
            self.reserve_unread(frame);
        }
        Ok(fold)
    }

    fn before_content(
        &mut self,
        segment: &WireSegment<'_>,
        frame: &WireFrame<'_>,
        item: &WireItem,
        place: Place<'_>,
        records: &mut Records,
    ) -> Result<Option<FoldState>, ResultError> {
        records.parity(segment, frame, place.access == ReadAccess::Whole)?;
        // The fold state of a judged parity frame is always `not_content`, damaged or not, and its
        // damage is the one finding `parity_damaged` (P7 1.3, FOLD; P5 6.6).
        if frame.frame_type == Some(PARITY) && frame.judgement.is_some() {
            return Ok(Some(FoldState::NotContent));
        }
        self.break_chain(frame);
        let malformed = frame.envelope.as_ref().err();
        if let Some(error) = malformed {
            let reason = Some(malformed_code(error.reason));
            records.item(frame, item, 4, MALFORMED_VALUE, reason, None)?;
        }
        if let Some(code) = link_finding(frame) {
            records.item(frame, item, 5, code, None, None)?;
        }
        let payload = records.payload(frame, item)?;
        let forbidden = place.sealed && is_closing_index(frame.frame_type, place.registry);
        if forbidden {
            self.integrity = 3;
            // An item has at most one `malformed_value`: one of its envelope or of its codec
            // constraint stands before this one (P1-9).
            if malformed.is_none() && payload != Some(OPAQUE_MALFORMED) {
                records.item(frame, item, 11, MALFORMED_VALUE, Some(10), None)?;
            }
        }
        let stopped = self.stopped;
        // A type that the reader does not hold is judged at element 1, whatever else of the
        // envelope is malformed, when both flags are well typed (P1 3.3, P2-58 and P2-59).
        let unknown = frame.frame_type.filter(|&kind| {
            kind > last_frame_type(place.registry)
                && (malformed.is_none() || (self.newer && frame.flags == FlagFields::Typed))
        });
        if let Some(kind) = unknown {
            let (code, reason) = if frame.unknown_type_stops_fold {
                self.stopped = true;
                (6, None)
            } else {
                (5, Some(2))
            };
            records
                .findings
                .push((4, subject(frame.position, code, reason, 2, kind)?));
        }
        // P2-29 gives the precedence of applicable reasons, independently of
        // the findings reported for the stored and decoded bytes.
        let reason = if forbidden || malformed.is_some() || payload == Some(OPAQUE_MALFORMED) {
            OPAQUE_MALFORMED
        } else if !frame.transparent && frame.link.state == LinkState::Broken {
            OPAQUE_CHAIN_BREAK
        } else if stopped {
            // An index after the stop whose payload has verified is checked like any other: its
            // claims give their findings, a payload outside its type is `malformed`, and its fold
            // state is otherwise `opaque` with `stopped` (P5 4.3).
            if let (Some(INDEX | STRUCTURAL_INDEX), None, None) =
                (frame.frame_type, unknown, payload)
            {
                let fold = index::judge(segment, frame, item, place, &mut records.findings, self)?;
                if fold == FoldState::Opaque(OPAQUE_MALFORMED) {
                    return Ok(Some(fold));
                }
            }
            OPAQUE_STOPPED
        } else if payload == Some(OPAQUE_DAMAGED) {
            OPAQUE_DAMAGED
        } else if frame.unknown_type_stops_fold {
            OPAQUE_UNSUPPORTED_CRITICAL
        } else if let Some(reason) = payload {
            reason
        } else if unknown.is_some() {
            OPAQUE_UNKNOWN_FRAME_TYPE
        } else if frame.link.state == LinkState::Broken && frame.frame_type != Some(PARITY) {
            // The content of a frame whose link is broken is not interpreted (P1 5.2), and a
            // transparent frame is outside the chain that its link would break.
            return Ok(Some(FoldState::NotContent));
        } else {
            return frame
                .payload
                .typed_failure
                .map(|error| self.refuse(self.first_failure(frame, error), frame, item, records))
                .transpose();
        };
        Ok(Some(FoldState::Opaque(reason)))
    }

    pub(super) fn judge(
        &mut self,
        segment: &WireSegment<'_>,
        frame: &WireFrame<'_>,
        item: &WireItem,
        place: Place<'_>,
        records: &mut Records,
    ) -> Result<FoldState, ResultError> {
        if let Some(fold) = self.admit(segment, frame, item, place, records)? {
            return Ok(fold);
        }
        match frame.frame_type {
            Some(INDEX | STRUCTURAL_INDEX) => {
                index::judge(segment, frame, item, place, &mut records.findings, self)
            }
            Some(COMMIT | KEYS) => fold_state(frame),
            Some(SEALED) => self.sealed(segment, frame, item, place, records),
            Some(
                SNAPSHOT | CERTIFICATION | SUMMARY | STATE_PAGE | EXECUTABLE | SOURCE_INDEX
                | STRING_INDEX,
            ) => self.carrier(segment, frame, item, records),
            Some(kind @ (CHUNK..=VALUE | PACK)) => self.attachment(kind, frame, item, records),
            Some(kind @ 1..=5) => self.graph(kind, frame, item, records),
            Some(kind @ (BINDINGS | SUPPRESS | EXTERNAL)) => {
                self.record_content(kind, frame, item, records)
            }
            // Only a parity frame with a geometry of a later version has no judgement (P5 6.6).
            Some(PARITY) => Self::later_parity(frame, records),
            _ => Err(ResultError::Unsupported(
                "a frame whose content is undecided",
            )),
        }
    }

    /// The first failure of a frame whose decoded payload has the typed failure `error`: one of the
    /// content record of a `terms` frame (P3 1.4) or of the interval of a `summary` (P5-23a), which
    /// only the fold can judge, stands before it.
    fn first_failure(&self, frame: &WireFrame<'_>, error: HeaderError) -> HeaderError {
        match (frame.frame_type, &frame.envelope) {
            (Some(1), Ok(envelope)) => {
                terms_content(envelope.content, u128::from(self.dictionary.next()))
                    .err()
                    .unwrap_or(error)
            }
            (Some(SUMMARY), Ok(envelope)) => self
                .summary_interval(envelope.content)
                .err()
                .unwrap_or(error),
            _ => error,
        }
    }

    /// The judgement of a `sealed` frame whose link and payload checks passed. The inner frame of an
    /// opened one is judged as a clear frame of its type at this position (P8 6.7), and an inner
    /// value that the reader does not know stops the fold of the segment (P8-33).
    pub(super) fn sealed(
        &mut self,
        segment: &WireSegment<'_>,
        frame: &WireFrame<'_>,
        item: &WireItem,
        place: Place<'_>,
        records: &mut Records,
    ) -> Result<FoldState, ResultError> {
        let fold = fold_state(frame)?;
        self.stopped |= fold == FoldState::Opaque(OPAQUE_UNSUPPORTED_CRITICAL);
        let Some(view) = inner_view(frame).filter(|_| fold == FoldState::Folded) else {
            self.reserve_unread(frame);
            if let Some(kind) = frame.unread.as_ref().and_then(|unread| unread.frame_type) {
                self.order.skip(kind);
            }
            self.order
                .reserve_to(self.dictionary.next(), terms_record(frame));
            return Ok(fold);
        };
        self.holder = frame.frame_type;
        let fold = if let Some(error) = view.payload.typed_failure {
            let fold = self.refuse(self.first_failure(&view, error), &view, item, records)?;
            self.reserve_unread(&view);
            fold
        } else {
            self.inner(segment, (frame, &view), item, place, records)?
        };
        self.check_order(&view, item, &fold, records)?;
        self.holder = None;
        Ok(fold)
    }

    /// The judgement of the inner frame `view` of the opened sealed frame `frame` whose payload has
    /// no typed failure. A forward read rebuilds nothing and forms no fold of the file (P7 3.7).
    fn inner(
        &mut self,
        segment: &WireSegment<'_>,
        (frame, view): (&WireFrame<'_>, &WireFrame<'_>),
        item: &WireItem,
        place: Place<'_>,
        records: &mut Records,
    ) -> Result<FoldState, ResultError> {
        let whole = place.access == ReadAccess::Whole;
        let fold = match view.frame_type {
            Some(kind @ 1..=5) => self.graph(kind, view, item, records)?,
            Some(kind @ (BINDINGS | SUPPRESS)) if whole => {
                self.records(kind, view, item, place, records)?
            }
            Some(kind @ (BINDINGS | SUPPRESS | EXTERNAL)) => {
                self.record_content(kind, view, item, records)?
            }
            Some(PACK) if whole => {
                self.sealed_pack(segment, frame, item, records)?;
                FoldState::Folded
            }
            Some(PACK) => self.attachment(PACK, view, item, records)?,
            _ => FoldState::Folded,
        };
        if whole && fold == FoldState::Folded && matches!(view.frame_type, Some(EXTERNAL | PACK)) {
            Self::conflicts(view, item, place, records)?;
        }
        Ok(fold)
    }

    /// A parity frame that the later-version case handles is a frame of unknown type once its
    /// payload has verified: `opaque` with `unknown_frame_type`, and the fold goes on (P1, THE
    /// EXCEPTION OF PARITY FRAMES, clause (ii); P7 3.3 `R11`).
    pub(super) fn later_parity(
        frame: &WireFrame<'_>,
        records: &mut Records,
    ) -> Result<FoldState, ResultError> {
        records
            .findings
            .push((11, subject(frame.position, 5, Some(2), 2, PARITY)?));
        Ok(FoldState::Opaque(OPAQUE_UNKNOWN_FRAME_TYPE))
    }

    /// The grammar of a `bindings`, `suppress` or `external` frame whose payload has verified (P3
    /// 7.1 and 9.1, P4 3): a frame that fails it is not folded, and any other is.
    pub(super) fn record_content(
        &mut self,
        kind: u64,
        frame: &WireFrame<'_>,
        item: &WireItem,
        records: &mut Records,
    ) -> Result<FoldState, ResultError> {
        let (Ok(envelope), PayloadState::Verified(bytes)) = (&frame.envelope, &frame.payload.state)
        else {
            return Err(ResultError::Unsupported(
                "a record frame without verified bytes",
            ));
        };
        let entries: Result<Vec<Vec<Leaf>>, HeaderError> = match kind {
            BINDINGS => decode_bindings(envelope.content, bytes)
                .map(|found| found.into_iter().map(|(leaf, _)| vec![leaf]).collect()),
            SUPPRESS => decode_suppression(envelope.content, bytes).map(|found| {
                let leaves = |entry: Entry| entry.leaves.into_iter().chain(entry.graph).collect();
                found.into_iter().map(leaves).collect()
            }),
            _ => decode_external(envelope.content).map(|_| Vec::new()),
        };
        let entries = match entries {
            Ok(entries) => entries,
            Err(error) => return self.refuse(error, frame, item, records),
        };
        // The fold of the file gives these findings to a whole read.
        if self.access == ReadAccess::Forward {
            let codes: BTreeSet<u64> = entries
                .iter()
                .filter_map(|leaves| self.entry_problem(leaves, frame))
                .collect();
            for code in codes {
                let finding = SealedFinding::at_position(frame.position, code);
                records
                    .findings
                    .push((16, positioned_finding(&finding, item)?));
            }
        }
        Ok(FoldState::Folded)
    }

    /// The finding of a binding or a suppression entry of `frame` with the leaves `leaves`, by the
    /// dictionary at the frame: `forward_reference` when an id is not defined there, else
    /// `opaque_term` when an id names an unreadable term or a leaf breaks a position rule (P3 6.3,
    /// 7.1 and P3-47).
    fn entry_problem(&self, leaves: &[Leaf], frame: &WireFrame<'_>) -> Option<u64> {
        let next = self.dictionary.next();
        let ids = || {
            leaves.iter().flatten().filter_map(|node| match node {
                Node::Term(id) => Some(*id),
                _ => None,
            })
        };
        if ids().any(|id| id >= next) {
            Some(FORWARD_REFERENCE)
        } else if ids().any(|id| self.unreadable(id, frame))
            || leaves.iter().any(|leaf| self.misplaced(leaf))
        {
            Some(OPAQUE_TERM)
        } else {
            None
        }
    }

    /// Whether a triple of the leaf `leaf`, in preorder, has a subject or a predicate that the
    /// position rules refuse (P3 6.3, POSITIONS IN A LEAF).
    fn misplaced(&self, leaf: &[Node]) -> bool {
        let mut parts: Vec<&Node> = Vec::with_capacity(leaf.len());
        for node in leaf.iter().rev() {
            if matches!(node, Node::Triple) {
                let (subject, predicate, _object) = (parts.pop(), parts.pop(), parts.pop());
                let subject = match subject {
                    Some(Node::Blank { .. }) => true,
                    Some(Node::Term(id)) => !self.dictionary.invalid_position(*id, &[1, 3]),
                    _ => false,
                };
                let predicate = matches!(predicate, Some(Node::Term(id))
                    if !self.dictionary.invalid_position(*id, &[1]));
                if !subject || !predicate {
                    return true;
                }
            }
            parts.push(node);
        }
        false
    }

    /// The check of a declared `canonical` order of a `terms` or row frame (P3 2.9 and 3.4).
    pub(super) fn check_order(
        &mut self,
        frame: &WireFrame<'_>,
        item: &WireItem,
        fold: &FoldState,
        records: &mut Records,
    ) -> Result<(), ResultError> {
        self.order.frame(frame, item, fold, &mut records.findings)?;
        self.order
            .reserve_to(self.dictionary.next(), terms_record(frame));
        Ok(())
    }

    /// A value of a content record or decoded payload that a segment of a newer registry version
    /// may register makes the frame a frame of unknown type with the `critical` flag it carries
    /// (P1 3.3, the row for any other enumeration; P1-44): a critical one gives
    /// `unsupported_critical` with subject `[2, frame_type]`, is `opaque` with
    /// `unsupported_critical` and stops the fold of the segment; any other gives
    /// `unknown_enumeration_value` with `unknown_frame_type` and is `opaque` with
    /// `unknown_frame_type`. The value is judged at R11, after the link and payload checks, and
    /// only for a frame whose link state is `linked` or `healed`. Returns `None` for any other
    /// failure, which stays `malformed_value` ([`later_value`]).
    fn unregistered(
        &mut self,
        error: HeaderError,
        frame: &WireFrame<'_>,
        records: &mut Records,
    ) -> Result<Option<FoldState>, ResultError> {
        let (true, Some(kind), Ok(envelope), PayloadState::Verified(payload)) = (
            self.newer,
            frame.frame_type,
            &frame.envelope,
            &frame.payload.state,
        ) else {
            return Ok(None);
        };
        if !later_value(kind, envelope.content, payload, error) {
            return Ok(None);
        }
        let (code, reason, fold) = if envelope.critical {
            self.stopped = true;
            (6, None, FoldState::Opaque(4))
        } else {
            (5, Some(2), FoldState::Opaque(3))
        };
        records.findings.push((
            11,
            subject(frame.position, code, reason, 2, self.holder.unwrap_or(kind))?,
        ));
        Ok(Some(fold))
    }

    /// Reserve the ids of a `terms` frame that is not decoded when its `runs` field is well formed
    /// (P3 2.1).
    pub(super) fn reserve(&mut self, content: &[u8]) {
        if let Some(length) = reserved_ids(content, u128::from(self.dictionary.next()), self.newer)
        {
            self.dictionary.reserve_ids(length);
        }
    }

    /// Reserve the ids of a `terms` frame that is not read, as every `terms` frame whose `runs`
    /// field is well formed does: from its content record, from the raw element when its envelope is
    /// malformed (P3 2.1 and P3-6), or from the inner record of a sealed one (P8 6.7).
    fn reserve_unread(&mut self, frame: &WireFrame<'_>) {
        if let Some(content) = terms_record(frame) {
            self.reserve(content);
        }
    }

    /// The judgement at `R11` of a `summary` (P5 4.5), a `state_page` or an `executable` (P12-4),
    /// by the checks of its own part, and of a `snapshot` (P10 4.1) or a `certification`
    /// (P11 1.1) whose payload has verified: a payload outside `E([role, body])`, or a certification that fails a generic
    /// carrier check, is `malformed_value` with the reason of its first failure and the frame is
    /// `opaque` with `malformed`; any other keeps the fold state `not_content`.
    pub(super) fn carrier(
        &mut self,
        segment: &WireSegment<'_>,
        frame: &WireFrame<'_>,
        item: &WireItem,
        records: &mut Records,
    ) -> Result<FoldState, ResultError> {
        match frame.frame_type {
            Some(SUMMARY) => return self.summary(segment, frame, item, records),
            Some(SOURCE_INDEX) => return self.source_index(segment, frame, item, records),
            Some(STRING_INDEX) => return self.string_index(segment, frame, item, records),
            Some(kind @ (STATE_PAGE | EXECUTABLE)) => {
                return self.operation(kind, frame, item, records)
            }
            _ => {}
        }
        if frame.frame_type != Some(CERTIFICATION) {
            return Ok(FoldState::NotContent);
        }
        let PayloadState::Verified(payload) = &frame.payload.state else {
            return Err(ResultError::Unsupported(
                "a certification whose payload has not verified",
            ));
        };
        match certification::carrier_failure(segment, frame, payload) {
            None => Ok(FoldState::NotContent),
            Some(reason) => self.refuse(HeaderError { reason, offset: 0 }, frame, item, records),
        }
    }

    /// The judgement of a `bindings` or `suppress` frame of a whole read (P3 7.1 and 9.1): a frame
    /// that fails a check of its grammar is malformed and is not folded, and a folded frame carries
    /// the findings that the fold of the file makes about its records (P3-40, P3-41, P3-47 and
    /// P3-48). A record that the frame holds makes the content digest of its segment and of the
    /// file absent (P3 4.3).
    pub(super) fn records(
        &mut self,
        kind: u64,
        frame: &WireFrame<'_>,
        item: &WireItem,
        place: Place<'_>,
        records: &mut Records,
    ) -> Result<FoldState, ResultError> {
        let fold = self.record_content(kind, frame, item, records)?;
        if fold != FoldState::Folded {
            return Ok(fold);
        }
        let (ordinal, findings) = place.records;
        // A `state` referent resolves when a commit of that identifier names a state, and is
        // `missing_dependency` with `state_unavailable` when none does (P3-41; P3 7.2). A commit
        // that stands later in the file is not yet judged.
        let mut unavailable = false;
        for identifier in findings
            .states
            .get(&(ordinal, frame.position))
            .into_iter()
            .flatten()
        {
            if !self.totals.states.seen.contains(identifier) {
                return Err(ResultError::Unsupported(
                    "a state referent of a commit that stands later in the file",
                ));
            }
            unavailable |= !self.totals.states.names.contains_key(identifier);
        }
        if unavailable {
            let finding =
                SealedFinding::with_reason(frame.position, MISSING_DEPENDENCY, STATE_UNAVAILABLE);
            records
                .findings
                .push((17, positioned_finding(&finding, item)?));
        }
        let found = findings.frames.get(&(ordinal, frame.position));
        for &(code, reason) in found.into_iter().flatten() {
            if code == OPAQUE_TERM {
                self.held = true;
                self.totals.held = true;
            }
            let finding = match reason {
                Some(reason) => SealedFinding::with_reason(frame.position, code, reason),
                None => SealedFinding::at_position(frame.position, code),
            };
            let step = if code == OPAQUE_TERM || code == FORWARD_REFERENCE {
                16
            } else {
                17
            };
            records
                .findings
                .push((step, positioned_finding(&finding, item)?));
        }
        Ok(FoldState::Folded)
    }

    /// A declaration suffices for a forward reference to a value. Its units
    /// are never rebuilt, and a later declaration cannot change this term.
    fn term(&mut self, id: u64, term: &WireTerm, codes: &mut BTreeSet<u64>) {
        let reference = match term {
            WireTerm::LiteralRef(digest, length, _) | WireTerm::ValueRef(digest, length) => {
                Some(Reference {
                    digest: *digest,
                    length: *length,
                })
            }
            _ => None,
        };
        let problem = match term {
            WireTerm::Iri(text) | WireTerm::Literal(text, _)
                if std::str::from_utf8(text).is_err() =>
            {
                Some(24)
            }
            WireTerm::Literal(_, LiteralShape::Typed(dt))
            | WireTerm::LiteralRef(_, _, LiteralShape::Typed(dt)) => {
                if *dt >= id {
                    Some(22)
                } else if self.dictionary.invalid_position(*dt, &[1]) {
                    Some(23)
                } else {
                    None
                }
            }
            WireTerm::Triple(parts) => {
                if parts.iter().any(|&part| part >= id) {
                    Some(22)
                } else if self.dictionary.invalid_position(parts[0], &[1, 3])
                    || self.dictionary.invalid_position(parts[1], &[1])
                {
                    Some(23)
                } else {
                    None
                }
            }
            _ => None,
        };
        // Under whole access the octets of a `literal_ref` term whose value is used are judged as
        // its lexical form first (P3 2.8, item 1).
        let problem = match (
            term,
            reference.and_then(|pair| self.totals.values.pair(&pair)),
        ) {
            (WireTerm::LiteralRef(..), Some(units::Pair { used: Some(false) }))
                if self.access == ReadAccess::Whole =>
            {
                Some(24)
            }
            _ => problem,
        };
        if let Some(problem) = problem {
            codes.insert(problem);
            self.opaque.insert(id);
        } else if let (ReadAccess::Whole, Some(pair)) = (self.access, reference) {
            self.resolve(id, pair, codes);
        } else if let Some(reference) = reference.filter(|value| !self.declarations.contains(value))
        {
            self.opaque.insert(id);
            if self.totals.missing.insert(reference) {
                codes.insert(19);
            }
        } else if let WireTerm::Triple(parts) = term {
            if parts.iter().any(|part| self.opaque.contains(part)) {
                self.opaque.insert(id);
            } else if parts.iter().any(|part| self.own_opaque.contains(part)) {
                self.own_opaque.insert(id);
            }
        }
    }

    /// The outcome of a `literal_ref` or `literal_value_ref` term of a whole read by the
    /// candidates of its pair that stand before its `terms` frame (P3 2.6, P4-54): readable when
    /// one rebuilds, else unreadable, with `missing_dependency` and `value` once for a pair that
    /// no declaration provides. A term whose value stands only in an earlier segment is
    /// unreadable in the own fold of its segment.
    fn resolve(&mut self, id: u64, pair: Reference, codes: &mut BTreeSet<u64>) {
        match self.totals.values.pair(&pair) {
            Some(units::Pair { used: Some(_) }) => {
                if !self.units.own(&pair) {
                    self.own_opaque.insert(id);
                }
            }
            Some(units::Pair { used: None }) => {
                self.opaque.insert(id);
            }
            None => {
                self.opaque.insert(id);
                if self.totals.missing.insert(pair) {
                    codes.insert(19);
                    self.missing_pairs += 1;
                }
            }
        }
    }

    /// The unit of a folded `chunk` or `blob` frame of a whole read (P4 6.1, P4-5 and P4-41).
    pub(super) fn unit(
        &mut self,
        segment: &WireSegment<'_>,
        frame: &WireFrame<'_>,
        item: &WireItem,
        records: &mut Records,
    ) -> Result<(), ResultError> {
        let Some(kind) = frame.frame_type else {
            return Err(ResultError::Unsupported("a unit without a type"));
        };
        let unit = units::decode_frame(kind, frame)?
            .map_err(|_error| ResultError::Unsupported("a malformed unit"))?;
        for unit in &unit {
            self.take_unit(segment, frame, item, unit, records)?;
        }
        Ok(())
    }

    /// Take a unit of `frame` into the unit index, with its findings at the frame: `damaged_frame`
    /// with `payload_digest` for a `chunk` frame or a member of a pack whose bytes disagree with
    /// its digest, and `unreferenced_unit` (P4-5, P4-24 and P4-41).
    fn take_unit(
        &mut self,
        segment: &WireSegment<'_>,
        frame: &WireFrame<'_>,
        item: &WireItem,
        unit: &Attachment<'_>,
        records: &mut Records,
    ) -> Result<(), ResultError> {
        let found = self.units.unit(segment, self.newer, frame.position, unit);
        self.blob_unit(frame.position, unit, found.damaged);
        // The `damaged_frame` of a `blob` frame is reported where the frame is judged.
        if found.damaged && (unit.kind != BLOB || frame.frame_type == Some(PACK)) {
            records.item(
                frame,
                item,
                UNITS_STEP,
                units::DAMAGED_FRAME,
                Some(units::PAYLOAD_DIGEST),
                None,
            )?;
            self.integrity = 3;
        }
        if found.unreferenced {
            let finding = SealedFinding::at_position(frame.position, units::UNREFERENCED_UNIT);
            records
                .findings
                .push((UNITS_STEP, positioned_finding(&finding, item)?));
        }
        Ok(())
    }

    /// Note the unit of a `blob` frame or member at `position` among the blobs of the read: a
    /// verified one is kept at its location (P4 6.1).
    fn blob_unit(&mut self, position: usize, unit: &Attachment<'_>, damaged: bool) {
        if unit.kind != BLOB {
            return;
        }
        let digest = unit.reference.digest;
        self.totals.blobs.entry(digest).or_default().verified |= !damaged;
        if !damaged {
            let location = (position, unit.offset..unit.offset + unit.bytes.len());
            self.totals
                .kept
                .entry(digest)
                .or_insert_with(|| vec![(self.totals.ordinal, location)]);
        }
        self.totals
            .declared
            .entry((self.totals.ordinal, position, digest))
            .or_default()
            .verified |= !damaged;
    }

    /// Take the `chunk` and `blob` members of the opened sealed pack `frame` into the unit index of
    /// the segment at the position of the sealed frame, exactly as the members of a clear pack
    /// (P8-40), then charge and rebuild its `recipe` and `value` members in directory order at the
    /// position of the sealed frame (P8-63). Their `damaged_frame` and `unreferenced_unit` findings
    /// are the opening's.
    pub(super) fn sealed_pack(
        &mut self,
        segment: &WireSegment<'_>,
        frame: &WireFrame<'_>,
        item: &WireItem,
        records: &mut Records,
    ) -> Result<(), ResultError> {
        let Some(SealedOutcome::Opened(inner)) = &frame.sealed else {
            return Err(ResultError::Unsupported("a sealed pack that is not opened"));
        };
        let members = decode_pack(&inner.content, &inner.payload).map_err(|_error| {
            ResultError::Unsupported("a sealed pack whose members do not decode")
        })?;
        self.units.sealed(frame.position, &members);
        for unit in &members {
            self.blob_unit(
                frame.position,
                unit,
                unit_digest(unit.bytes) != unit.reference.digest,
            );
        }
        self.charge_members(true, segment, frame, item, &members, records)
    }

    /// The judgement of a `recipe`, `value` or `pack` frame of a whole read: a frame that fails
    /// its typed checks (P4-16, P4-17, P4-21 and P4-22) is malformed and is not folded. The units
    /// of a folded pack enter the unit index first, in directory order, so they serve every
    /// declaration of the pack; then each declaration, in directory order, is charged to the
    /// total rebuilt length and, when admitted, rebuilt, and carries its rebuild state and its one
    /// finding at the frame (P4 6.1 to 6.3, P4-24 and P4-25).
    pub(super) fn declarations(
        &mut self,
        kind: u64,
        segment: &WireSegment<'_>,
        frame: &WireFrame<'_>,
        item: &WireItem,
        records: &mut Records,
    ) -> Result<FoldState, ResultError> {
        let members = match units::decode_frame(kind, frame)? {
            Ok(members) => members,
            Err(error) => return self.refuse(error, frame, item, records),
        };
        for unit in members.iter().filter(|member| member.kind <= BLOB) {
            self.take_unit(segment, frame, item, unit, records)?;
        }
        // A clear declaration that names a unit that only sealed packs hold discloses its digest:
        // `seal_scope_violated` once at the frame, and the fold is unchanged (P8-42).
        if members.iter().any(|member| {
            member.kind > BLOB && self.units.names_sealed_only(segment, self.newer, member)
        }) {
            let finding = SealedFinding::at_position(frame.position, SEAL_SCOPE_VIOLATED);
            records
                .findings
                .push((UNITS_STEP, positioned_finding(&finding, item)?));
        }
        self.charge_members(kind == PACK, segment, frame, item, &members, records)?;
        Ok(FoldState::Folded)
    }

    /// Charge each `recipe` and `value` declaration of `members`, the members of `frame` in
    /// directory order, to the total rebuilt length of the read and, when it is admitted, rebuild
    /// it; record its rebuild state, with its member index when `pack`, and its one finding at the
    /// frame (P4 6.2 and 6.3, P4-24, P4-25 and P8-63).
    fn charge_members(
        &mut self,
        pack: bool,
        segment: &WireSegment<'_>,
        frame: &WireFrame<'_>,
        item: &WireItem,
        members: &[Attachment<'_>],
        records: &mut Records,
    ) -> Result<(), ResultError> {
        for (at, declaration) in members.iter().enumerate() {
            if declaration.kind <= BLOB {
                continue;
            }
            let (state, finding) = units::charge(
                &mut self.totals.values,
                &mut self.units,
                segment,
                declaration,
            );
            if let Some(found) = finding {
                let finding = SealedFinding {
                    item: found.item,
                    reason: Some(found.reason),
                    count: found.count,
                    ..SealedFinding::at_position(frame.position, found.code)
                };
                records
                    .findings
                    .push((UNITS_STEP, positioned_finding(&finding, item)?));
            }
            self.integrity = self.integrity.max(state.integrity());
            if declaration.kind == RECIPE {
                let digest = declaration.reference.digest;
                let place = (self.totals.ordinal, frame.position, digest);
                let decided = |blob: &mut BlobRebuild| {
                    blob.verified |= state == units::Rebuilt::Verified;
                    blob.unchecked |=
                        matches!(state, units::Rebuilt::Refused | units::Rebuilt::NotRun);
                };
                decided(self.totals.blobs.entry(digest).or_default());
                decided(self.totals.declared.entry(place).or_default());
                if state == units::Rebuilt::Verified && !self.totals.kept.contains_key(&digest) {
                    if let Some(locations) = self.units.locations(&declaration.entries) {
                        let ordinal = self.totals.ordinal;
                        self.totals.kept.insert(
                            digest,
                            locations
                                .into_iter()
                                .map(|location| (ordinal, location))
                                .collect(),
                        );
                    }
                }
            }
            let member = if pack { Some(count(at)?) } else { None };
            records.value_refused |= declaration.kind == VALUE && state == units::Rebuilt::Refused;
            records.rebuilds.push((member, state));
        }
        Ok(())
    }

    /// The `conflicting_declaration` findings of the file's fold at a folded frame that declares
    /// a blob: one for each declaration of the frame whose length is not the smallest of its name
    /// (P4-30), at the step FOLD (P7 `R16`).
    pub(super) fn conflicts(
        frame: &WireFrame<'_>,
        item: &WireItem,
        place: Place<'_>,
        records: &mut Records,
    ) -> Result<(), ResultError> {
        let (ordinal, findings) = place.records;
        let times = findings
            .conflicts
            .get(&(ordinal, frame.position))
            .copied()
            .unwrap_or(0);
        let finding = SealedFinding::at_position(frame.position, CONFLICTING_DECLARATION);
        for _ in 0..times {
            records
                .findings
                .push((16, positioned_finding(&finding, item)?));
        }
        Ok(())
    }

    /// The judgement of the content of a `terms` or row frame whose payload has verified (P3 1.4).
    pub(super) fn graph(
        &mut self,
        kind: u64,
        frame: &WireFrame<'_>,
        item: &WireItem,
        records: &mut Records,
    ) -> Result<FoldState, ResultError> {
        let (Ok(envelope), PayloadState::Verified(bytes)) = (&frame.envelope, &frame.payload.state)
        else {
            return Err(ResultError::Unsupported("a graph without verified bytes"));
        };
        let mut codes = BTreeSet::new();
        let next = self.dictionary.next();
        if kind == 1 {
            let mut formed = self.totals.formed;
            let terms = match decode_terms(envelope.content, bytes, next, &mut formed, u64::MAX) {
                Ok(terms) => terms,
                Err(TermsFault::Malformed(error)) => {
                    self.reserve(envelope.content);
                    return self.refuse(error, frame, item, records);
                }
                Err(TermsFault::Formed) => {
                    return Err(ResultError::Unsupported(
                        "an unrepresentable total formed length",
                    ))
                }
            };
            if self.totals.refused || formed > self.totals.limit {
                self.totals.refused = true;
                self.integrity = self.integrity.max(2);
                records.item(frame, item, 11, 20, Some(90), Some(formed))?;
                for term in terms {
                    self.opaque.insert(self.dictionary.next());
                    self.dictionary.reserve(vec![term]);
                }
                return Ok(FoldState::Opaque(7));
            }
            self.totals.formed = formed;
            for term in terms {
                let id = self.dictionary.next();
                self.term(id, &term, &mut codes);
                self.dictionary.add(vec![term]);
                // A `terms` frame in doubt defines no term for the fold: each of its terms that
                // the conditions before it leave readable is unreadable by item 7 (P3 2.8).
                if self.in_doubt(frame) {
                    self.opaque.insert(id);
                }
            }
        } else {
            let rows = match decode_rows(kind, envelope.content, bytes, &|id| {
                self.dictionary.alike(id)
            }) {
                Ok(rows) => rows,
                Err(error) => return self.refuse(error, frame, item, records),
            };
            for row in rows {
                let ids = row.ids();
                if ids.iter().any(|&id| id >= next) {
                    codes.insert(22);
                } else if ids.iter().any(|&id| self.unreadable(id, frame)) {
                    codes.insert(25);
                } else if self.dictionary.line(&row, next).is_none() {
                    codes.insert(23);
                } else {
                    if ids.iter().any(|id| self.own_opaque.contains(id)) {
                        self.held = true;
                    }
                    if let Some(predicate) = row.predicate() {
                        *self.accepted.entry(predicate).or_default() += 1;
                    }
                }
            }
        }
        if codes.contains(&25) {
            self.held = true;
            self.totals.held = true;
        }
        let missing_pairs = std::mem::take(&mut self.missing_pairs).max(1);
        for code in codes {
            let (finding, times) = if code == 19 {
                (
                    SealedFinding::with_reason(frame.position, 19, 26),
                    missing_pairs,
                )
            } else {
                (SealedFinding::at_position(frame.position, code), 1)
            };
            for _ in 0..times {
                records
                    .findings
                    .push((16, positioned_finding(&finding, item)?));
            }
        }
        Ok(FoldState::Folded)
    }

    /// The judgement of a unit, a declaration or a pack whose payload has verified, without a
    /// rebuild (P4 6).
    pub(super) fn attachment(
        &mut self,
        kind: u64,
        frame: &WireFrame<'_>,
        item: &WireItem,
        records: &mut Records,
    ) -> Result<FoldState, ResultError> {
        let (Ok(envelope), PayloadState::Verified(bytes)) = (&frame.envelope, &frame.payload.state)
        else {
            return Err(ResultError::Unsupported(
                "an attachment without verified bytes",
            ));
        };
        let members = if kind == PACK {
            decode_pack(envelope.content, bytes)
        } else {
            decode_attachment(kind, envelope.content, bytes).map(|unit| vec![unit])
        };
        let members = match members {
            Ok(members) => members,
            Err(error) => return self.refuse(error, frame, item, records),
        };
        for (at, member) in members.into_iter().enumerate() {
            match member.kind {
                RECIPE | VALUE => {
                    if member.kind == VALUE {
                        self.declarations.insert(member.reference);
                    }
                    records
                        .rebuilds
                        .push(((kind == PACK).then_some(count(at)?), Rebuilt::NotRun));
                    self.integrity = self.integrity.max(2);
                }
                // The opening gives the finding of a member of a sealed pack.
                CHUNK | BLOB
                    if self.holder.is_none()
                        && unit_digest(member.bytes) != member.reference.digest =>
                {
                    records.item(frame, item, 14, 13, Some(units::PAYLOAD_DIGEST), None)?;
                    self.integrity = 3;
                }
                _ => {}
            }
        }
        Ok(FoldState::Folded)
    }
}
