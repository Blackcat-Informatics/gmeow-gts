// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Index grammar and the claims the wire reader can check (P5 §§4.1, 4.1a, 4.3).

use super::{
    attachments::{decode_external, decode_pack, EXTERNAL, PACK},
    frame::{is_closing_index, last_frame_type, INDEX},
    index_claims::CoveredClaims,
    payload::PayloadState,
    range::{decode_claim, Digest, Range},
    rdf::{decode_terms, reserved_ids, terms_content, TermsFault},
    reader::{LinkState, WireFrame},
    sealing::SealedOutcome,
    sparse::{decode_bindings, decode_rows, decode_suppression},
    typed_judge::{frame_type_since, later_value, unknown_code, BINDINGS, SUPPRESSION, TERMS},
    Decoder, HeaderError, MalformedReason,
};
use crate::wire;

/// The outcome of checking one index frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IndexCheck {
    /// The position of the index frame.
    pub position: usize,
    /// The result of the check.
    pub outcome: IndexOutcome,
}

/// Wire-level index results. Fold-dependent claims require a content reader.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IndexOutcome {
    /// The index was read and its claims were checked.
    Checked(IndexWireClaims),
    /// The error offset is relative to the decoded payload.
    MalformedPayload(HeaderError),
    /// A later registry value in the payload at the given decoded offset.
    UnknownEnumeration {
        /// The offset of the unrecognised value.
        offset: usize,
    },
}

/// The claims that an index frame makes about the frames it covers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IndexWireClaims {
    /// Both the frame count and the claimed head match the prefix.
    pub head_matches: bool,
    /// Whether the root of the index matches the frames it covers.
    pub root_matches: bool,
    /// Whether the type runs of the index match the frames they cover.
    pub type_runs_match: bool,
    /// Whether the `graph_directory` of the index equals the directory that the frames it covers
    /// give (P5 4.1 and 4.3), which is the claim `index_directory` for a disagreement. It is `None`
    /// when the claim is unverified: a covered frame of the kinds that the claim reads
    /// (`quads`, `reifier_bindings`, `annotations`, `empty_graphs`) has not the fold state
    /// `folded`, that is, its payload is not verified or does not decode, or a fold stop stands at
    /// or before it. An unverified claim answers nothing.
    pub graph_directory_matches: Option<bool>,
    /// Whether the `pack_members` of the index equal the members of the covered `pack` frames (P5
    /// 4.1 and 4.3), which is the claim `index_members` for a disagreement. It is `None` when a
    /// covered `pack` frame has not the fold state `folded`, by the same rule as the directory.
    pub pack_members_match: Option<bool>,
}

/// The enumerations other than the frame types are registered in no later version.
fn no_registration(_: u64) -> u64 {
    0
}

enum PayloadError {
    Malformed(HeaderError),
    Unknown { offset: usize },
}

impl From<HeaderError> for PayloadError {
    fn from(error: HeaderError) -> Self {
        Self::Malformed(error)
    }
}

struct Registry {
    newer: bool,
    stopped: bool,
    /// The registry version that the segment declares.
    segment: u64,
    /// The registry version that the reader implements.
    reader: u64,
}

impl Registry {
    /// A code of an enumeration whose last code at the version held is `last`. `since` gives the
    /// registry version that introduces a code above it, or 0 when none does: a code that a later
    /// version the reader implements registers is `forbidden_combination`, and one that no version
    /// registers is `unregistered_value` (P2-57).
    fn code(
        &self,
        cursor: &mut Decoder<'_>,
        last: u64,
        since: fn(u64) -> u64,
    ) -> Result<u64, PayloadError> {
        let mut error = cursor.error(MalformedReason::UnregisteredValue);
        let code = cursor.uint()?;
        if code == 0 || (code > last && !self.newer) {
            if code > last {
                error.reason = unknown_code(self.segment, self.reader, since(code))
                    .unwrap_or(MalformedReason::UnregisteredValue);
            }
            return Err(error.into());
        }
        if code > last && !self.stopped {
            return Err(PayloadError::Unknown {
                offset: error.offset,
            });
        }
        Ok(code)
    }

    fn graph_name(&self, cursor: &mut Decoder<'_>) -> Result<(), PayloadError> {
        let error = cursor.error(MalformedReason::WrongLength);
        let fields = cursor.head(4)?;
        if fields == 0 {
            return Err(error.into());
        }
        match self.code(cursor, 2, no_registration)? {
            tag @ 1..=2 if tag != fields => return Err(error.into()),
            1 => {}
            2 => {
                cursor.uint()?;
            }
            _ => {
                for _ in 1..fields {
                    cursor.closed_item()?;
                }
            }
        }
        Ok(())
    }
}

/// Read the payload of an index, or of a structural index, which has no `statistics` and no
/// `content_digest` field (P5 4.1a), and give the outcome of its type runs and its range root.
fn payload_claims<'a>(
    payload: &'a [u8],
    registry: &Registry,
    runs: &[(Option<u64>, u64)],
    structural: bool,
    last_type: u64,
) -> Result<PayloadClaims<'a>, PayloadError> {
    let mut cursor = Decoder::new(payload, 0);
    cursor.record(if structural { 4 } else { 6 })?;
    let count = cursor.head(4)?;
    let mut runs_match = count == runs.len() as u64;
    for index in 0..count {
        cursor.record(2)?;
        let frame_type = registry.code(&mut cursor, last_type, frame_type_since)?;
        let run = cursor.uint()?;
        runs_match &= usize::try_from(index)
            .ok()
            .and_then(|index| runs.get(index))
            == Some(&(Some(frame_type), run));
    }
    let directory_start = cursor.offset;
    for _ in 0..cursor.head(4)? {
        cursor.record(2)?;
        registry.graph_name(&mut cursor)?;
        for _ in 0..cursor.head(4)? {
            cursor.record(4)?;
            registry.code(&mut cursor, last_type, frame_type_since)?;
            for _ in 0..3 {
                cursor.uint()?;
            }
        }
    }
    let directory = directory_start..cursor.offset;
    if !structural {
        cursor.record(4)?;
        for _ in 0..3 {
            cursor.uint()?;
        }
        for _ in 0..cursor.head(4)? {
            cursor.record(2)?;
            cursor.uint()?;
            cursor.uint()?;
        }
    }
    let root = cursor.fixed::<32>()?;
    if !structural {
        cursor.option(Decoder::fixed::<32>)?;
    }
    let members_start = cursor.offset;
    for _ in 0..cursor.head(4)? {
        cursor.record(3)?;
        cursor.fixed::<32>()?;
        cursor.uint()?;
        cursor.uint()?;
    }
    if cursor.offset != payload.len() {
        return Err(cursor.error(MalformedReason::WrongLength).into());
    }
    Ok(PayloadClaims {
        runs_match,
        root,
        directory,
        members: members_start..cursor.offset,
    })
}

/// What the grammar reads of an index payload: the outcome of its type runs, its range root and
/// the byte ranges of its `graph_directory` and `pack_members` claims.
struct PayloadClaims<'a> {
    runs_match: bool,
    root: &'a Digest,
    directory: std::ops::Range<usize>,
    members: std::ops::Range<usize>,
}

/// The payload of an index frame that the grammar can read: the decoded bytes and, for a payload
/// with an item deeper than the nesting bound, the offset of that item.
pub(super) struct IndexBytes<'a, 'b> {
    pub(super) content: &'a [u8],
    pub(super) payload: &'b [u8],
    pub(super) refused_at: Option<usize>,
    /// Whether the frame is a `structural_index`, whose payload has four fields.
    structural: bool,
}

/// The payload of `frame` when it is an index frame at the registry version `known` that the
/// reader holds for its segment, with a link that is not broken.
pub(super) fn index_bytes<'a, 'b>(
    frame: &'b WireFrame<'a>,
    known: u64,
) -> Option<IndexBytes<'a, 'b>> {
    let envelope = frame.envelope.as_ref().ok()?;
    if !is_closing_index(Some(envelope.frame_type), known) || frame.link.state == LinkState::Broken
    {
        return None;
    }
    let (payload, refused_at) = match &frame.payload.state {
        PayloadState::Verified(payload) => (payload.as_ref(), None),
        PayloadState::Deep { payload, offset } => (payload.as_ref(), Some(*offset)),
        PayloadState::Damaged(_) | PayloadState::Unchecked(_) => return None,
    };
    Some(IndexBytes {
        content: envelope.content,
        payload,
        refused_at,
        structural: envelope.frame_type != INDEX,
    })
}

/// The frames of a segment that stand before the one that stops its fold, or all of them: the
/// stopping frame and every later one are not folded (P7 1.3, FOLD, rule 1). `newer` is whether the
/// segment is of a later registry version than the reader's.
pub(super) fn before_stop<'s, 'a>(frames: &'s [WireFrame<'a>], newer: bool) -> &'s [WireFrame<'a>] {
    let mut stop = FoldStop::new(newer);
    let end = frames.iter().position(|frame| stop.observe(frame));
    &frames[..end.unwrap_or(frames.len())]
}

/// Where the fold of one segment stops, judged frame by frame in item order: at a critical frame of
/// unknown type, by its type or by a value of a later registry version (P2-59 and P2-62), in the
/// inner frame of a sealed frame once it is opened (P8-33). A value of a later version counts only
/// when no earlier violation of the same frame stands before it.
#[derive(Default)]
pub(super) struct FoldStop {
    newer: bool,
    stopped: bool,
    /// The expected base of the next `terms` frame (P3 2.1).
    base: u128,
}

impl FoldStop {
    /// The judge of a segment, `newer` when its registry version is above the reader's.
    pub(super) fn new(newer: bool) -> Self {
        Self {
            newer,
            ..Self::default()
        }
    }

    /// Whether the fold has stopped at a frame that was observed.
    pub(super) fn stopped(&self) -> bool {
        self.stopped
    }

    /// The expected base of the next `terms` frame, over every frame that was observed.
    pub(super) fn base(&self) -> u128 {
        self.base
    }

    /// Take in the next frame of the segment and give whether the fold stops at it or before it. A
    /// `terms` frame adds its run counts to the expected base whether or not it is folded.
    pub(super) fn observe(&mut self, frame: &WireFrame<'_>) -> bool {
        self.stopped = self.stopped
            || frame.stops_by_type()
            || (self.newer && later_content(frame, self.base));
        self.base += terms_record(frame)
            .and_then(|content| reserved_ids(content, self.base, self.newer))
            .unwrap_or(0);
        self.stopped
    }
}

/// The content record of `frame` when it is a `terms` frame or a sealed frame whose inner frame is
/// one, whatever its envelope, link and payload checks give (P3 2.1; P8 6.7).
pub(super) fn terms_record<'f>(frame: &'f WireFrame<'_>) -> Option<&'f [u8]> {
    if let Some(SealedOutcome::Opened(inner)) = &frame.sealed {
        return (inner.frame_type == Some(TERMS)).then_some(&*inner.content);
    }
    if let Some(unread) = &frame.unread {
        return (unread.frame_type == Some(TERMS)).then_some(&*unread.content);
    }
    if frame.frame_type != Some(TERMS) {
        return None;
    }
    frame.written_content()
}

/// Whether a value of a later registry version makes `frame` a critical frame of unknown type, which
/// stops the fold of its segment (P2-62; P7 1.3, FOLD, rule 1). `base` is the expected base of the
/// frame if it is a `terms` frame: another `id_base` stands before every other value (P3 1.4).
fn later_content(frame: &WireFrame<'_>, base: u128) -> bool {
    let (Ok(envelope), PayloadState::Verified(payload)) = (&frame.envelope, &frame.payload.state)
    else {
        return false;
    };
    if !envelope.critical || frame.link.state == LinkState::Broken {
        return false;
    }
    let (kind, content, payload) = match &frame.sealed {
        Some(SealedOutcome::Opened(inner)) => match inner.frame_type {
            Some(kind) if inner.unfolded.is_none() => (kind, &*inner.content, &*inner.payload),
            _ => return false,
        },
        _ => (envelope.frame_type, envelope.content, payload.as_ref()),
    };
    let record = (kind == TERMS)
        .then(|| terms_content(content, base).err())
        .flatten();
    let decoded = || match kind {
        TERMS => match decode_terms(
            content,
            payload,
            u64::try_from(base).unwrap_or(u64::MAX),
            &mut 0,
            u64::MAX,
        ) {
            Err(TermsFault::Malformed(error)) => Some(error),
            _ => None,
        },
        kind @ 2..=5 => decode_rows(kind, content, payload, &|id| (true, id)).err(),
        BINDINGS => decode_bindings(content, payload).err(),
        SUPPRESSION => decode_suppression(content, payload).err(),
        EXTERNAL => decode_external(content).err(),
        PACK => decode_pack(content, payload).err(),
        _ => None,
    };
    record
        .or(frame.typed_failure())
        .or_else(decoded)
        .is_some_and(|error| later_value(kind, content, payload, error))
}

/// Whether the payload of the index `frame`, in a segment declared at `registry` under the opener
/// identifier `opener`, fails before its first item deeper than the nesting bound when the fold has
/// stopped before it. A later code is then read past (P5 4.3). The wire read knows only the stop of a
/// clear frame, and the content phase knows every other one.
pub(super) fn fails_after_stop(
    frame: &WireFrame<'_>,
    registry: u64,
    reader: u64,
    opener: &Digest,
) -> bool {
    let mut prefix = IndexPrefix::new(registry, reader, *opener);
    prefix.registry.stopped = true;
    index_bytes(frame, registry.min(reader)).is_some_and(|index| {
        matches!(
            prefix.check(frame.position, &index, &Range::new(opener)),
            Ok(Some(IndexCheck {
                outcome: IndexOutcome::MalformedPayload(_),
                ..
            }))
        )
    })
}

pub(super) struct IndexPrefix {
    registry: Registry,
    /// Where the fold of the segment stops, over the frames as the wire phase reads them. No sealed
    /// frame is opened yet, and none stands before an index that is judged (P8-28).
    stop: FoldStop,
    /// The last frame type that the reader holds for the segment, in a type run or a range.
    last_type: u64,
    head: Digest,
    runs: Vec<(Option<u64>, u64)>,
    /// The `graph_directory` and `pack_members` that the covered frames give (P5 4.1).
    claims: CoveredClaims,
    /// Whether every covered frame of the kinds that `graph_directory` reads has a payload that
    /// reads, so that the claim is compared (P5 4.3).
    directory_readable: bool,
    /// Whether every covered `pack` frame has a payload that reads.
    members_readable: bool,
}

impl IndexPrefix {
    /// Build the prefix of a segment declared at `registry_version` and read by a reader that
    /// implements `reader`, which holds the lower of the two for it (P1 2.7).
    pub(super) fn new(registry_version: u64, reader: u64, opener: Digest) -> Self {
        let known = registry_version.min(reader);
        Self {
            registry: Registry {
                newer: registry_version > known,
                stopped: false,
                segment: registry_version,
                reader,
            },
            stop: FoldStop::new(registry_version > known),
            last_type: last_frame_type(known),
            head: opener,
            runs: Vec::new(),
            claims: CoveredClaims::default(),
            directory_readable: true,
            members_readable: true,
        }
    }

    /// Check an index frame. A payload with an item deeper than the nesting bound gives its
    /// outcome only when the grammar fails strictly before that item, over the bytes before it
    /// (P1 6.3a, "Shallow findings"); otherwise the frame is refused and `None` is returned.
    pub(super) fn check(
        &self,
        position: usize,
        index: &IndexBytes<'_, '_>,
        range: &Range,
    ) -> Result<Option<IndexCheck>, HeaderError> {
        let (count, head) = decode_claim(index.content)?;
        let readable = &index.payload[..index.refused_at.unwrap_or(index.payload.len())];
        // After a stop of the fold a later code is read past, in a payload that is cut off too, so a
        // failure that stands before the too-deep item is still decided (P5 4.3).
        let claims = payload_claims(
            readable,
            &self.registry,
            &self.runs,
            index.structural,
            self.last_type,
        );
        let outcome = match (claims, index.refused_at) {
            (Ok(read), None) => IndexOutcome::Checked(IndexWireClaims {
                head_matches: count == range.ordinary_count() && *head == self.head,
                root_matches: *read.root == range.root(),
                type_runs_match: read.runs_match,
                graph_directory_matches: self.directory_readable.then(|| {
                    index.payload[read.directory.clone()]
                        == wire::encode(&self.claims.graph_directory())[..]
                }),
                pack_members_match: self.members_readable.then(|| {
                    index.payload[read.members.clone()]
                        == wire::encode(&self.claims.pack_members())[..]
                }),
            }),
            (Err(PayloadError::Malformed(error)), refused)
                if refused.is_none_or(|refused| error.offset < refused) =>
            {
                IndexOutcome::MalformedPayload(error)
            }
            (Err(PayloadError::Unknown { offset }), refused)
                if refused.is_none_or(|refused| offset < refused) =>
            {
                IndexOutcome::UnknownEnumeration { offset }
            }
            _ => return Ok(None),
        };
        Ok(Some(IndexCheck { position, outcome }))
    }

    /// Add a covered frame to the claims, and stop comparing a claim that the frame leaves
    /// unreadable (P5 4.3). A frame that the fold does not reach, because a frame before it or it
    /// itself stopped the fold, has not the fold state `folded`.
    fn cover(&mut self, frame: &WireFrame<'_>) {
        let readable = frame.link.state != LinkState::Broken
            && !self.registry.stopped
            && match (&frame.frame_type, &frame.envelope, &frame.payload.state) {
                (Some(kind), Ok(envelope), PayloadState::Verified(payload)) => {
                    self.claims.add(*kind, envelope.content, payload).is_ok()
                }
                (None, ..) => {
                    self.claims.skip();
                    return;
                }
                _ => false,
            };
        if !readable {
            self.claims.skip();
            match frame.frame_type {
                Some(2..=5) => self.directory_readable = false,
                Some(PACK) => self.members_readable = false,
                _ => {}
            }
        }
    }

    pub(super) fn observe(&mut self, frame: &WireFrame<'_>) {
        self.registry.stopped = self.stop.observe(frame);
        if let Some(identifier) = frame.link.effective_identifier {
            self.head = identifier;
            match self.runs.last_mut() {
                Some((kind, length)) if *kind == frame.frame_type => *length += 1,
                _ => self.runs.push((frame.frame_type, 1)),
            }
            self.cover(frame);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v2::{
        frame::{INDEX, STRUCTURAL_INDEX},
        typed_judge::typed_failure,
    };

    /// A structural index payload with one type run of `run_type` and one directory range of
    /// `range_type`, whose range root has `root_length` bytes.
    fn payload(run_type: u8, range_type: u8, root_length: usize) -> Vec<u8> {
        let mut bytes = vec![0x84, 0x81, 0x82];
        bytes.extend(crate::wire::encode(&ciborium::Value::from(run_type)));
        bytes.push(0x01);
        bytes.extend([0x81, 0x82, 0x81, 0x01, 0x81, 0x84]);
        bytes.extend(crate::wire::encode(&ciborium::Value::from(range_type)));
        bytes.extend([0x00, 0x00, 0x00]);
        bytes.extend([0x58, u8::try_from(root_length).unwrap()]);
        bytes.extend(vec![0; root_length]);
        bytes.push(0x80);
        bytes
    }

    /// An index payload with one type run of `run_type` and a range root of 32 bytes.
    fn index_payload(run_type: u8) -> Vec<u8> {
        let mut bytes = vec![0x86, 0x81, 0x82];
        bytes.extend(crate::wire::encode(&ciborium::Value::from(run_type)));
        bytes.extend([0x01, 0x80, 0x84, 0, 0, 0, 0x80]);
        bytes.extend([0x58, 0x20]);
        bytes.extend([0; 32]);
        bytes.extend([0x81, 0x01, 0x80]);
        bytes
    }

    fn claims(
        bytes: &[u8],
        segment: u64,
        reader: u64,
        structural: bool,
    ) -> Result<(), MalformedReason> {
        let known = segment.min(reader);
        let registry = Registry {
            newer: segment > known,
            stopped: false,
            segment,
            reader,
        };
        match payload_claims(bytes, &registry, &[], structural, last_frame_type(known)) {
            Ok(_) => Ok(()),
            Err(PayloadError::Malformed(error)) => Err(error.reason),
            Err(PayloadError::Unknown { .. }) => panic!("a code of a newer segment"),
        }
    }

    /// INVARIANT: a reader judges every frame type code of a segment, in a type run and in a
    /// directory range alike, against the last type of the registry version it holds for the
    /// segment (P2-57): 16 at version 1, 18 at version 2, 26 at version 3.
    #[test]
    fn the_frame_type_bound_follows_the_registry_version_in_runs_and_ranges() {
        for (known, last) in [(1, 16), (2, 18), (3, 26)] {
            for code in 16..=27 {
                let expected = if code <= last {
                    Ok(())
                } else {
                    Err(MalformedReason::UnregisteredValue)
                };
                assert_eq!(
                    claims(&payload(code, 16, 32), known, known, true),
                    expected,
                    "a type run of code {code} at version {known}"
                );
                assert_eq!(
                    claims(&payload(16, code, 32), known, known, true),
                    expected,
                    "a directory range of code {code} at version {known}"
                );
            }
        }
    }

    /// INVARIANT: the typed judge and the index checker bound the frame types alike: a type run
    /// of code 21 in a version 3 segment read by a version 3 reader reaches the range root, whose
    /// length is the first failure (`wrong_length` at the root).
    #[test]
    fn the_typed_judge_accepts_the_structural_index_type_in_a_version_3_type_run() {
        let short = payload(21, 21, 31);
        let failure = typed_failure(STRUCTURAL_INDEX, &short, &[0x80], short.len(), 3, 3)
            .expect("a failure at the range root");
        assert_eq!(failure.reason, MalformedReason::WrongLength);
        assert_eq!(failure.offset, 15);
        assert_eq!(
            claims(&short, 3, 3, true),
            Err(MalformedReason::WrongLength),
            "the index checker reports the same reason"
        );
    }

    /// INVARIANT: a frame type that a later registry version registers and the reader implements
    /// is `forbidden_combination` in a segment of an earlier version, and one that no version
    /// registers is `unregistered_value` (P2-57); the index checker and the typed judge give the
    /// same reason for the same bytes.
    #[test]
    fn a_frame_type_of_a_later_version_is_forbidden_by_both_checkers() {
        for (segment, reader, code, reason) in [
            (2, 3, 21, MalformedReason::ForbiddenCombination),
            (1, 2, 17, MalformedReason::ForbiddenCombination),
            (1, 3, 18, MalformedReason::ForbiddenCombination),
            (2, 3, 22, MalformedReason::ForbiddenCombination),
            (2, 3, 24, MalformedReason::ForbiddenCombination),
            (2, 3, 25, MalformedReason::ForbiddenCombination),
            (2, 3, 26, MalformedReason::ForbiddenCombination),
            (3, 3, 27, MalformedReason::UnregisteredValue),
        ] {
            let bytes = index_payload(code);
            assert_eq!(
                claims(&bytes, segment, reader, false),
                Err(reason),
                "the index checker, segment {segment}, reader {reader}, code {code}"
            );
            let judged = typed_failure(INDEX, &bytes, &[0x80], bytes.len(), segment, reader)
                .expect("a typed failure");
            assert_eq!(judged.reason, reason, "the typed judge, code {code}");
            assert_eq!(judged.offset, 3, "the offset of the code {code}");
        }
    }
}
