// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Whole-input framing and frame observations for the GTS v2 reader.

use std::collections::VecDeque;

use super::{
    decode_header_for_reader,
    durability::{check_closing, check_closing_grammar, check_prefixes},
    fold::{self, FoldOutcome},
    frame::{
        check_type_length, decode_frame_envelope, frame_identifier, last_frame_type, Frame,
        FrameError, Signature, Storage, PARITY, STRUCTURAL_REGISTRY_VERSION,
    },
    framing::{
        byte_chunks, generation, item_end, read_head, walk_item, Generation, Stop, NESTING_LIMIT,
        NESTING_REGISTRY_VERSION,
    },
    parity::{self, Verdict},
    parity_repair,
    payload::{malformed_payload, PayloadBudget, PayloadFields, ReferenceTarget},
    resync::{decode_resync, Candidate, ResyncScanner, RESYNC_MAX},
    sealing::{
        open::{open_segment, Opening, SegmentOpening, SEALED},
        NotOpened, SealedFinding, SealedOutcome, SealingRefusal, UnreadInner,
    },
    signature::{verify_signature, HeldKey, HeldKeys, KeyInputs, SignatureResult},
    signature_work::{Admission, WireVerifier},
    DecodedHeader, Decoder, HeaderError, MalformedReason, REGISTRY_VERSION, SEALED_REGISTRY,
};

pub use super::{
    durability::{ClosingFinding, CommitCheck, CommitReadError, CommitReport, UncommittedTail},
    framing::{FramingFailure, FramingReason},
    index::{IndexCheck, IndexOutcome, IndexWireClaims},
    payload::{
        PayloadCheck, PayloadDamage, PayloadRefusal, PayloadState, ReadAccess, ReadCapacity,
    },
};

pub use super::parity::Judgement;
pub use super::parity_repair::{ParityCode, ParityFinding, ParityReason, Patch};
pub use super::resync::DecodedResync;
pub use super::signature_coverage::Authenticity;
pub use super::signature_work::{SignatureStage, WireWorkStop};

/// The first item determines which generation reads the file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Dispatch {
    /// The file has no items.
    Empty,
    /// The file uses the first generation.
    FirstGeneration,
    /// The file uses the second generation.
    SecondGeneration,
    /// The file uses a generation that this reader does not implement.
    UnsupportedGeneration(u64),
    /// The file is not in this format.
    NotThisFormat,
}

/// Why reading stopped before the end of the input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadStop {
    /// The P7 work stop replaces the entire read, including generation dispatch.
    Work(WireWorkStop),
    /// The framing of the input failed.
    Framing(FramingFailure),
    /// The item limit was reached at an item.
    ItemLimit {
        /// The offset of the item where the limit was reached.
        offset: usize,
    },
    /// An item stands deeper than the nesting bound of a reader of registry version 3 or later
    /// (P1 6.3a). Nothing from that byte on is read.
    NestingDepth {
        /// The offset of the first byte of the first item at depth 1025.
        offset: usize,
    },
}

/// The kind of an item in a segment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ItemKind {
    /// A header item.
    Header,
    /// A resync item.
    Resync,
    /// A frame item.
    Frame,
    /// A locator item.
    Locator,
    /// An offsets item.
    Offsets,
    /// A snapshot locator item (P1 2.6a).
    SnapshotLocator,
    /// A malformed item, with the reason it is malformed.
    Malformed(MalformedReason),
    /// An item with an unknown kind code.
    Unknown(u64),
    /// An item that was not checked.
    Unchecked,
    /// A region of the input that is damaged.
    DamagedRegion,
}

/// An item of a segment and the bytes it covers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WireItem {
    /// The kind of the item.
    pub kind: ItemKind,
    /// The offset of the first byte of the item.
    pub offset: usize,
    /// The offset just after the last byte of the item.
    pub end: usize,
}

/// The opener of a segment, either a header or a resync item.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Opener<'a> {
    /// A header opener and the result of decoding it.
    Header(Result<DecodedHeader<'a>, HeaderError>),
    /// A resync opener and the result of decoding it.
    Resync(Result<DecodedResync<'a>, HeaderError>),
}

impl Opener<'_> {
    pub(super) fn state(&self) -> (u64, Option<[u8; 32]>) {
        match self {
            Self::Header(Ok(value)) => (value.header.registry_version, value.identifier),
            Self::Resync(Ok(value)) => (value.header.registry_version, value.identifier),
            _ => (REGISTRY_VERSION, None),
        }
    }
}

/// Whether the link of a frame to its predecessor is intact.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkState {
    /// The link matches the predecessor.
    Linked,
    /// The link does not match, but the next frame confirms the computed identifier.
    Healed,
    /// The link does not match and is not confirmed.
    Broken,
}

/// The link of a frame to its predecessor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameLink {
    /// The link state.
    pub state: LinkState,
    /// The identifier computed from the frame, if it can be computed.
    pub computed_identifier: Option<[u8; 32]>,
    /// The identifier that the link is checked against, if any.
    pub effective_identifier: Option<[u8; 32]>,
}

/// A frame of a segment as read from the wire.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WireFrame<'a> {
    /// The position of the frame in its segment.
    pub position: usize,
    /// The registry code of the frame type, if it can be read.
    pub frame_type: Option<u64>,
    /// Whether the frame is transparent to readers of its content.
    pub transparent: bool,
    /// The parsed envelope, or the error that stopped parsing it.
    pub envelope: Result<Frame<'a>, FrameError>,
    /// The bytes of the `content` element of a frame whose envelope is malformed, delimited from its
    /// raw fields, so that a `terms` frame among them still reserves its ids (P3 2.1 and P3-6).
    /// `None` when the envelope is well formed, whose `content` holds them.
    pub malformed_content: Option<&'a [u8]>,
    /// The link of the frame to its predecessor.
    pub link: FrameLink,
    /// The payload check of the frame.
    pub payload: PayloadCheck<'a>,
    /// The code of the storage tag or of the codec that the reader does not hold, whether or not
    /// the envelope is well formed.
    pub unknown_codec: Option<u64>,
    /// The stage 1 judgement of a frame of type `parity` (P5 6.6), or `None` for any other frame,
    /// for a frame in a segment without an identifier, and for a frame that the paragraph on a
    /// later registry version leaves to the unknown-type handling.
    pub judgement: Option<Judgement>,
    /// A later frame type with well-typed flags that stops content folding.
    pub unknown_type_stops_fold: bool,
    /// Whether `critical` and `transparent` of the envelope are both `bool`s, so that the two
    /// fields decide an unknown type (P1 3.3).
    pub flags: FlagFields,
    /// Whether the frame is detached (P1 3.4, step 4): it is ordinary and its predecessor is the
    /// `anchor` of the parity frame at which reading resumed, which is not the effective
    /// identifier of the nearest preceding ordinary frame that has one, or `h0` when none has.
    pub detached: bool,
    /// The outcome of each signature of the frame, in the order of its `signatures` list.
    ///
    /// The list is empty for a transparent frame, a frame without an effective identifier, a
    /// frame whose `signatures` field does not follow its grammar, a frame whose `signatures`
    /// element exceeds the stored-bytes capacity, and a frame in a segment whose opener has no
    /// identifier. A frame whose envelope is malformed in another field keeps its results.
    pub signatures: Vec<SignatureResult>,
    /// What the opening decided about a `keys` or `sealed` frame (P8 4.3 and 7.2): `None` for any
    /// other frame, for a frame whose link is broken or that stands after the one that stops the
    /// fold, and before the opening has run.
    pub sealed: Option<SealedOutcome>,
    /// The inner frame of a sealed frame that exists and is not read ([`UnreadInner`]).
    pub(super) unread: Option<UnreadInner>,
}

impl<'a> WireFrame<'a> {
    /// The bytes of the `content` element, whether or not the rest of the envelope is well formed.
    pub(super) fn written_content(&self) -> Option<&'a [u8]> {
        match &self.envelope {
            Ok(envelope) => Some(envelope.content),
            Err(_) => self.malformed_content,
        }
    }

    /// The first typed failure of the payload of the frame, or of the inner payload of a sealed
    /// frame that is opened (P8 7.2, step 10).
    pub(super) fn typed_failure(&self) -> Option<HeaderError> {
        match &self.sealed {
            Some(SealedOutcome::Opened(inner)) => inner.typed_failure,
            _ => self.payload.typed_failure,
        }
    }

    /// Whether the type of the frame stops the fold of its segment (P2-59), or the type or a member
    /// kind of the inner record of a sealed frame that the reader does not know (P8-33).
    pub(super) fn stops_by_type(&self) -> bool {
        self.unknown_type_stops_fold
            || matches!(
                self.sealed,
                Some(SealedOutcome::NotOpened(NotOpened::UnknownInner))
            )
    }
}

/// Whether the `critical` and `transparent` fields of a frame are both `bool`s.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FlagFields {
    /// Both fields are `bool`s.
    Typed,
    /// A field is of another type, so that the flags decide nothing.
    Untyped,
}

fn flag_fields(data: &[u8], well_formed: bool, offsets: Option<[usize; 11]>) -> FlagFields {
    let boolean = |offset: usize| matches!(data[offset], 0xf4 | 0xf5);
    if well_formed || offsets.is_some_and(|raw| boolean(raw[1]) && boolean(raw[2])) {
        FlagFields::Typed
    } else {
        FlagFields::Untyped
    }
}

/// A segment of the input as read from the wire.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WireSegment<'a> {
    /// The opener of the segment.
    pub opener: Opener<'a>,
    /// The items of the segment, in input order.
    pub items: Vec<WireItem>,
    /// The frames of the segment, in input order.
    pub frames: Vec<WireFrame<'a>>,
    /// The head identifier of the segment, if one can be read.
    pub head: Option<[u8; 32]>,
    /// The declared segment boundary can fall inside its last item after recovery.
    pub end_offset: usize,
    /// Whether the segment was scanned to its end.
    pub scanned: bool,
    /// The forward past check, absent when the opener has no past or it cannot be checked.
    pub past_matches: Option<bool>,
    /// The framing failure that ended the segment, if any.
    pub framing_failure: Option<FramingFailure>,
    /// The reason a resync item was refused, if any.
    pub resync_refusal: Option<ResyncRefusal>,
    /// The regions of undelimitable input after which reading resumed at a parity frame (P5 7.2),
    /// in input order. Each is also a `DamagedRegion` item of the segment.
    pub resumptions: Vec<FramingFailure>,
    /// The parity candidate whose charge was the first that the total decoded length refused.
    /// Its `position` is that of the item the candidate begins in, or of the next item when it
    /// begins in bytes that cannot be delimited; its `length` is the length of the candidate
    /// item; its `count` is the total decoded length in bytes at the refusal.
    pub parity_refusal: Option<ResyncRefusal>,
    /// The `anchor` of the parity frame at which reading resumed, until the next ordinary frame
    /// that has an effective identifier: the predecessor of that frame.
    anchor: Option<[u8; 32]>,
    /// The index in `frames` of each ordinary frame so far, the lookup table of the target of a
    /// `stored_reference` (P1 3.1a): a frame that is not transparent and has an effective
    /// identifier.
    pub(super) ordinary: Vec<usize>,
    /// The chain that decides where framing is lost, absent when the opener itself loses it.
    framing: Option<FramingChain>,
    /// The parity frames read so far, as condition 6 of P5 6.6 compares them.
    earlier: parity::Earlier,
    /// Grammar errors observed during the framing test.
    pub closing_grammar: Vec<(usize, HeaderError)>,
    /// Closing findings after placement and claims are checked over retained items.
    pub closing_findings: Vec<ClosingFinding>,
    /// The commit report of the segment, or the error that prevented it.
    pub commits: Result<CommitReport, CommitReadError>,
    /// The index checks of the segment.
    pub indexes: Vec<IndexCheck>,
    /// Item positions of the authenticated frames in ascending order (P6 section 7.2).
    pub authenticated_positions: Vec<usize>,
    /// The number of authenticated ordinary frames other than index frames.
    pub authenticated_frames: u64,
    /// Authentication of the segment's counted frames (P6 section 7.2).
    pub authenticity: Authenticity,
    /// The findings of the parity layer, in input order (P5 6.6, 6.7 and 7.2).
    pub parity_findings: Vec<ParityFinding>,
    /// The byte patches of the accepted repairs, which the repaired copy writes (P5 7.1).
    pub parity_patches: Vec<Patch>,
    /// The labelling of the own fold of the segment, or why the fold was refused or not formed (P7
    /// R15). It is `None` for a segment whose opener has no identifier, which has no own fold, for
    /// every segment of a forward read, which labels nothing, and for every segment read by
    /// [`read_wire`], [`read_wire_with_keys`], [`read_wire_with_work`] and [`read_wire_with_trust`],
    /// which run no labelling. Only [`read_wire_with_inputs`] sets it.
    pub fold: Option<FoldOutcome>,
    /// The findings of P8 3.4, 7.2 and 8 that the opening of the segment produced, in the order
    /// that it produced them: the findings of its key table, of its sealed frames, of its packs and
    /// of its member indexes.
    pub sealed_findings: Vec<SealedFinding>,
}

/// A resync item or a parity candidate that the total decoded length refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResyncRefusal {
    /// The position of the item the refused candidate begins in, or of the next item.
    pub position: usize,
    /// The offset of the refused candidate.
    pub offset: usize,
    /// The length of the refused span, in bytes.
    pub length: usize,
    /// The total decoded length in bytes that the refused charge would have made: the total
    /// kept so far plus the charge of the candidate. It is not a count of items.
    pub count: u64,
}

/// The wire-level read of a whole input.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct WireRead<'a> {
    /// The input length, including a suffix refused by the item budget.
    pub input_length: usize,
    /// The bytes that were read: the evidence that a later probe is bound to (P7 3.9b).
    pub input: &'a [u8],
    /// The registry version that the reader declared for the read.
    pub reader_registry: u64,
    /// The largest total formed length of the terms of the read, in bytes (P3 "Front coding").
    pub formed_bytes_per_read: u64,
    /// The largest total length of the declarations of the read that are rebuilt, in bytes (P4
    /// 6.3).
    pub rebuilt_bytes_per_read: u64,
    /// The first delimited item's length for generation findings.
    pub first_item_length: usize,
    /// Generation dispatch after checking for a resync opener in the first item.
    pub dispatch: Option<Dispatch>,
    /// The outcome `sealing_input_refused` (P8 4.4): the sealing input is not valid, and the read
    /// returns it in place of its result. It leaves no segment.
    pub sealing_refused: Option<SealingRefusal>,
    /// The labelling of the labelled set of the file, or why it was refused or not formed (P7 R18).
    /// It is `None` when no fold was formed: for a read with no GTS segment, for every forward
    /// read, and for every read through [`read_wire`], [`read_wire_with_keys`],
    /// [`read_wire_with_work`] and [`read_wire_with_trust`], which run no labelling. Only
    /// [`read_wire_with_inputs`] sets it.
    pub file_fold: Option<FoldOutcome>,
    /// The findings of the fold of the file about the entries of its record frames, by segment
    /// ordinal and frame position (P3-47 and P3-48). It is empty when no fold of the file was
    /// formed.
    pub(crate) record_findings: crate::v2::rdf::RecordFindings,
    /// The segments of the input, in file order.
    pub segments: Vec<WireSegment<'a>>,
    /// The reason reading stopped before the end of the input, if it did.
    pub stop: Option<ReadStop>,
    /// Framing failure before the first accepted opener.
    pub prefix_failure: Option<FramingFailure>,
    /// First candidate refused before the read has a segment.
    pub resync_refusal: Option<ResyncRefusal>,
    /// The repaired copy (P5 7.1): the input with the bytes of every accepted repair written in
    /// place, in segment order. It is `None` when no span is repaired.
    pub repaired_copy: Option<Vec<u8>>,
    /// What the read used of the limits of its capacity that the reads of one bundle share
    /// (PF-bundle section 4, THE SHARED ALLOWANCE).
    pub usage: ReadUsage,
}

/// What one read used of the limits of its capacity that the reader enforces as it reads: the
/// items it delimited, the decoded bytes that its total admitted, the weight of the folds it
/// labelled and the units it debited from its two credits. A read that ends at a stop has no
/// usage.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReadUsage {
    /// The items delimited, counted against `items_per_read`.
    pub items: u64,
    /// The decoded bytes admitted by the total of `decoded_bytes_per_read`.
    pub decoded_bytes: u64,
    /// The weight of the labelled lines of the labelled folds, counted against
    /// `labelled_bytes_per_read`.
    pub labelled_bytes: u64,
    /// The units debited from `labelling_units`.
    pub labelling_units: u64,
    /// The units debited from the cryptographic credit.
    pub cryptographic_units: u64,
}

/// Write the byte patches of every segment into a copy of `data`, in segment order (P5 7.1).
fn repaired_copy(data: &[u8], segments: &[WireSegment<'_>]) -> Option<Vec<u8>> {
    let mut patches = segments
        .iter()
        .flat_map(|segment| segment.parity_patches.iter())
        .peekable();
    patches.peek()?;
    let mut output = data.to_vec();
    for patch in patches {
        output[patch.offset..patch.offset + patch.data.len()].copy_from_slice(&patch.data);
    }
    Some(output)
}

/// The item kind `snapshot_locator` of registry version 3 (P1 2.6a).
const SNAPSHOT_LOCATOR: u64 = 6;

/// The class of an item whose kind is above those of registry version 1, in a segment of `segment`
/// read by a reader of `reader` (P1 2.2, steps 4 and 6; P2-57, P2-64).
fn later_kind(code: u64, segment: u64, reader: u64) -> ItemKind {
    let held = code == SNAPSHOT_LOCATOR && reader >= STRUCTURAL_REGISTRY_VERSION;
    if held && segment >= STRUCTURAL_REGISTRY_VERSION {
        ItemKind::SnapshotLocator
    } else if segment > reader {
        ItemKind::Unknown(code)
    } else if held {
        ItemKind::Malformed(MalformedReason::ForbiddenCombination)
    } else {
        ItemKind::Malformed(MalformedReason::UnregisteredValue)
    }
}

/// The class of the item at `offset`. `later` gives the class of a kind above those of registry
/// version 1.
fn classify(data: &[u8], offset: usize, later: impl FnOnce(u64) -> ItemKind) -> ItemKind {
    use ItemKind::{Frame, Header, Locator, Malformed, Offsets, Resync};
    use MalformedReason::{NotDeterministic, UnregisteredValue, WrongLength, WrongType};
    let Ok(array) = read_head(data, offset) else {
        return Malformed(WrongType);
    };
    if array.major != 4 || array.argument == Some(0) {
        return Malformed(WrongType);
    }
    let Ok(kind) = read_head(data, array.end) else {
        return Malformed(WrongType);
    };
    let Some(code) = kind.argument.filter(|_| kind.major == 0) else {
        return Malformed(WrongType);
    };
    match code {
        1 => Header,
        5 => Resync,
        _ if !array.shortest || !kind.shortest => Malformed(NotDeterministic),
        0 => Malformed(UnregisteredValue),
        2 if array.argument == Some(11) => Frame,
        2 => Malformed(WrongLength),
        3 => Locator,
        4 => Offsets,
        _ => later(code),
    }
}

/// The opener at `item` as a reader of registry version `reader` judges it.
fn decode_opener(data: &[u8], item: WireItem, reader: u64) -> Opener<'_> {
    if item.kind == ItemKind::Header {
        Opener::Header(decode_header_for_reader(
            &data[..item.end],
            item.offset,
            reader,
        ))
    } else {
        Opener::Resync(decode_resync(data, item.offset, item.end, reader))
    }
}

fn opener(data: &[u8], item: WireItem, reader: u64) -> WireSegment<'_> {
    let opener = decode_opener(data, item, reader);
    let mut segment = segment_at(opener, item, false);
    if unreadable(opener) {
        // A value that this reader rejects can be one of a later version there (P1-100).
        segment.framing = FramingChain::of(decode_opener(data, item, REGISTRY_VERSION));
    }
    segment
}

fn segment_at(opener: Opener<'_>, item: WireItem, scanned: bool) -> WireSegment<'_> {
    let (_, head) = opener.state();
    WireSegment {
        opener,
        items: vec![item],
        frames: Vec::new(),
        head,
        end_offset: item.end,
        scanned,
        past_matches: None,
        framing_failure: None,
        resync_refusal: None,
        resumptions: Vec::new(),
        parity_refusal: None,
        anchor: None,
        ordinary: Vec::new(),
        framing: FramingChain::of(opener),
        earlier: parity::Earlier::default(),
        closing_grammar: Vec::new(),
        closing_findings: Vec::new(),
        commits: Ok(CommitReport::default()),
        indexes: Vec::new(),
        authenticated_positions: Vec::new(),
        authenticated_frames: 0,
        authenticity: Authenticity::Unauthenticated,
        parity_findings: Vec::new(),
        parity_patches: Vec::new(),
        fold: None,
        sealed_findings: Vec::new(),
    }
}

fn recovered_segment(offset: usize, value: DecodedResync<'_>) -> WireSegment<'_> {
    segment_at(
        Opener::Resync(Ok(value)),
        WireItem {
            kind: ItemKind::Resync,
            offset,
            end: value.next_offset,
        },
        true,
    )
}

impl<'a> WireSegment<'a> {
    /// Test 2 of the framing test (P1 6.7): the opener is unreadable to a reader of registry
    /// version 1, not to this reader alone.
    const fn opener_loses_framing(&self) -> bool {
        self.framing.is_none()
    }

    /// Records an observed frame: it moves the head and anchor, may count as parity, and joins
    /// the ordinary frames when it is not transparent and has an effective identifier.
    fn observe(&mut self, data: &[u8], item: WireItem, frame: WireFrame<'a>, reader: u64) {
        if let Some(identifier) = frame.link.effective_identifier {
            self.head = Some(identifier);
            self.anchor = None;
        }
        self.remember_parity(data, item, &frame, reader);
        if !frame.transparent && frame.link.effective_identifier.is_some() {
            self.ordinary.push(self.frames.len());
        }
        self.frames.push(frame);
    }

    /// Record `frame`, read at `item`, for condition 6 of P5 6.6 when it is a parity frame whose
    /// link state is not `broken`. A frame whose envelope is as the type states is the frame that
    /// a later registry version can set aside (see [`states_parity_envelope`]); any other parity
    /// frame is judged and counts, whether or not its envelope decodes as a whole.
    fn remember_parity(&mut self, data: &[u8], item: WireItem, frame: &WireFrame<'_>, reader: u64) {
        if frame.frame_type != Some(PARITY) || frame.link.state == LinkState::Broken {
            return;
        }
        let item_data = &data[..item.end];
        let Ok(offsets) = field_offsets(item_data, item.offset) else {
            return;
        };
        self.earlier.remember(
            &item_data[offsets[3]..offsets[4]],
            self.opener.state().0 > reader,
            states_parity_envelope(item_data, &offsets),
        );
    }

    /// Check the closing claims of a finished segment. R20 runs after framing the file.
    fn finish(
        mut self,
        data: &'a [u8],
        capacity: ReadCapacity,
        verifier: &WireVerifier<'_, '_>,
        budget: &mut PayloadBudget,
    ) -> Result<Self, WireWorkStop> {
        verifier.boundary()?;
        let stored_limit = capacity.stored_bytes_per_frame;
        let (registry, identifier) = self.opener.state();
        if let Some(identifier) = identifier {
            let known = registry.min(capacity.registry_version);
            self.closing_findings =
                check_closing(data, &self.items, &self.frames, &self.opener, known);
            verifier.boundary()?;
            match check_prefixes(
                &identifier,
                &self.frames,
                stored_limit,
                registry,
                capacity.registry_version,
            ) {
                Ok((commits, indexes)) => {
                    self.commits = Ok(commits);
                    self.indexes = indexes;
                }
                Err(error) => self.commits = Err(error),
            }
            verifier.boundary()?;
            let verification =
                parity_repair::verify(data, &self, budget, capacity.access == ReadAccess::Whole);
            self.parity_findings = verification.findings;
            self.parity_patches = verification.patches;
        }
        Ok(self)
    }

    /// Verify each signature of each eligible frame (P6 6.2) against `h0`, the frames in ascending
    /// position: the closing phase of a whole read (P7 R20).
    fn verify_signatures(
        &mut self,
        data: &'a [u8],
        h0: &[u8; 32],
        capacity: ReadCapacity,
        verifier: &mut WireVerifier<'_, '_>,
    ) -> Result<(), WireWorkStop> {
        for at in 0..self.frames.len() {
            self.verify_frame(data, h0, capacity, verifier, at, Subject::Final)?;
        }
        Ok(())
    }

    /// Verify each signature of the frame at `at` against `h0` on one subject.
    ///
    /// A frame is eligible when it is ordinary, has an effective identifier, has a `signatures`
    /// field in grammar and has that element within `stored_limit`. Its other fields do not
    /// matter: a frame whose envelope is malformed elsewhere has signature results too.
    ///
    /// A forward read verifies a pending signature on the stored identifier while the link is
    /// broken ([`Subject::Stored`]), and again on the computed identifier once the link heals
    /// ([`Subject::Final`]): a changed subject is a new subject with its own debit (P7 3.8). The
    /// stored pass applies only to a healed frame whose stored identifier differs, and keeps no
    /// result.
    fn verify_frame(
        &mut self,
        data: &'a [u8],
        h0: &[u8; 32],
        capacity: ReadCapacity,
        verifier: &mut WireVerifier<'_, '_>,
        at: usize,
        subject: Subject,
    ) -> Result<(), WireWorkStop> {
        let newer = self.opener.state().0 > capacity.registry_version;
        let frame = &mut self.frames[at];
        let Some(identifier) = frame
            .link
            .effective_identifier
            .filter(|_| !frame.transparent)
        else {
            return Ok(());
        };
        let item = self.items[frame.position];
        let Some((records, size)) = signature_records(data, item, &frame.envelope, newer) else {
            return Ok(());
        };
        if !u64::try_from(size).is_ok_and(|size| size <= capacity.stored_bytes_per_frame) {
            return Ok(());
        }
        if subject == Subject::Stored {
            if capacity.access == ReadAccess::Forward && frame.link.state == LinkState::Healed {
                let stored = match &frame.envelope {
                    Ok(envelope) => Some(*envelope.identifier),
                    Err(_) => field_offsets(&data[..item.end], item.offset)
                        .ok()
                        .and_then(|offsets| stored_identifier(data, offsets[8])),
                };
                if let Some(stored) = stored.filter(|stored| *stored != identifier) {
                    for signature in &records {
                        verify_signature(signature, h0, &stored, verifier)?;
                    }
                }
            }
            return Ok(());
        }
        frame.signatures = records
            .iter()
            .map(|signature| verify_signature(signature, h0, &identifier, verifier))
            .collect::<Result<_, _>>()?;
        Ok(())
    }
}

/// The subject that a signature verification judges (P7 3.8).
#[derive(Clone, Copy, Eq, PartialEq)]
enum Subject {
    /// The stored identifier of a frame whose link is broken.
    Stored,
    /// The effective identifier of the frame at the final link state.
    Final,
}

/// The signature records of a frame item and the encoded size of its `signatures` element.
///
/// Returns `None` when the element is outside the grammar of P6 section 1.
fn signature_records<'a>(
    data: &'a [u8],
    item: WireItem,
    envelope: &Result<Frame<'a>, FrameError>,
    newer: bool,
) -> Option<(Vec<Signature<'a>>, usize)> {
    if let Ok(frame) = envelope {
        return Some((frame.signatures.clone(), frame.encoded_signatures_size));
    }
    let item_data = &data[..item.end];
    let offsets = field_offsets(item_data, item.offset).ok()?;
    let records = Decoder::new(item_data, offsets[9]).signatures(newer).ok()?;
    Some((records, offsets[10] - offsets[9]))
}

#[derive(Clone, Copy)]
struct Boundary {
    offset: usize,
    end: usize,
    failure: Option<FramingReason>,
    examined_end: usize,
    /// The item is refused for its depth (P1 6.3a): `end` is the offset of the first byte of
    /// the first item at depth 1025, and the read ends there.
    refused: bool,
}

impl Boundary {
    /// Whether the item is a complete one that begins as a frame. A refused item has no extent
    /// to read, so it is no witness of a link (P1 6.3a).
    fn is_frame_item(self, data: &[u8]) -> bool {
        self.failure.is_none()
            && !self.refused
            && data[self.offset..self.end].starts_with(&[0x8b, 0x02])
    }
}

/// A recovered run visible at a prefix whose following item ultimately
/// exceeds the forward replay bound. Its P7 2.2 work still counts.
struct Prefix<'a> {
    data: &'a [u8],
    offset: usize,
    count: u64,
    budget: PayloadBudget,
}

struct ItemWalk<'a> {
    data: &'a [u8],
    offset: usize,
    count: u64,
    limit: u64,
    bounded: bool,
    refused: Option<usize>,
    held: VecDeque<Boundary>,
    kept: Option<usize>,
    prefixes: Vec<Prefix<'a>>,
}

impl<'a> ItemWalk<'a> {
    fn new(data: &'a [u8], capacity: ReadCapacity) -> Self {
        Self {
            data,
            offset: 0,
            count: 0,
            limit: capacity.items_per_read,
            bounded: capacity.registry_version >= NESTING_REGISTRY_VERSION,
            refused: None,
            held: VecDeque::new(),
            kept: (capacity.access == ReadAccess::Forward).then(|| {
                usize::try_from(capacity.stored_bytes_per_frame)
                    .unwrap_or(usize::MAX)
                    .saturating_add(RESYNC_MAX)
            }),
            prefixes: Vec::new(),
        }
    }

    fn delimit_to(&mut self, end: usize) -> Option<Boundary> {
        let offset = self.offset;
        if offset >= end || self.count == self.limit {
            return None;
        }
        let (end, failure, examined_end) = match walk_item(
            &self.data[..end],
            offset,
            self.bounded.then_some(NESTING_LIMIT),
        ) {
            Ok(next) => (next, None, next),
            Err(Stop::Depth(_)) if end < self.data.len() => return None,
            Err(Stop::Delimit(torn))
                if torn.reason == FramingReason::TornTail && end < self.data.len() =>
            {
                return None
            }
            Err(Stop::Depth(refused)) => {
                // Nothing after the refused byte is delimited, counted or held.
                self.offset = self.data.len();
                return Some(Boundary {
                    offset,
                    end: refused,
                    examined_end: refused,
                    failure: None,
                    refused: true,
                });
            }
            Err(Stop::Delimit(failure)) => {
                (self.data.len(), Some(failure.reason), failure.examined_end)
            }
        };
        if failure != Some(FramingReason::TornTail) {
            self.count += 1;
        }
        self.offset = end;
        Some(Boundary {
            offset,
            end,
            failure,
            examined_end,
            refused: false,
        })
    }

    /// The next item boundary. The read ends at a refused item (P1 6.3a): no scan and no later
    /// item follows, and [`Self::stop`] reports where.
    fn take(&mut self) -> Option<Boundary> {
        let boundary = self
            .held
            .pop_front()
            .or_else(|| self.delimit_to(self.data.len()))?;
        if boundary.refused {
            self.refused = Some(boundary.end);
            return None;
        }
        Some(boundary)
    }

    fn peek(&mut self) -> Option<Boundary> {
        if self.held.is_empty() {
            if let Some(next) = self.delimit_to(self.data.len()) {
                self.held.push_back(next);
            }
        }
        self.held.front().copied()
    }

    /// The end of a complete lost item is itself a stream point. When the
    /// next item eventually outgrows the kept bytes, retain only the work
    /// of the recovery visible there, charged against a private payload total.
    fn prefix(&mut self, start: usize, end: usize, budget: &PayloadBudget) {
        let data = &self.data[..end];
        let mut budget = budget.clone();
        let Some(Candidate::Accepted { offset, value }) =
            ResyncScanner::new(data).scan(start, end, &mut budget)
        else {
            return;
        };
        if value.next_offset < end {
            self.prefixes.push(Prefix {
                data,
                offset,
                count: self.count.saturating_sub(1),
                budget,
            });
        }
    }

    fn recover(
        &mut self,
        scanner: &mut ResyncScanner<'a>,
        start: usize,
        lost: Boundary,
        budget: &mut PayloadBudget,
        parity: Option<&parity::Segment<'_>>,
    ) -> Option<Candidate<'a>> {
        if lost.failure.is_none() && self.peek().is_some() {
            let end = lost.end.saturating_add(RESYNC_MAX).min(self.data.len());
            while let Some(boundary) = self.delimit_to(end) {
                self.held.push_back(boundary);
            }
        }
        if self.count == self.limit {
            return None;
        }
        let mut start = start;
        // Reading that resumes at a parity frame counts the damaged region and the frame. An
        // incomplete item is not yet counted, so the limit must leave place for both (P1 6.7, THE
        // ORDER, step 4).
        let resumed = if lost.failure == Some(FramingReason::TornTail) {
            2
        } else {
            1
        };
        let mut parity = parity.filter(|_| self.limit - self.count >= resumed);
        if let Some(kept) = self.kept {
            parity = None;
            if lost.failure != Some(FramingReason::UndelimitableInput)
                && lost.end - lost.offset > kept
            {
                return None;
            }
            if start < lost.offset && lost.offset - start >= kept {
                start = lost.offset;
            }
            if lost.failure.is_none()
                && self
                    .held
                    .front()
                    .is_some_and(|next| next.examined_end.saturating_sub(lost.end) > kept)
            {
                self.prefix(start, lost.end, budget);
                return None;
            }
        }
        let outcome = match parity {
            Some(segment) => self.scan_both(scanner, start, lost, budget, segment),
            None => scanner.scan(start, lost.end, budget),
        };
        match outcome.as_ref() {
            Some(Candidate::Accepted { value, .. }) => {
                self.count += 1;
                self.held.clear();
                self.offset = value.next_offset;
            }
            Some(&Candidate::Parity { offset, .. }) => {
                // An incomplete item was not counted; the damaged region counts as one item.
                self.count += u64::from(lost.failure == Some(FramingReason::TornTail));
                self.held.clear();
                self.offset = offset;
            }
            _ => {}
        }
        outcome
    }

    /// Test the candidates of both kinds in one pass in ascending offset (P5 7.2, step 6).
    ///
    /// The resync candidates are tested over their own run, from `start`, and the parity
    /// candidates from the first byte that cannot be delimited. The first candidate that passes
    /// is returned, or the first refusal by the total decoded length.
    fn scan_both(
        &self,
        scanner: &mut ResyncScanner<'a>,
        start: usize,
        lost: Boundary,
        budget: &mut PayloadBudget,
        segment: &parity::Segment<'_>,
    ) -> Option<Candidate<'a>> {
        let mut resync_from = start;
        let mut parity_from = lost.offset;
        loop {
            let found = parity::next_prefix(self.data, parity_from);
            let bound = found.unwrap_or(lost.end);
            if let Some(candidate) = scanner.scan(resync_from, bound, budget) {
                return Some(candidate);
            }
            resync_from = resync_from.max(bound);
            let offset = found?;
            match parity::test(self.data, offset, segment, budget) {
                Verdict::Passed { anchor } => return Some(Candidate::Parity { offset, anchor }),
                Verdict::Refused { length, count } => {
                    return Some(Candidate::ParityRefused {
                        offset,
                        length,
                        count,
                    });
                }
                Verdict::Failed => parity_from = offset + 1,
            }
        }
    }

    fn stop(&self) -> Option<ReadStop> {
        self.refused
            .map(|offset| ReadStop::NestingDepth { offset })
            .or_else(|| {
                (self.count == self.limit && self.offset < self.data.len()).then_some(
                    ReadStop::ItemLimit {
                        offset: self.offset,
                    },
                )
            })
    }
}

pub(super) fn field_offsets(data: &[u8], offset: usize) -> Result<[usize; 11], FramingReason> {
    let mut offsets = [offset + 2; 11];
    for index in 1..offsets.len() {
        offsets[index] = item_end(data, offsets[index - 1])?;
    }
    Ok(offsets)
}

/// Whether the envelope of a parity frame is as the type states, read from the raw fields (P5
/// 6.6, the paragraph on a later version; P5 6.5).
///
/// The first of the conditions of the later-version case. It holds when `critical` is `false`
/// (element 2, byte `f4`), `transparent` is `true` (element 3, byte `f5`), `storage` is the
/// array of the one `uint` `1`, `stored_plain` (element 7), and `signatures` is an empty array
/// (element 10). It reads these four fields and no other, so a frame whose envelope fails
/// elsewhere (a field of another rule, such as `identifier`) is still judged by them.
///
/// A head is read by value. A second form of a head (`81 18 01` for `storage`, `98 00` for
/// `signatures`) has the value the type states and is a field-rule failure that condition 7
/// judges for a frame that 6.6 judges; the later-version case does not judge it (6.6: a frame
/// handled by that paragraph "is not judged by this section", and the case is "only" its five
/// conditions). A field of another major type, a `storage` of another tag and a non-empty
/// `signatures` list are not as the type states.
///
/// `offsets` are the field offsets of the frame item in `data` (see `field_offsets`).
fn states_parity_envelope(data: &[u8], offsets: &[usize; 11]) -> bool {
    data.get(offsets[1]) == Some(&0xf4)
        && data.get(offsets[2]) == Some(&0xf5)
        && is_plain_storage(data, offsets[6])
        && is_empty_array(data, offsets[9])
}

/// Whether the array at `offset` is `[1]` in any head form of its length and its element.
fn is_plain_storage(data: &[u8], offset: usize) -> bool {
    let Ok(array) = read_head(data, offset) else {
        return false;
    };
    let Ok(tag) = read_head(data, array.end) else {
        return false;
    };
    let closed = match array.argument {
        Some(count) => count == 1,
        None => data.get(tag.end) == Some(&0xff),
    };
    array.major == 4 && closed && tag.major == 0 && tag.argument == Some(1)
}

/// Whether the array at `offset` has no element in any head form of its length.
fn is_empty_array(data: &[u8], offset: usize) -> bool {
    let Ok(array) = read_head(data, offset) else {
        return false;
    };
    array.major == 4
        && match array.argument {
            Some(count) => count == 0,
            None => data.get(array.end) == Some(&0xff),
        }
}

fn stored_identifier(data: &[u8], offset: usize) -> Option<[u8; 32]> {
    let mut result = [0; 32];
    let mut used = 0_usize;
    for chunk in byte_chunks(data, offset)? {
        let end = used.checked_add(chunk.len())?;
        result.get_mut(used..end)?.copy_from_slice(chunk);
        used = end;
    }
    (used == 32).then_some(result)
}

#[derive(Clone, Copy)]
struct LinkFields<'a> {
    transparent: bool,
    identity: Option<&'a [u8]>,
    stored: Option<[u8; 32]>,
}

impl<'a> LinkFields<'a> {
    fn inspect(data: &'a [u8], offsets: &[usize; 11], reader: u64) -> Self {
        let mut decoder = Decoder::new(data, offsets[0]);
        Self {
            transparent: data[offsets[2]] == 0xf5,
            identity: decoder
                .frame_identity(None, reader >= STRUCTURAL_REGISTRY_VERSION, reader >= 2)
                .ok()
                .map(|fields| fields.encoded),
            stored: stored_identifier(data, offsets[8]),
        }
    }

    fn computed(self, predecessor: &[u8; 32]) -> Option<[u8; 32]> {
        self.identity
            .map(|encoded| frame_identifier(predecessor, encoded))
    }

    fn matches(self, predecessor: &[u8; 32]) -> bool {
        self.stored.is_some() && self.computed(predecessor) == self.stored
    }
}

/// The stage 1 judgement of an in-order frame of type `parity` (P5 6.6), or `None` for any other
/// frame and for a segment without an identifier.
fn judge_parity(
    frame_type: Option<u64>,
    segment: &WireSegment<'_>,
    envelope: Option<&Frame<'_>>,
    link: LinkState,
    predecessor: &[u8; 32],
    payload: &PayloadState<'_>,
    reader: u64,
) -> Option<Judgement> {
    let (version, identifier) = segment.opener.state();
    match (frame_type, identifier) {
        (Some(PARITY), Some(h0)) => parity::judge(
            envelope,
            link,
            predecessor,
            payload,
            &parity::Segment {
                h0: &h0,
                registry: version,
                earlier: &segment.earlier,
            },
            version > reader,
        ),
        _ => None,
    }
}

/// The link of a frame whose predecessor is `predecessor`, with its healing test (P1 5.1, 5.2). The
/// only witness is the item directly after the frame.
fn frame_link(
    data: &[u8],
    fields: LinkFields<'_>,
    predecessor: &[u8; 32],
    walk: &mut ItemWalk<'_>,
    reader: u64,
) -> Result<FrameLink, FramingReason> {
    let computed = fields.computed(predecessor);
    let state = if computed.is_some() && computed == fields.stored {
        LinkState::Linked
    } else if let Some(identifier) =
        computed.filter(|_| !fields.transparent && fields.stored.is_some())
    {
        let following = walk.peek().filter(|next| next.is_frame_item(data));
        match following {
            Some(next)
                if LinkFields::inspect(data, &field_offsets(data, next.offset)?, reader)
                    .matches(&identifier) =>
            {
                LinkState::Healed
            }
            _ => LinkState::Broken,
        }
    } else {
        LinkState::Broken
    };
    let effective_identifier = if fields.transparent {
        None
    } else if state == LinkState::Healed {
        computed
    } else {
        fields.stored.or(computed)
    };
    Ok(FrameLink {
        state,
        computed_identifier: computed,
        effective_identifier,
    })
}

/// The chain of a segment as a reader of registry version 1 computes it. It decides where framing
/// is lost for every reader (P1 6.7, P1-100), and nothing of it enters the result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FramingChain {
    /// The registry version that the opener states.
    registry: u64,
    /// The predecessor of the next frame, absent when the hash algorithm leaves no link to check.
    predecessor: Option<[u8; 32]>,
    /// Whether the last item is a frame whose link healed.
    healed: bool,
}

/// What this reader found of a frame that the framing test judges.
struct Observed {
    predecessor: [u8; 32],
    link: FrameLink,
    /// Whether the envelope failed before the check of the length against the type.
    malformed: bool,
}

impl FramingChain {
    /// The chain that `opener` begins, or `None` when it is unreadable.
    fn of(opener: Opener<'_>) -> Option<Self> {
        let (registry, predecessor) = opener.state();
        (!unreadable(opener)).then_some(Self {
            registry,
            predecessor,
            healed: false,
        })
    }

    /// Advance the chain over the frame `item`, and return whether the frame fails test 3 of P1
    /// 6.7. `observed` is absent in a segment whose opener this reader finds unreadable. Its link
    /// serves when it holds from the same predecessor, since a reader of version 1 judges fewer
    /// content records.
    fn judge_frame(
        &mut self,
        data: &[u8],
        item: WireItem,
        walk: &mut ItemWalk<'_>,
        observed: Option<&Observed>,
    ) -> Result<bool, FramingReason> {
        let Some(predecessor) = self.predecessor else {
            return Ok(false);
        };
        let link = match observed {
            Some(frame)
                if frame.link.state != LinkState::Broken && frame.predecessor == predecessor =>
            {
                frame.link
            }
            _ => {
                let offsets = field_offsets(data, item.offset)?;
                let fields = LinkFields::inspect(data, &offsets, REGISTRY_VERSION);
                frame_link(data, fields, &predecessor, walk, REGISTRY_VERSION)?
            }
        };
        self.predecessor = link.effective_identifier.or(self.predecessor);
        self.healed = link.state == LinkState::Healed;
        Ok(link.state == LinkState::Broken
            || (observed.is_none_or(|frame| frame.malformed)
                && decode_frame_envelope(data, item.offset, self.registry, REGISTRY_VERSION)
                    .is_err()))
    }
}

/// The payload check of a frame whose envelope decodes. A sealed frame compares its stored bytes
/// whatever `storage` holds (P8 7.2 step 1), and the stored check still runs on a
/// `stored_compressed` one (P1-64).
fn frame_payload<'a>(
    frame: &Frame<'a>,
    segment: &WireSegment<'a>,
    registry: u64,
    budget: &mut PayloadBudget,
) -> PayloadCheck<'a> {
    let fields = PayloadFields::from(frame);
    let fields = if budget.reader_version() >= SEALED_REGISTRY && frame.frame_type == SEALED {
        fields.stored_plain()
    } else {
        refer(fields, segment, Some(frame.frame_type))
    };
    budget.check(&fields, frame.check_storage(), registry)
}

/// The payload fields `fields` of a frame of `frame_type` with the lookup of the target that its
/// storage names, if it names one.
fn refer<'a>(
    fields: PayloadFields<'a>,
    segment: &WireSegment<'a>,
    frame_type: Option<u64>,
) -> PayloadFields<'a> {
    match fields.reference() {
        Some(target) => fields.with_target(resolve_reference(segment, target, frame_type)),
        None => fields,
    }
}

/// Look up the target of a `stored_reference` among the ordinary frames so far (P1-40c): the target
/// is an earlier ordinary frame of the same type that carries its own payload and is linked or
/// healed. An unchecked target payload is the referring frame's own.
fn resolve_reference<'a>(
    segment: &WireSegment<'a>,
    target: u64,
    frame_type: Option<u64>,
) -> ReferenceTarget<'a> {
    let Some(entry) = usize::try_from(target)
        .ok()
        .and_then(|target| segment.ordinary.get(target))
        .and_then(|&at| segment.frames.get(at))
    else {
        return ReferenceTarget::Damaged;
    };
    let direct = entry
        .envelope
        .as_ref()
        .is_ok_and(|frame| !matches!(frame.storage, Storage::Reference { .. }));
    if entry.frame_type != frame_type
        || !direct
        || !matches!(entry.link.state, LinkState::Linked | LinkState::Healed)
    {
        return ReferenceTarget::Damaged;
    }
    match &entry.payload.state {
        PayloadState::Verified(decoded) => ReferenceTarget::Verified(decoded.clone()),
        PayloadState::Deep { .. } => ReferenceTarget::Unchecked(PayloadRefusal::TOO_DEEP),
        PayloadState::Unchecked(refusal) => ReferenceTarget::Unchecked(*refusal),
        PayloadState::Damaged(_) => ReferenceTarget::Damaged,
    }
}

/// Read the frame at `item`, and whether its envelope fails before the check of its length against
/// its type.
fn read_frame<'a>(
    data: &'a [u8],
    item: WireItem,
    segment: &WireSegment<'a>,
    predecessor: &[u8; 32],
    walk: &mut ItemWalk<'a>,
    budget: &mut PayloadBudget,
) -> Result<(WireFrame<'a>, bool), FramingReason> {
    let (registry, reader) = (segment.opener.state().0, budget.reader_version());
    let envelope = decode_frame_envelope(data, item.offset, registry, reader);
    let malformed = envelope.is_err();
    let mut offsets = None;
    let (frame_type, fields) = if let Ok((frame, _)) = &envelope {
        (
            Some(frame.frame_type),
            LinkFields {
                transparent: frame.transparent,
                identity: Some(frame.identity_fields),
                stored: Some(*frame.identifier),
            },
        )
    } else {
        let offsets = offsets.insert(field_offsets(data, item.offset)?);
        let frame_type = Decoder::new(data, offsets[0]).uint().ok();
        (frame_type, LinkFields::inspect(data, offsets, reader))
    };
    let link = frame_link(data, fields, predecessor, walk, reader)?;
    let mut unknown_codec = envelope
        .as_ref()
        .ok()
        .and_then(|(frame, _)| frame.storage.unknown_codec());
    let mut payload = if let Ok((frame, _)) = &envelope {
        frame_payload(frame, segment, registry, budget)
    } else {
        let offsets = offsets.ok_or(FramingReason::UndelimitableInput)?;
        let (stored_matches, input) =
            malformed_payload(data, &offsets, frame_type, (registry, reader));
        match input {
            Ok(input) => {
                unknown_codec = input.unknown_codec();
                let input = refer(input, segment, frame_type);
                budget.check(&input, stored_matches, registry)
            }
            Err(_) => PayloadCheck {
                stored_matches,
                state: PayloadState::Damaged(PayloadDamage::MalformedFields),
                typed_failure: None,
                from_target: false,
            },
        }
    };
    let unknown_type_stops_fold =
        stops_fold(data, registry, reader, frame_type, &envelope, offsets);
    let judgement = judge_parity(
        frame_type,
        segment,
        envelope.as_ref().ok().map(|(frame, _)| frame),
        link.state,
        predecessor,
        &payload.state,
        reader,
    );
    let content = raw_content(data, &envelope, offsets);
    let envelope = envelope.and_then(|(frame, offset)| check_type_length(frame, offset));
    // Nothing of a part is judged for a broken link or for a field rule's `malformed_value`.
    if (link.state == LinkState::Broken || envelope.is_err())
        && payload.holds_too_deep(frame_type, reader)
    {
        payload.refuse_depth();
    }
    Ok((
        WireFrame {
            position: segment.items.len(),
            frame_type,
            transparent: fields.transparent,
            malformed_content: content.filter(|_| envelope.is_err()),
            flags: flag_fields(data, envelope.is_ok(), offsets),
            envelope,
            link,
            payload,
            unknown_codec,
            judgement,
            unknown_type_stops_fold,
            detached: !fields.transparent
                && segment
                    .anchor
                    .is_some_and(|anchor| Some(anchor) != segment.head),
            signatures: Vec::new(),
            sealed: None,
            unread: None,
        },
        malformed,
    ))
}

/// The `content` element of a frame: that of its parsed envelope, or the bytes between the raw
/// field offsets of elements 4 and 5 when the envelope did not parse.
fn raw_content<'a>(
    data: &'a [u8],
    envelope: &Result<(Frame<'a>, usize), FrameError>,
    offsets: Option<[usize; 11]>,
) -> Option<&'a [u8]> {
    match (envelope, offsets) {
        (Ok((frame, _)), _) => Some(frame.content),
        (Err(_), Some(offsets)) => data.get(offsets[3]..offsets[4]),
        (Err(_), None) => None,
    }
}

/// Whether a frame of a type that the reader does not know stops the fold: a critical frame of a
/// type that the reader does not hold, in a segment above the reader's version (P2-59).
fn stops_fold(
    data: &[u8],
    registry: u64,
    reader: u64,
    frame_type: Option<u64>,
    envelope: &Result<(Frame<'_>, usize), FrameError>,
    offsets: Option<[usize; 11]>,
) -> bool {
    registry > reader
        && frame_type.is_some_and(|kind| kind > last_frame_type(reader))
        && match envelope {
            Ok((frame, _)) => frame.critical,
            Err(_) => offsets
                .is_some_and(|raw| data[raw[1]] == 0xf5 && matches!(data[raw[2]], 0xf4 | 0xf5)),
        }
}

fn damage_before(data: &[u8], start: usize, end: usize) -> Option<FramingFailure> {
    if start >= end {
        return None;
    }
    item_end(&data[..end], start)
        .err()
        .map(|reason| FramingFailure {
            reason,
            offset: start,
            length: end - start,
        })
}

fn first_segment<'a>(
    data: &'a [u8],
    walk: &mut ItemWalk<'a>,
    scanner: &mut ResyncScanner<'a>,
    budget: &mut PayloadBudget,
    result: &mut WireRead<'a>,
) -> Option<WireSegment<'a>> {
    if data.is_empty() {
        result.dispatch = Some(Dispatch::Empty);
        return None;
    }
    let Some(first) = walk.take() else {
        result.stop = walk.stop();
        return None;
    };
    result.first_item_length = first.end;
    let mut scope = None;
    if let Some(reason) = first.failure {
        result.stop = Some(ReadStop::Framing(FramingFailure {
            reason,
            offset: 0,
            length: first.end,
        }));
    } else {
        let dispatch = match generation(&data[first.offset..first.end]) {
            Some(Generation::Record(2)) => Dispatch::SecondGeneration,
            Some(Generation::Legacy(1)) => Dispatch::FirstGeneration,
            Some(Generation::Legacy(version) | Generation::Record(version @ 3..)) => {
                Dispatch::UnsupportedGeneration(version)
            }
            _ => Dispatch::NotThisFormat,
        };
        result.dispatch = Some(dispatch);
        match dispatch {
            Dispatch::SecondGeneration => {
                let kind = classify(&data[..first.end], first.offset, |code| {
                    later_kind(code, REGISTRY_VERSION, REGISTRY_VERSION)
                });
                let segment = opener(
                    data,
                    WireItem {
                        kind,
                        offset: first.offset,
                        end: first.end,
                    },
                    budget.reader_version(),
                );
                if !segment.opener_loses_framing() {
                    return Some(segment);
                }
                scope = Some(segment);
            }
            Dispatch::NotThisFormat => {}
            _ => return None,
        }
    }
    match walk.recover(scanner, 0, first, budget, None) {
        Some(Candidate::Accepted { offset, value }) => {
            result.dispatch = Some(Dispatch::SecondGeneration);
            result.stop = None;
            result.prefix_failure = damage_before(data, 0, offset);
            return Some(recovered_segment(offset, value));
        }
        Some(Candidate::Refused { offset, count }) => {
            let refusal = ResyncRefusal {
                position: 0,
                offset,
                length: RESYNC_MAX,
                count,
            };
            if let Some(segment) = &mut scope {
                segment.resync_refusal = Some(refusal);
            } else {
                result.resync_refusal = Some(refusal);
            }
        }
        // Without a parity context the scan makes no parity candidate.
        Some(Candidate::Parity { .. } | Candidate::ParityRefused { .. }) | None => {}
    }
    scope
}

fn unreadable(opener: Opener<'_>) -> bool {
    matches!(opener, Opener::Header(Err(_)) | Opener::Resync(Err(_)))
}

fn end_at_resync(
    segment: &mut WireSegment<'_>,
    data: &[u8],
    lost: Boundary,
    offset: usize,
    reader: u64,
) -> Result<(), FramingReason> {
    if let Some(frame) = segment.frames.last_mut().filter(|frame| {
        frame.position + 1 == segment.items.len() && frame.link.state == LinkState::Healed
    }) {
        let last_item = segment.items[frame.position];
        let stored = stored_identifier(data, field_offsets(data, last_item.offset)?[8]);
        frame.link.state = LinkState::Broken;
        frame.link.effective_identifier = stored;
        if frame.payload.holds_too_deep(frame.frame_type, reader) {
            frame.payload.refuse_depth();
        }
        segment.head = stored;
    }
    segment.end_offset = offset;
    segment.framing_failure = damage_before(data, lost.offset, offset);
    if let Some(failure) = segment.framing_failure {
        match failure.reason {
            FramingReason::TornTail => segment.end_offset = failure.offset,
            FramingReason::UndelimitableInput => segment.items.push(WireItem {
                kind: ItemKind::DamagedRegion,
                offset: failure.offset,
                end: offset,
            }),
        }
    }
    Ok(())
}

fn framing_stop(
    segment: &mut WireSegment<'_>,
    reason: FramingReason,
    offset: usize,
    end: usize,
) -> ReadStop {
    let failure = FramingFailure {
        reason,
        offset,
        length: end - offset,
    };
    segment.framing_failure = Some(failure);
    ReadStop::Framing(failure)
}

/// What the classification of one walk item found.
struct Classified<'a> {
    /// Whether the item cannot continue the current segment.
    lost: bool,
    /// The segment begun by a header or resync opener item.
    begins: Option<WireSegment<'a>>,
    /// The frame read from a frame item.
    observed: Option<WireFrame<'a>>,
    /// The closing-grammar error of an offsets or locator item.
    closing_error: Option<HeaderError>,
    /// The framing chain of the segment after the item.
    framing: Option<FramingChain>,
}

/// Classify the item that `boundary` delimits within the current segment.
///
/// # Errors
///
/// Returns the [`FramingReason`] when a frame item cannot be read.
fn classify_boundary<'a>(
    data: &'a [u8],
    segment: &WireSegment<'a>,
    walk: &mut ItemWalk<'a>,
    budget: &mut PayloadBudget,
    boundary: Boundary,
) -> Result<(WireItem, Classified<'a>), FramingReason> {
    let mut item = WireItem {
        kind: ItemKind::Unchecked,
        offset: boundary.offset,
        end: boundary.end,
    };
    let mut classified = Classified {
        lost: boundary.failure.is_some(),
        begins: None,
        observed: None,
        closing_error: None,
        framing: segment.framing.map(|chain| FramingChain {
            healed: false,
            ..chain
        }),
    };
    if !classified.lost {
        let registry = segment.opener.state().0;
        let reader = budget.reader_version();
        let mut later = false;
        item.kind = classify(&data[..item.end], item.offset, |code| {
            later = true;
            if segment.head.is_none() {
                ItemKind::Unknown(code)
            } else {
                later_kind(code, registry, reader)
            }
        });
        classified.lost = match item.kind {
            ItemKind::Header | ItemKind::Resync => {
                let next = classified.begins.insert(opener(data, item, reader));
                next.opener_loses_framing()
            }
            // A kind that is not registered loses the framing at version 1 only (P1-100).
            ItemKind::Malformed(_) => !later || registry <= REGISTRY_VERSION,
            ItemKind::Frame => {
                let observed = if let Some(head) = segment.head {
                    let predecessor = segment.anchor.unwrap_or(head);
                    let (frame, malformed) =
                        read_frame(data, item, segment, &predecessor, walk, budget)?;
                    let link = classified.observed.insert(frame).link;
                    Some(Observed {
                        predecessor,
                        link,
                        malformed,
                    })
                } else {
                    None
                };
                match &mut classified.framing {
                    Some(chain) => chain.judge_frame(data, item, walk, observed.as_ref())?,
                    None => false,
                }
            }
            ItemKind::Offsets | ItemKind::Locator
                if segment
                    .framing
                    .is_some_and(|chain| chain.predecessor.is_some()) =>
            {
                let error = check_closing_grammar(data, item).err();
                classified.closing_error = error.filter(|_| segment.head.is_some());
                error.is_some()
            }
            _ => false,
        };
    }
    Ok((item, classified))
}

/// Recover from a lost item by scanning for the next resync opener or parity frame.
///
/// A refused candidate is recorded on `segment` and yields `None`. An accepted
/// resync candidate ends `segment` at the lost boundary and is returned so that the
/// caller starts the next segment from it. A parity candidate that passes keeps the
/// segment: the bytes before it become one damaged region item, the segment records its
/// `anchor` as the predecessor of the next ordinary frame, and the candidate is returned
/// so that the caller reads on from it.
///
/// # Errors
///
/// Returns the [`FramingReason`] when the accepted opener cannot end `segment`.
fn recover_lost_item<'a>(
    segment: &mut WireSegment<'a>,
    walk: &mut ItemWalk<'a>,
    scanner: &mut ResyncScanner<'a>,
    budget: &mut PayloadBudget,
    boundary: Boundary,
    data: &'a [u8],
) -> Result<Option<Candidate<'a>>, FramingReason> {
    let previous_healed = segment.framing.is_some_and(|chain| chain.healed);
    let start = if previous_healed {
        boundary.offset
    } else {
        segment
            .items
            .last()
            .map_or(boundary.offset, |item| item.offset + 1)
    };
    let (registry, opener) = segment.opener.state();
    let scans_parity = boundary.failure.and(opener);
    let context = scans_parity.as_ref().map(|h0| parity::Segment {
        h0,
        registry,
        earlier: &segment.earlier,
    });
    match walk.recover(scanner, start, boundary, budget, context.as_ref()) {
        Some(candidate @ Candidate::Accepted { offset, .. }) => {
            end_at_resync(segment, data, boundary, offset, budget.reader_version())?;
            Ok(Some(candidate))
        }
        Some(candidate @ Candidate::Parity { offset, anchor }) => {
            segment.resumptions.push(FramingFailure {
                reason: FramingReason::UndelimitableInput,
                offset: boundary.offset,
                length: offset - boundary.offset,
            });
            segment.items.push(WireItem {
                kind: ItemKind::DamagedRegion,
                offset: boundary.offset,
                end: offset,
            });
            segment.end_offset = offset;
            segment.anchor = Some(anchor);
            if let Some(chain) = &mut segment.framing {
                chain.predecessor = Some(anchor);
                chain.healed = false;
            }
            Ok(Some(candidate))
        }
        Some(Candidate::ParityRefused {
            offset,
            length,
            count,
        }) => {
            segment.parity_refusal = Some(ResyncRefusal {
                position: segment.items.len(),
                offset,
                length,
                count,
            });
            Ok(None)
        }
        Some(Candidate::Refused { offset, count }) => {
            let position = segment.items.len() - usize::from(offset < boundary.offset);
            segment.resync_refusal = Some(ResyncRefusal {
                position,
                offset,
                length: RESYNC_MAX,
                count,
            });
            Ok(None)
        }
        None => Ok(None),
    }
}

/// Read whole-input wire observations, including resync at lost framing.
///
/// A scanned opener is admitted by the same decoded byte budget as frames.
/// The original item positions are held even when a candidate starts inside
/// the complete item before the failure.
///
/// Framing damage before an accepted resync opener is not in `stop`. It is
/// reported on the segment (`framing_failure`, with a `DamagedRegion` item) or,
/// before the first segment, in `prefix_failure`. Refused candidates are in
/// `resync_refusal`. `stop` is set only when no candidate resumes the read.
#[must_use]
pub fn read_wire(data: &[u8], capacity: ReadCapacity) -> WireRead<'_> {
    read_wire_with_keys(data, capacity, &HeldKeys::default())
}

/// Read whole-input wire observations as [`read_wire`] does, verifying signatures.
///
/// Each signature of each eligible frame gets its outcome in [`WireFrame::signatures`],
/// judged against `keys` by the procedure of P6 section 6.2. A frame with no effective
/// identifier, a transparent frame and a frame of a segment whose opener has no identifier
/// have no results.
#[must_use]
pub fn read_wire_with_keys<'a>(
    data: &'a [u8],
    capacity: ReadCapacity,
    keys: &HeldKeys,
) -> WireRead<'a> {
    read_wire_with_work(data, capacity, keys.as_slice(), u64::MAX, None).unwrap_or_else(|stop| {
        WireRead {
            stop: Some(ReadStop::Work(stop)),
            ..WireRead::default()
        }
    })
}

/// Read a whole file under a P7 cryptographic credit. Supply the held keys as offered,
/// including repeated entries. The reader admits them before examining the input.
///
/// # Errors
///
/// Returns the first cryptographic budget refusal or observed cancellation, with no
/// partial observations. The signal is checked before each debit and at stage boundaries.
pub fn read_wire_with_work<'a>(
    data: &'a [u8],
    capacity: ReadCapacity,
    held_keys: &[HeldKey],
    cryptographic_units: u64,
    cancelled: Option<&dyn Fn() -> bool>,
) -> Result<WireRead<'a>, WireWorkStop> {
    read_wire_with_trust(
        data,
        capacity,
        &[],
        held_keys,
        cryptographic_units,
        cancelled,
    )
}

/// Read a whole file with trusted identifiers and held keys as offered, including repeats.
/// P7 charges each trusted identifier and its list ordering before admitting any held key.
/// A valid signature authenticates only under the carrier and trust rules of P6 section 7.
///
/// # Errors
///
/// Returns the first cryptographic budget refusal or observed cancellation in place of the read.
pub fn read_wire_with_trust<'a>(
    data: &'a [u8],
    capacity: ReadCapacity,
    trusted_keys: &[[u8; 32]],
    held_keys: &[HeldKey],
    cryptographic_units: u64,
    cancelled: Option<&dyn Fn() -> bool>,
) -> Result<WireRead<'a>, WireWorkStop> {
    let inputs = KeyInputs {
        trusted_keys,
        held_keys,
        ..KeyInputs::default()
    };
    read_admitted::<Unlabelled>(data, capacity, &inputs, cryptographic_units, cancelled)
}

/// Why a read with typed key inputs could not run.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadInputError {
    /// A sealing input is offered to a read that declares registry version `1`, which has no
    /// `sealing_input` (P7 2.2).
    SealingInputBelowRegistry {
        /// The registry version that the read declares.
        registry_version: u64,
    },
    /// A debit failed or the caller's signal was observed.
    Stopped(WireWorkStop),
    /// The labelling reached a state that its algorithm rules out. The read has no result, and the
    /// failure is an engine defect, not a stop of the work budget.
    Labelling {
        /// The invariant that broke.
        invariant: &'static str,
    },
}

impl From<fold::FoldFailure> for ReadInputError {
    fn from(failure: fold::FoldFailure) -> Self {
        match failure {
            fold::FoldFailure::Stopped(stopped) => Self::Stopped(stopped.into()),
            fold::FoldFailure::Invariant(invariant) => Self::Labelling { invariant },
        }
    }
}

impl From<WireWorkStop> for ReadInputError {
    fn from(stop: WireWorkStop) -> Self {
        Self::Stopped(stop)
    }
}

impl std::fmt::Display for ReadInputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SealingInputBelowRegistry { registry_version } => write!(
                f,
                "a sealing input is offered to a read of registry version {registry_version}, \
                 which has none"
            ),
            Self::Stopped(stop) => stop.fmt(f),
            Self::Labelling { invariant } => write!(f, "labelling invariant broken: {invariant}"),
        }
    }
}

impl std::error::Error for ReadInputError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Stopped(stop) => Some(stop),
            Self::SealingInputBelowRegistry { .. } | Self::Labelling { .. } => None,
        }
    }
}

/// Read a whole file with every key input of the reader: the trusted identifiers, the held keys
/// and the sealing input of P8 section 4.4, each as offered, including repeats.
///
/// The work budget of P7 section 2.2 is debited for the key inputs before any byte is read. The
/// debits then follow the access of `capacity`. A whole read runs the content phase segment by
/// segment (the opening of its sealed frames, P8 7.2, then its own fold, R15), the fold of the file
/// (R18), and the signatures of each segment in file order (R20). A forward read runs no labelling
/// and decides the frames of each segment in order: at each boundary the openings, then the
/// signature verifications in frame order, the changed subject of a healed frame before the first
/// subject of the frame that heals it (P7 3.8).
///
/// The other reading functions are wire-level: they run the same phases without the labelling, so
/// they leave [`WireSegment::fold`] and [`WireRead::file_fold`] unset.
///
/// A sealing input that is not valid (P8 4.4) is returned as [`WireRead::sealing_refused`] and
/// leaves no segment.
///
/// ```
/// use gmeow_gts::v2::{
///     reader::{read_wire_with_inputs, ReadCapacity},
///     signature::KeyInputs,
///     writer::SegmentWriter,
///     Header,
/// };
///
/// let mut writer = SegmentWriter::new(Header::default())?;
/// writer.commit()?;
/// let bytes = writer.into_bytes();
/// let read = read_wire_with_inputs(
///     &bytes,
///     ReadCapacity::default(),
///     &KeyInputs::default(),
///     u64::MAX,
///     None,
/// )?;
/// assert_eq!(read.segments.len(), 1);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// # Errors
///
/// Returns [`ReadInputError::SealingInputBelowRegistry`] when `inputs` holds a sealing key and
/// `capacity` declares a registry version below `2`, and otherwise the first budget refusal or
/// observed cancellation in place of the read.
pub fn read_wire_with_inputs<'a>(
    data: &'a [u8],
    capacity: ReadCapacity,
    inputs: &KeyInputs<'_>,
    cryptographic_units: u64,
    cancelled: Option<&dyn Fn() -> bool>,
) -> Result<WireRead<'a>, ReadInputError> {
    let offered =
        !inputs.sealing.segment_keys.is_empty() || !inputs.sealing.recipient_keys.is_empty();
    if offered && capacity.registry_version < SEALED_REGISTRY {
        return Err(ReadInputError::SealingInputBelowRegistry {
            registry_version: capacity.registry_version,
        });
    }
    read_admitted::<fold::Folds>(data, capacity, inputs, cryptographic_units, cancelled)
}

/// The labelling phases of a whole read (P7 R15 and R18). The wire-level readers observe frames,
/// signatures and sealed frames and run none ([`Unlabelled`]); [`read_wire_with_inputs`] runs the
/// folds ([`fold::Folds`]).
trait Labelling {
    /// Why a phase ends without its outcome.
    type Failure: From<WireWorkStop>;

    /// The phases of `read`, once its wire phase is done.
    fn begin(read: &WireRead<'_>, capacity: ReadCapacity) -> Self;

    /// The own fold of the segment at `ordinal` (R15).
    fn own(
        &mut self,
        read: &mut WireRead<'_>,
        ordinal: usize,
        work: &mut crate::v2::budget::WorkBudget<'_>,
    ) -> Result<(), Self::Failure>;

    /// The fold of the file (R18).
    fn file(
        &mut self,
        read: &mut WireRead<'_>,
        work: &mut crate::v2::budget::WorkBudget<'_>,
    ) -> Result<(), Self::Failure>;

    /// The weight of the labelled lines of the folds labelled so far, in bytes.
    fn labelled_bytes(&self) -> u64;
}

/// No labelling: the wire-level readers leave [`WireSegment::fold`] and [`WireRead::file_fold`]
/// unset, and have no failure beyond a stop of the work budget.
struct Unlabelled;

impl Labelling for Unlabelled {
    type Failure = WireWorkStop;

    fn begin(_read: &WireRead<'_>, _capacity: ReadCapacity) -> Self {
        Self
    }

    fn own(
        &mut self,
        _read: &mut WireRead<'_>,
        _ordinal: usize,
        _work: &mut crate::v2::budget::WorkBudget<'_>,
    ) -> Result<(), WireWorkStop> {
        Ok(())
    }

    fn file(
        &mut self,
        _read: &mut WireRead<'_>,
        _work: &mut crate::v2::budget::WorkBudget<'_>,
    ) -> Result<(), WireWorkStop> {
        Ok(())
    }

    fn labelled_bytes(&self) -> u64 {
        0
    }
}

impl Labelling for fold::Folds {
    type Failure = ReadInputError;

    fn begin(read: &WireRead<'_>, capacity: ReadCapacity) -> Self {
        Self::new(read, capacity)
    }

    fn own(
        &mut self,
        read: &mut WireRead<'_>,
        ordinal: usize,
        work: &mut crate::v2::budget::WorkBudget<'_>,
    ) -> Result<(), ReadInputError> {
        Ok(Self::own(self, read, ordinal, work)?)
    }

    fn file(
        &mut self,
        read: &mut WireRead<'_>,
        work: &mut crate::v2::budget::WorkBudget<'_>,
    ) -> Result<(), ReadInputError> {
        Ok(Self::file(self, read, work)?)
    }

    fn labelled_bytes(&self) -> u64 {
        Self::labelled_bytes(self)
    }
}

fn read_admitted<'a, L: Labelling>(
    data: &'a [u8],
    capacity: ReadCapacity,
    inputs: &KeyInputs<'_>,
    cryptographic_units: u64,
    cancelled: Option<&dyn Fn() -> bool>,
) -> Result<WireRead<'a>, L::Failure> {
    let mut verifier = match WireVerifier::admit(
        inputs,
        capacity.labelling_units,
        cryptographic_units,
        cancelled,
        capacity.registry_version,
    )? {
        Admission::Admitted(verifier) => *verifier,
        Admission::Refused(refusal) => {
            return Ok(WireRead {
                sealing_refused: Some(refusal),
                ..WireRead::default()
            })
        }
    };
    verifier.boundary()?;
    let mut walk = ItemWalk::new(data, capacity);
    let (mut result, mut budget) =
        read_segments(&mut walk, capacity, &verifier, PayloadBudget::new(capacity))?;
    verifier.boundary()?;
    let mut labelled_bytes = 0;
    match capacity.access {
        ReadAccess::Whole => {
            read_past(&mut result, data, capacity);
            let mut labelling = L::begin(&result, capacity);
            whole_phases(
                &mut result,
                data,
                capacity,
                &mut verifier,
                &mut budget,
                &mut labelling,
            )?;
            labelled_bytes = labelling.labelled_bytes();
        }
        ReadAccess::Forward => {
            for prefix in walk.prefixes {
                let mut prior = ItemWalk::new(prefix.data, capacity);
                prior.offset = prefix.offset;
                prior.count = prefix.count;
                let (mut visible, mut held) =
                    read_segments(&mut prior, capacity, &verifier, prefix.budget)?;
                forward_phases(
                    &mut visible,
                    prefix.data,
                    capacity,
                    &mut verifier,
                    &mut held,
                )?;
            }
            read_past(&mut result, data, capacity);
            forward_phases(&mut result, data, capacity, &mut verifier, &mut budget)?;
        }
    }
    verifier.boundary()?;
    result.repaired_copy = repaired_copy(data, &result.segments);
    verifier.boundary()?;
    let (_, work) = verifier.sealing_and_work();
    result.usage = ReadUsage {
        items: walk.count,
        decoded_bytes: budget.total(),
        labelled_bytes,
        labelling_units: capacity
            .labelling_units
            .saturating_sub(work.remaining(crate::v2::budget::Resource::Labelling)),
        cryptographic_units: cryptographic_units
            .saturating_sub(work.remaining(crate::v2::budget::Resource::Cryptographic)),
    };
    Ok(result)
}

/// The past check of each resync item (P7 1.2, `opener.past`): the unit digest of the bytes
/// `[p - offset, p)` before the item at place `p`. Under the access `forward` an item whose
/// `offset` differs from `p` is not checked. The bytes hashed are kept in a past count of their
/// own: an item whose range begins at the byte at which an earlier checked item's range begins
/// extends that item's hash, and charges only the bytes beyond it. The first item that would
/// bring the count above `decoded_bytes_per_read`, and every later one, is not checked.
fn read_past(read: &mut WireRead<'_>, data: &[u8], capacity: ReadCapacity) {
    let mut running: std::collections::HashMap<usize, (blake3::Hasher, usize)> =
        std::collections::HashMap::new();
    let mut counted = 0u64;
    for segment in &mut read.segments {
        let Opener::Resync(Ok(opener)) = segment.opener else {
            continue;
        };
        let Some(expected) = opener.past else {
            continue;
        };
        let end = segment.items[0].offset;
        let Some(start) = usize::try_from(opener.claimed_offset)
            .ok()
            .and_then(|offset| end.checked_sub(offset))
        else {
            continue;
        };
        if opener.identifier.is_none() || (capacity.access == ReadAccess::Forward && start != 0) {
            continue;
        }
        let held = running.get(&start).map_or(start, |&(_, hashed)| hashed);
        let charge = (end - held) as u64;
        let Some(total) = counted
            .checked_add(charge)
            .filter(|&total| total <= capacity.decoded_bytes_per_read)
        else {
            break;
        };
        counted = total;
        let (digest, upto) = running.entry(start).or_insert_with(|| {
            (
                blake3::Hasher::new_derive_key(super::attachments::UNIT_CONTEXT),
                start,
            )
        });
        digest.update(&data[*upto..end]);
        *upto = end;
        segment.past_matches = Some(digest.finalize().as_bytes() == expected);
    }
}

/// The opening state of one read: the failed openings of each segment key within the read (P8-37).
type FailedOpenings = std::collections::HashMap<[u8; 32], u64>;

/// The opening of a read over the credit and the sealing input of `verifier`.
fn opening<'r, 'w>(
    verifier: &'r mut WireVerifier<'_, 'w>,
    budget: &'r mut PayloadBudget,
    failed: &'r mut FailedOpenings,
    capacity: ReadCapacity,
) -> Opening<'r, 'w> {
    let (sealing, work) = verifier.sealing_and_work();
    Opening {
        sealing,
        work,
        payload_budget: budget,
        decoded_bytes_per_frame: capacity.decoded_bytes_per_frame,
        failed,
    }
}

/// The phases of a whole read after the wire phase, in the order of P7 section 3: the content phase
/// of each segment in file order (the opening of its sealed frames, then its own fold), the fold of
/// the file, and the closing phase of each segment in file order (its signatures).
fn whole_phases<'a, L: Labelling>(
    result: &mut WireRead<'a>,
    data: &'a [u8],
    capacity: ReadCapacity,
    verifier: &mut WireVerifier<'_, '_>,
    budget: &mut PayloadBudget,
    folds: &mut L,
) -> Result<(), L::Failure> {
    let mut failed = FailedOpenings::new();
    for ordinal in 0..result.segments.len() {
        let mut opening = opening(verifier, budget, &mut failed, capacity);
        open_segment(&mut opening, &mut result.segments[ordinal]).map_err(WireWorkStop::from)?;
        let (_, work) = verifier.sealing_and_work();
        folds.own(result, ordinal, work)?;
    }
    let (_, work) = verifier.sealing_and_work();
    folds.file(result, work)?;
    for segment in &mut result.segments {
        verifier.boundary()?;
        if let Some(identifier) = segment.opener.state().1 {
            segment.verify_signatures(data, &identifier, capacity, verifier)?;
            segment.finish_authentication(verifier, capacity.registry_version);
        }
    }
    Ok(())
}

/// The phases of a forward read after the wire phase: no labelling (P7 2.2 and 3.7), and for each
/// segment in file order the decision of its frames in position order (P7 3.8).
///
/// At the boundary of a frame the openings of the boundary come first (R11), then its signature
/// verifications in frame order (R20). A frame whose link healed is first verified on its stored
/// identifier, after its own opening. Its verification on the computed identifier is taken at the
/// boundary of the next item, which heals it: after the opening of the frame at that boundary, if
/// it is a frame, and before the first verification of that frame.
fn forward_phases<'a>(
    result: &mut WireRead<'a>,
    data: &'a [u8],
    capacity: ReadCapacity,
    verifier: &mut WireVerifier<'_, '_>,
    budget: &mut PayloadBudget,
) -> Result<(), WireWorkStop> {
    let mut failed = FailedOpenings::new();
    for segment in &mut result.segments {
        verifier.boundary()?;
        let h0 = segment.opener.state().1;
        let mut open = SegmentOpening::begin(segment, budget.reader_version());
        // The healed frame whose verification on the computed identifier waits for the next item.
        let mut healing: Option<usize> = None;
        for at in 0..segment.frames.len() {
            let adjacent = healing.is_some_and(|earlier| {
                segment.frames[earlier].position + 1 == segment.frames[at].position
            });
            if !adjacent {
                if let (Some(h0), Some(earlier)) = (&h0, healing.take()) {
                    segment.verify_frame(data, h0, capacity, verifier, earlier, Subject::Final)?;
                }
            }
            if let Some(open) = &mut open {
                let mut opening = opening(verifier, budget, &mut failed, capacity);
                open.frame(&mut opening, segment, at)?;
            }
            if let Some(h0) = &h0 {
                if let Some(earlier) = healing.take() {
                    segment.verify_frame(data, h0, capacity, verifier, earlier, Subject::Final)?;
                }
                if segment.frames[at].link.state == LinkState::Healed {
                    segment.verify_frame(data, h0, capacity, verifier, at, Subject::Stored)?;
                    healing = Some(at);
                } else {
                    segment.verify_frame(data, h0, capacity, verifier, at, Subject::Final)?;
                }
            }
        }
        if let (Some(h0), Some(earlier)) = (&h0, healing) {
            segment.verify_frame(data, h0, capacity, verifier, earlier, Subject::Final)?;
        }
        if let Some(open) = open {
            open.finish(segment);
        }
        if h0.is_some() {
            segment.finish_authentication(verifier, capacity.registry_version);
        }
    }
    Ok(())
}

fn read_segments<'a>(
    walk: &mut ItemWalk<'a>,
    capacity: ReadCapacity,
    verifier: &WireVerifier<'_, '_>,
    mut budget: PayloadBudget,
) -> Result<(WireRead<'a>, PayloadBudget), WireWorkStop> {
    let data = walk.data;
    let mut result = WireRead {
        input_length: data.len(),
        input: data,
        reader_registry: capacity.registry_version,
        formed_bytes_per_read: capacity.formed_bytes_per_read,
        rebuilt_bytes_per_read: capacity.rebuilt_bytes_per_read,
        ..WireRead::default()
    };
    let mut scanner = ResyncScanner::new(data);
    let Some(mut segment) = first_segment(data, walk, &mut scanner, &mut budget, &mut result)
    else {
        return Ok((result, budget));
    };
    while let Some(boundary) = walk.take() {
        let (mut item, classified) =
            match classify_boundary(data, &segment, walk, &mut budget, boundary) {
                Ok(classified) => classified,
                Err(reason) => {
                    result.stop = Some(framing_stop(
                        &mut segment,
                        reason,
                        boundary.offset,
                        data.len(),
                    ));
                    break;
                }
            };
        let Classified {
            lost,
            begins,
            observed,
            closing_error,
            framing,
        } = classified;
        if lost {
            match recover_lost_item(
                &mut segment,
                walk,
                &mut scanner,
                &mut budget,
                boundary,
                data,
            ) {
                Ok(Some(Candidate::Accepted { offset, value })) => {
                    result
                        .segments
                        .push(segment.finish(data, capacity, verifier, &mut budget)?);
                    segment = recovered_segment(offset, value);
                    continue;
                }
                Ok(Some(Candidate::Parity { .. })) => continue,
                Ok(_) => {}
                Err(reason) => {
                    result.stop = Some(framing_stop(
                        &mut segment,
                        reason,
                        boundary.offset,
                        data.len(),
                    ));
                    break;
                }
            }
        }
        if let Some(reason) = boundary.failure {
            result.stop = Some(framing_stop(
                &mut segment,
                reason,
                boundary.offset,
                boundary.end,
            ));
            break;
        }
        if let Some(next) = begins {
            segment.end_offset = item.offset;
            result
                .segments
                .push(segment.finish(data, capacity, verifier, &mut budget)?);
            segment = next;
            continue;
        }
        if let Some(frame) = observed {
            segment.observe(data, item, frame, budget.reader_version());
        }
        if let Some(error) = closing_error {
            segment.closing_grammar.push((segment.items.len(), error));
        }
        if segment.opener.state().1.is_none() {
            item.kind = ItemKind::Unchecked;
        }
        segment.framing = framing;
        segment.end_offset = item.end;
        segment.items.push(item);
    }
    result.stop = result.stop.or_else(|| walk.stop());
    result
        .segments
        .push(segment.finish(data, capacity, verifier, &mut budget)?);
    Ok((result, budget))
}
