// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The units and values of a whole read (P4 6; P7 `R14`): the unit index of a segment, the charge
//! of each `value` declaration to the total rebuilt length of the read, its rebuild and its
//! rebuild state, and the outcome of each pair of a digest and a length for the terms that name
//! it (P3 2.6).

use std::collections::{HashMap, HashSet};

use super::{ResultError, WireFrame, WireSegment, Writer};
use crate::v2::{
    attachments::{
        decode_attachment, decode_pack, named_units, unit_digest, Attachment, Reference, BLOB,
        CHUNK, PACK, UNIT_CONTEXT, VALUE,
    },
    index::before_stop,
    rdf::valid_utf8,
    reader::{LinkState, PayloadState},
    sealing::{InnerDetail, InnerFrame, SealedOutcome},
    HeaderError,
};

/// The step UNITS AND VALUES of the reader procedure (P7 `R14`).
pub(super) const UNITS_STEP: u8 = 14;
/// The codes of the findings `damaged_frame`, `missing_dependency`, `exceeds_capacity` and
/// `unreferenced_unit` (P2, section 6.1).
pub(super) const DAMAGED_FRAME: u64 = 13;
const MISSING_DEPENDENCY: u64 = 19;
const EXCEEDS_CAPACITY: u64 = 20;
pub(super) const UNREFERENCED_UNIT: u64 = 44;
/// The reasons `payload_digest`, `blob_length`, `blob_digest`, `chunk` and `total_rebuilt` (P2).
pub(super) const PAYLOAD_DIGEST: u64 = 12;
const BLOB_LENGTH: u64 = 14;
const BLOB_DIGEST: u64 = 15;
const CHUNK_REASON: u64 = 24;
const TOTAL_REBUILT: u64 = 89;

/// The rebuild state of one declaration that the total rebuilt length charges (P2, `rebuild_state`;
/// P4 6.3).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Rebuilt {
    /// Step 4 of P4 6.2.
    Verified,
    /// The reason of the one finding that P4 6.2 gives the declaration.
    Incomplete(u64),
    /// Refused by the total rebuilt length of the read.
    Refused,
    /// The access of the read runs no rebuild.
    NotRun,
}

impl Rebuilt {
    /// The least integrity that the state leaves its segment (P7 1.3, INTEGRITY): `damaged` (3)
    /// for a rebuild that fails with `damaged_frame`, `intact_unchecked` (2) for a declaration
    /// that is not rebuilt, and no bound otherwise; `missing_dependency` is no damage (P4-40).
    pub(super) fn integrity(self) -> u8 {
        match self {
            Self::Incomplete(BLOB_LENGTH | BLOB_DIGEST) => 3,
            Self::Refused | Self::NotRun => 2,
            Self::Verified | Self::Incomplete(_) => 0,
        }
    }

    pub(super) fn write(self, writer: &mut Writer) -> Result<(), ResultError> {
        match self {
            Self::Verified => {
                writer.array(1)?;
                writer.uint(1);
            }
            Self::Incomplete(reason) => {
                writer.array(2)?;
                writer.uint(2);
                writer.uint(reason);
            }
            Self::Refused => {
                writer.array(1)?;
                writer.uint(3);
            }
            Self::NotRun => {
                writer.array(1)?;
                writer.uint(4);
            }
        }
        Ok(())
    }
}

/// What the candidates of one pair that stand so far give a term that names the pair (P3 2.6).
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Pair {
    /// The value used: whether some candidate rebuilds, and then whether its octets are valid
    /// `UTF-8`.
    pub(super) used: Option<bool>,
}

/// The values of a read: the total rebuilt length kept so far and the candidates of each pair, in
/// file order.
#[derive(Default)]
pub(super) struct Values {
    /// The `rebuilt_bytes_per_read` of the read.
    pub(super) limit: u64,
    charged: u64,
    /// A declaration of the read was refused: every later one is (P4-57).
    pub(super) refused: bool,
    pairs: HashMap<Reference, Pair>,
}

impl Values {
    /// The total rebuilt length that the read has admitted, in bytes.
    pub(super) fn charged(&self) -> u64 {
        self.charged
    }

    /// The candidates of `pair` that stand before the point the read has reached, or `None` when
    /// no declaration provides it.
    pub(super) fn pair(&self, pair: &Reference) -> Option<Pair> {
        self.pairs.get(pair).copied()
    }
}

/// The location of a unit in its segment: the position of its frame and the range of its bytes in
/// the decoded payload of the frame, the whole payload or the body of a member of a pack (P4 6.1).
pub(super) type Location = (usize, std::ops::Range<usize>);

/// The unit index of one segment, as far as the read has reached (P4 6.1), and the pairs that a
/// verified declaration of the segment provides for its own fold.
#[derive(Default)]
pub(super) struct Units {
    /// The location of the first verified unit of each digest.
    verified: HashMap<[u8; 32], Location>,
    /// The digests that the entries of the folded recipes and values of the segment name, and the
    /// units of its folded `blob` frames and members (P4-41).
    referenced: Option<HashSet<[u8; 32]>>,
    /// The pairs that a verified declaration of the segment provides, for its own fold.
    own: HashSet<Reference>,
    /// The unit digests that only the opened sealed packs of the segment hold (P8 8.2).
    sealed_only: Option<HashSet<[u8; 32]>>,
}

impl Units {
    /// Whether a verified declaration of the segment provides `pair` for its own fold (P3 5.1,
    /// WHICH FOLD).
    pub(super) fn own(&self, pair: &Reference) -> bool {
        self.own.contains(pair)
    }

    /// The locations of the verified units that `entries` name, in order, or `None` when one of
    /// them has no verified unit in the segment (P4 6.2).
    pub(super) fn locations(&self, entries: &[Reference]) -> Option<Vec<Location>> {
        entries
            .iter()
            .map(|entry| self.verified.get(&entry.digest).cloned())
            .collect()
    }

    /// Take in the unit of a folded `chunk` or `blob` frame at `position`, or of such a member of
    /// a folded pack there: it is verified when its bytes hash to its digest (P4-5, P4-24), and a `chunk` whose
    /// digest nothing folded in the segment names is `unreferenced_unit` (P4-41). Returns the findings,
    /// with the integrity they give.
    pub(super) fn unit(
        &mut self,
        segment: &WireSegment<'_>,
        newer: bool,
        position: usize,
        unit: &Attachment<'_>,
    ) -> UnitFindings {
        let digest = unit.reference.digest;
        let damaged = unit_digest(unit.bytes) != digest;
        if !damaged {
            self.verified
                .entry(digest)
                .or_insert((position, unit.offset..unit.offset + unit.bytes.len()));
        }
        let unreferenced = unit.kind != BLOB && !self.referenced(segment, newer).contains(&digest);
        UnitFindings {
            damaged,
            unreferenced,
        }
    }

    fn referenced(&mut self, segment: &WireSegment<'_>, newer: bool) -> &HashSet<[u8; 32]> {
        self.referenced
            .get_or_insert_with(|| named_units(&segment.frames, newer))
    }

    /// Take in the verified `chunk` and `blob` members of the sealed pack that an opened sealed
    /// frame at `position` holds, exactly as the members of a clear pack (P8-40). The opening has
    /// already given their `damaged_frame` and `unreferenced_unit` findings.
    pub(super) fn sealed(&mut self, position: usize, members: &[Attachment<'_>]) {
        for unit in members.iter().filter(|member| member.kind <= BLOB) {
            if unit_digest(unit.bytes) == unit.reference.digest {
                self.verified
                    .entry(unit.reference.digest)
                    .or_insert((position, unit.offset..unit.offset + unit.bytes.len()));
            }
        }
    }

    /// Whether an entry of `declaration` names a unit that only the opened sealed packs of the
    /// segment hold (P8-42): no clear `chunk` or `blob` frame and no member of a clear pack holds
    /// it.
    pub(super) fn names_sealed_only(
        &mut self,
        segment: &WireSegment<'_>,
        newer: bool,
        declaration: &Attachment<'_>,
    ) -> bool {
        let sealed_only = self
            .sealed_only
            .get_or_insert_with(|| sealed_only(before_stop(&segment.frames, newer)));
        declaration
            .entries
            .iter()
            .any(|entry| sealed_only.contains(&entry.digest))
    }
}

/// The unit digests that the members of the opened sealed packs among `frames`, the folded frames of
/// a segment (P4-34), hold and that no clear
/// `chunk` or `blob` frame and no member of a clear pack holds (P8 8.2).
fn sealed_only(frames: &[WireFrame<'_>]) -> HashSet<[u8; 32]> {
    let mut clear = HashSet::new();
    let mut sealed = HashSet::new();
    for frame in frames {
        if let Some(SealedOutcome::Opened(InnerFrame {
            detail: InnerDetail::Pack(pack),
            unfolded: None,
            ..
        })) = &frame.sealed
        {
            sealed.extend(pack.units.iter().map(|unit| unit.digest));
            continue;
        }
        let (Ok(envelope), PayloadState::Verified(bytes)) = (&frame.envelope, &frame.payload.state)
        else {
            continue;
        };
        if frame.link.state == LinkState::Broken
            || frame.transparent
            || frame.payload.typed_failure.is_some()
        {
            continue;
        }
        let members = match envelope.frame_type {
            CHUNK | BLOB => decode_attachment(envelope.frame_type, envelope.content, bytes)
                .map(|member| vec![member]),
            PACK => decode_pack(envelope.content, bytes),
            _ => continue,
        };
        clear.extend(
            members
                .into_iter()
                .flatten()
                .filter(|member| member.kind <= BLOB)
                .map(|member| member.reference.digest),
        );
    }
    sealed.retain(|digest| !clear.contains(digest));
    sealed
}

/// The findings of a unit at UNITS AND VALUES.
pub(super) struct UnitFindings {
    /// Its bytes disagree with its digest: `damaged_frame` with `payload_digest`.
    pub(super) damaged: bool,
    /// `unreferenced_unit`.
    pub(super) unreferenced: bool,
}

/// The one finding of a charged declaration: its code, its reason, whether it states the offset
/// and length of the frame, and its count.
pub(super) struct DeclarationFinding {
    pub(super) code: u64,
    pub(super) reason: u64,
    pub(super) item: bool,
    pub(super) count: Option<u64>,
}

/// Charge the `recipe` or `value` declaration `declaration` to the total rebuilt length of the
/// read and, when it is admitted, rebuild it from the units of its segment that stand at or before
/// it (P4 6.2 and 6.3). A verified `value` provides its pair. Returns its rebuild state and its one
/// finding.
pub(super) fn charge(
    values: &mut Values,
    units: &mut Units,
    segment: &WireSegment<'_>,
    declaration: &Attachment<'_>,
) -> (Rebuilt, Option<DeclarationFinding>) {
    let reference = declaration.reference;
    let value = declaration.kind == VALUE;
    let total = values.charged.checked_add(reference.length);
    let admitted = !values.refused && total.is_some_and(|total| total <= values.limit);
    if value {
        values.pairs.entry(reference).or_default();
    }
    if !admitted {
        values.refused = true;
        return (
            Rebuilt::Refused,
            Some(DeclarationFinding {
                code: EXCEEDS_CAPACITY,
                reason: TOTAL_REBUILT,
                item: true,
                count: Some(total.unwrap_or(u64::MAX)),
            }),
        );
    }
    values.charged = total.unwrap_or(u64::MAX);
    let mut parts = Vec::with_capacity(declaration.entries.len());
    let mut hash = blake3::Hasher::new_derive_key(UNIT_CONTEXT);
    for entry in &declaration.entries {
        let Some(bytes) = units
            .verified
            .get(&entry.digest)
            .and_then(|location| unit_bytes(segment, location))
        else {
            return (
                Rebuilt::Incomplete(CHUNK_REASON),
                Some(DeclarationFinding {
                    code: MISSING_DEPENDENCY,
                    reason: CHUNK_REASON,
                    item: false,
                    count: None,
                }),
            );
        };
        if bytes.len() as u64 != entry.length {
            return incomplete(BLOB_LENGTH);
        }
        hash.update(bytes);
        parts.push(bytes);
    }
    if hash.finalize().as_bytes() != &reference.digest {
        return incomplete(BLOB_DIGEST);
    }
    if value {
        if let Some(pair) = values.pairs.get_mut(&reference) {
            pair.used.get_or_insert_with(|| valid_utf8(&parts));
        }
        units.own.insert(reference);
    }
    (Rebuilt::Verified, None)
}

/// A rebuild that stops with `damaged_frame` and `reason`, at the frame of the declaration.
fn incomplete(reason: u64) -> (Rebuilt, Option<DeclarationFinding>) {
    (
        Rebuilt::Incomplete(reason),
        Some(DeclarationFinding {
            code: DAMAGED_FRAME,
            reason,
            item: true,
            count: None,
        }),
    )
}

/// The bytes of the verified unit at `location` of `segment`.
pub(super) fn unit_bytes<'s>(
    segment: &'s WireSegment<'_>,
    (position, range): &Location,
) -> Option<&'s [u8]> {
    let frame = segment
        .frames
        .binary_search_by_key(position, |frame| frame.position)
        .ok()
        .and_then(|index| segment.frames.get(index))?;
    // A member of an opened sealed pack is read from the decoded inner payload (P8-40).
    match (&frame.sealed, &frame.payload.state) {
        (Some(SealedOutcome::Opened(inner)), _) => inner.payload.get(range.clone()),
        (None, PayloadState::Verified(bytes)) => bytes.get(range.clone()),
        _ => None,
    }
}

/// Decode the attachment frame `frame` of the type `kind` after its envelope and payload checks:
/// its one record, or the members of a pack.
pub(super) fn decode_frame<'f>(
    kind: u64,
    frame: &'f WireFrame<'_>,
) -> Result<Result<Vec<Attachment<'f>>, HeaderError>, ResultError> {
    let (Ok(envelope), PayloadState::Verified(bytes)) = (&frame.envelope, &frame.payload.state)
    else {
        return Err(ResultError::Unsupported(
            "an attachment without verified bytes",
        ));
    };
    Ok(if kind == PACK {
        decode_pack(envelope.content, bytes)
    } else {
        decode_attachment(kind, envelope.content, bytes).map(|record| vec![record])
    })
}
