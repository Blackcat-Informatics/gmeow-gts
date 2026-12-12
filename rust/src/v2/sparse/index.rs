// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The index of a read by range (P7 section 3.9): step THE INDEX VERIFIED, which verifies the index
//! that the locator names and reads its claims, and step PLACE, which places the covered frames
//! among the items that the `offsets` item gives.

use super::{
    answer::RangeReason,
    bytes::Fault,
    frames::{KEYS_TYPE, SEALED_TYPE},
    Proc,
};
use crate::v2::{
    frame::{last_frame_type, STRUCTURAL_INDEX},
    range::decode_claim,
    Decoder, HeaderError,
};

/// The length of a span of the stream (P5, "The stream and the spans").
const SPAN_LENGTH: u64 = 4_194_304;

/// One range of a `graph_directory` entry: rows of one frame type.
#[derive(Clone, Copy, Debug)]
pub(super) struct DirectoryRange {
    pub(super) frame_type: u64,
    pub(super) first_frame: u64,
    pub(super) first_row: u64,
    pub(super) row_count: u64,
}

/// A graph entry of the index: the graph and its ranges.
#[derive(Clone, Debug)]
pub(super) struct DirectoryEntry {
    /// The graph id of a named graph, absent for the default graph.
    pub(super) named: Option<u64>,
    pub(super) ranges: Vec<DirectoryRange>,
}

/// An entry of `pack_members`.
#[derive(Clone, Copy, Debug)]
pub(super) struct MemberClaim {
    pub(super) digest: [u8; 32],
    pub(super) ordinary_position: u64,
    pub(super) member_index: u64,
}

/// The index of the segment as the read holds it: its claims and the placement of the covered
/// frames.
#[derive(Debug, Default)]
pub(super) struct IndexClaims {
    pub(super) frame_count: u64,
    /// The `type_runs`: the frame type and the length of each run.
    pub(super) runs: Vec<(u64, u64)>,
    pub(super) directory: Vec<DirectoryEntry>,
    pub(super) members: Vec<MemberClaim>,
    /// The items taken as covered frames when the items before the index are not exactly the
    /// covered frames.
    covered: Vec<usize>,
    direct: bool,
    /// The number of covered frames in the runs `0` to `i`, for each `i`.
    run_ends: Vec<u64>,
}

impl IndexClaims {
    /// The item number of the covered frame of ordinary position `k`.
    pub(super) fn item_of(&self, k: u64) -> Option<usize> {
        let k = usize::try_from(k).ok()?;
        if self.direct {
            Some(k + 1)
        } else {
            self.covered.get(k).copied()
        }
    }

    /// The frame type that `type_runs` names for the covered frame of ordinary position `k`.
    pub(super) fn type_of(&self, k: u64) -> Option<u64> {
        let run = self.run_ends.partition_point(|end| *end <= k);
        self.runs.get(run).map(|(frame_type, _)| *frame_type)
    }

    /// The ordinary positions of the covered frames of type `kind`, ascending.
    pub(super) fn frames_of_type(&self, kind: u64) -> Vec<u64> {
        let mut positions = Vec::new();
        let mut start = 0;
        for &(frame_type, count) in &self.runs {
            if frame_type == kind {
                positions.extend(start..start + count);
            }
            start += count;
        }
        positions
    }

    /// The next covered frame after `k` whose type is `kind`.
    pub(super) fn next_of_type(&self, k: u64, kind: u64) -> Option<u64> {
        let mut start = 0;
        for &(frame_type, count) in &self.runs {
            let end = start + count;
            if end > k + 1 && frame_type == kind {
                return Some(start.max(k + 1));
            }
            start = end;
        }
        None
    }

    /// The checks of THE INDEX VERIFIED that follow the grammar: the three properties of
    /// `type_runs` and the properties of `graph_directory` and `pack_members` of each list in
    /// itself.
    fn properties_hold(&mut self) -> bool {
        let mut sum = 0_u64;
        self.run_ends.clear();
        for (index, &(frame_type, count)) in self.runs.iter().enumerate() {
            let repeated = index > 0 && self.runs[index - 1].0 == frame_type;
            let Some(next) = sum.checked_add(count) else {
                return false;
            };
            if count < 1 || repeated {
                return false;
            }
            sum = next;
            self.run_ends.push(sum);
        }
        if sum != self.frame_count {
            return false;
        }
        for (index, entry) in self.directory.iter().enumerate() {
            let ordered = index == 0
                || match (self.directory[index - 1].named, entry.named) {
                    (None, Some(_)) => true,
                    (Some(before), Some(id)) => before < id,
                    _ => false,
                };
            if !ordered || !ranges_hold(&entry.ranges) {
                return false;
            }
        }
        self.members.windows(2).all(|pair| {
            let (a, b) = (&pair[0], &pair[1]);
            (a.digest, a.ordinary_position, a.member_index)
                < (b.digest, b.ordinary_position, b.member_index)
        })
    }
}

/// The ranges of one graph in strictly ascending order of `first_frame` and then `first_row`, of
/// the types that hold rows, each of at least one row.
fn ranges_hold(ranges: &[DirectoryRange]) -> bool {
    let mut last: Option<&DirectoryRange> = None;
    for range in ranges {
        if !(2..=5).contains(&range.frame_type) || range.row_count < 1 {
            return false;
        }
        if last.is_some_and(|last| {
            range.first_frame < last.first_frame
                || range.first_frame == last.first_frame && range.first_row <= last.first_row
        }) {
            return false;
        }
        last = Some(range);
    }
    true
}

/// A frame type that an index of a segment of registry version `registry` can name.
fn frame_type(cursor: &mut Decoder<'_>, registry: u64) -> Result<u64, HeaderError> {
    cursor.code(last_frame_type(registry))
}

/// The index payload in the grammar of P5, "The `index` frame", with its claims.
fn parse_claims(
    payload: &[u8],
    registry: u64,
    structural: bool,
) -> Result<IndexClaims, HeaderError> {
    let mut cursor = Decoder::new(payload, 0);
    let mut claims = IndexClaims::default();
    cursor.record(if structural { 4 } else { 6 })?;
    for _ in 0..cursor.list_len()? {
        cursor.record(2)?;
        let kind = frame_type(&mut cursor, registry)?;
        claims.runs.push((kind, cursor.uint()?));
    }
    for _ in 0..cursor.list_len()? {
        cursor.record(2)?;
        let named = graph_name(&mut cursor)?;
        let mut ranges = Vec::new();
        for _ in 0..cursor.list_len()? {
            cursor.record(4)?;
            ranges.push(DirectoryRange {
                frame_type: frame_type(&mut cursor, registry)?,
                first_frame: cursor.uint()?,
                first_row: cursor.uint()?,
                row_count: cursor.uint()?,
            });
        }
        claims.directory.push(DirectoryEntry { named, ranges });
    }
    if !structural {
        cursor.record(4)?;
        for _ in 0..3 {
            cursor.uint()?;
        }
        for _ in 0..cursor.list_len()? {
            cursor.record(2)?;
            cursor.uint()?;
            cursor.uint()?;
        }
    }
    cursor.fixed::<32>()?;
    if !structural {
        cursor.option(Decoder::fixed::<32>)?;
    }
    for _ in 0..cursor.list_len()? {
        cursor.record(3)?;
        claims.members.push(MemberClaim {
            digest: *cursor.fixed::<32>()?,
            ordinary_position: cursor.uint()?,
            member_index: cursor.uint()?,
        });
    }
    cursor.end()?;
    Ok(claims)
}

/// The name of a graph of the directory: `[1]` for the default graph, `[2, id]` for a named one.
fn graph_name(cursor: &mut Decoder<'_>) -> Result<Option<u64>, HeaderError> {
    let error = cursor.error(crate::v2::MalformedReason::WrongLength);
    let size = cursor.head(4)?;
    let tag = cursor.code(2)?;
    if tag != size {
        return Err(error);
    }
    if tag == 2 {
        Ok(Some(cursor.uint()?))
    } else {
        Ok(None)
    }
}

impl Proc<'_, '_> {
    /// Step THE INDEX VERIFIED, with the check of the placement that follows it: the item before
    /// the index, the checks of the index itself, its claims and the placement of the covered
    /// frames.
    pub(super) fn verify_index(&mut self) -> Result<(), Fault> {
        let predecessor = self.item_before(self.index_item)?;
        let mut frame = self.index_frame;
        frame.end = self.item_end_of(self.index_item);
        let verified = self.verify_frame(&frame, &predecessor)?;
        let payload = Fault::Stop(RangeReason::Payload);
        let (frame_count, _) = decode_claim(&verified.content).map_err(|_| payload)?;
        let mut claims = parse_claims(
            &verified.decoded,
            self.opener_registry,
            verified.frame_type == STRUCTURAL_INDEX,
        )
        .map_err(|_| payload)?;
        claims.frame_count = frame_count;
        if let Some(scope) = &mut self.scope {
            scope.frame_count = Some(frame_count);
        }
        if !claims.properties_hold() {
            return Err(Fault::Stop(RangeReason::IndexClaims));
        }
        if claims
            .runs
            .iter()
            .any(|&(kind, _)| kind == KEYS_TYPE || kind == SEALED_TYPE)
        {
            return Err(Fault::Stop(RangeReason::Sealed));
        }
        self.index = Some(claims);
        self.place()
    }

    /// Step PLACE: the covered frames among the items `1` to `i_q - 1`.
    fn place(&mut self) -> Result<(), Fault> {
        let placement = Fault::Stop(RangeReason::Placement);
        let index_item = self.index_item;
        let Some(claims) = self.index.as_mut() else {
            return Err(placement);
        };
        if (index_item as u64).checked_sub(1) == Some(claims.frame_count) {
            claims.direct = true;
            return Ok(());
        }
        let Some(&first) = self.lens.first() else {
            return Err(placement);
        };
        let (mut position, mut end) = (first, SPAN_LENGTH);
        for (item, length) in self.lens.iter().enumerate().take(index_item).skip(1) {
            if position >= end {
                end += SPAN_LENGTH;
                continue;
            }
            claims.covered.push(item);
            position += length;
        }
        if claims.covered.len() as u64 != claims.frame_count {
            return Err(placement);
        }
        Ok(())
    }
}
