// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The access `sparse`: a read by range (P7 section 3.9).
//!
//! A read by range reaches the content of the frames that the index named by a locator and the
//! `offsets` item before that locator place in one segment, without reading the rest of the file,
//! and returns an [`Answer`] in the place of a `read_result`. It reads exactly the ranges that the
//! steps of THE PROCEDURE name, in order, charges each before it is read, and never reads or
//! charges a range twice. A sparse read takes no key input and runs no labelling or cryptographic
//! operation, so the work budget debits nothing.

#![expect(
    clippy::map_err_ignore,
    reason = "a failed range or a malformed field gives a typed stop of the read, which carries no detail of the error that it replaces"
)]

mod answer;
mod bytes;
mod dictionary;
mod frames;
mod graph;
mod index;
mod records;
mod rows;

pub(super) use dictionary::{iri_digest, Dictionary};
pub(super) use records::{decode_bindings, decode_suppression, Entry, Kind, Leaf, Node, Referent};
pub(super) use rows::{decode_rows, SourceRow};
mod units;

use std::collections::HashMap;

pub use answer::{
    Answer, AnswerItem, AnswerOutcome, AnswerScope, ItemValue, ItemVisibility, Query, QueryTarget,
    RangeReason,
};
pub use bytes::{RangeReadFailed, RangeSource, RecordedBytes};

use bytes::{Fault, Reader, CAPACITY};
use frames::{read_every_string, Hooks, RangeFrame, TypeCheck};
use index::IndexClaims;

use super::{
    decode_header_for_reader,
    file_result::ResultCapacity,
    frame::is_closing_index,
    framing::{item_end, read_head},
    resync::decode_resync,
};

/// The length of a locator item (P1, "The locator").
const LOCATOR_LENGTH: u64 = 11;

/// The state of one read by range.
struct Proc<'s, 'q> {
    r: Reader<'s>,
    registry: u64,
    formed_limit: u64,
    query: &'q Query,
    /// The offset of the locator, the end of the covered part of the segment.
    locator: u64,
    /// The offset `q` of the index that the locator names, and its item number.
    index_at: u64,
    index_item: usize,
    index_frame: RangeFrame,
    /// The `item_lengths` and the offsets of the items `0` to `n - 1`.
    lens: Vec<u64>,
    offs: Vec<u64>,
    /// The registry version of the opener of the segment, and its `h0` and offset.
    opener_registry: u64,
    h0: [u8; 32],
    header: u64,
    index: Option<IndexClaims>,
    /// The predecessor value of each item whose item before has been read.
    known: HashMap<usize, [u8; 32]>,
    scope: Option<AnswerScope>,
}

/// The items that step INDEX walked: the index, the items after it and the `offsets` item, with
/// their offsets and lengths.
struct Walked {
    offsets: Vec<u64>,
    lengths: Vec<u64>,
}

/// The result of a step: the answer items, or the fault that ends the read.
type Step<T> = Result<T, Fault>;

/// Read the segment of `source` that ends at `query.segment_end` by byte ranges and return the
/// answer to the query, with the total decoded length that the read charged.
///
/// `registry` is the registry version of the reader and `capacity` holds the limits of the read; the
/// answer records its access as `sparse`. A read that `source` fails, a refusal by a capacity and a
/// check that fails end the read with the outcome `unknown` and the reason of that failure.
///
/// ```
/// use gmeow_gts::v2::{
///     file_result::ResultCapacity,
///     reader::ReadCapacity,
///     sparse::{read_by_range, AnswerOutcome, Query, QueryTarget, RecordedBytes},
/// };
///
/// let capacity = ResultCapacity {
///     read: ReadCapacity::default(),
///     cryptographic_units: u64::MAX,
///     rebuilt_bytes_per_read: 1 << 37,
///     formed_bytes_per_read: 1 << 37,
/// };
/// let query = Query {
///     segment_end: 0,
///     target: QueryTarget::Graph(None),
///     suppression: false,
/// };
/// // An empty source has no locator, so the read ends as unknown without charging a byte.
/// let mut source = RecordedBytes::new(&[], None);
/// let (answer, charged) = read_by_range(&mut source, &capacity, 2, &query);
/// assert_eq!(answer.outcome, AnswerOutcome::Unknown);
/// assert_eq!(charged, 0);
/// ```
pub fn read_by_range(
    source: &mut dyn RangeSource,
    capacity: &ResultCapacity,
    registry: u64,
    query: &Query,
) -> (Answer, u64) {
    let mut proc = Proc {
        r: Reader::new(source, capacity.read),
        registry,
        formed_limit: capacity.formed_bytes_per_read,
        query,
        locator: 0,
        index_at: 0,
        index_item: 0,
        index_frame: RangeFrame::default(),
        lens: Vec::new(),
        offs: Vec::new(),
        opener_registry: 0,
        h0: [0; 32],
        header: 0,
        index: None,
        known: HashMap::new(),
        scope: None,
    };
    let mut answer = Answer {
        registry_version: registry,
        capacity: *capacity,
        query: query.clone(),
        outcome: AnswerOutcome::Answered,
        reason: None,
        scope: None,
        items: Vec::new(),
    };
    let outcome = proc.run();
    answer.scope = proc.scope;
    match outcome {
        Ok(items) => answer.items = items,
        Err(fault) => {
            answer.outcome = AnswerOutcome::Unknown;
            answer.reason = Some(fault.reason(RangeReason::Read));
        }
    }
    (answer, proc.r.total)
}

impl Proc<'_, '_> {
    /// The item number of the covered frame of ordinary position `k`.
    fn item_of(&self, k: u64) -> Step<usize> {
        self.index
            .as_ref()
            .and_then(|index| index.item_of(k))
            .ok_or(Fault::Stop(RangeReason::Placement))
    }

    /// The frame type that `type_runs` names for the covered frame of ordinary position `k`.
    fn type_at(&self, k: u64) -> Step<u64> {
        self.index
            .as_ref()
            .and_then(|index| index.type_of(k))
            .ok_or(Fault::Stop(RangeReason::IndexClaims))
    }

    /// The offset of the end of item `i`.
    fn item_end_of(&self, i: usize) -> u64 {
        self.offs[i] + self.lens[i]
    }

    /// Make the steps of THE PROCEDURE.
    fn run(&mut self) -> Result<Vec<AnswerItem>, Fault> {
        self.locate()?;
        let walked = self.read_index_item()?;
        self.read_offsets(&walked)?;
        self.read_header()?;
        if !is_closing_index(Some(self.index_frame.kind), self.opener_registry) {
            return Err(Fault::Stop(RangeReason::IndexItem));
        }
        self.scope = Some(AnswerScope {
            header_offset: self.header,
            index_offset: self.index_at,
            frame_count: None,
        });
        if let QueryTarget::Unit(digest) = &self.query.target {
            if digest.len() != 32 {
                return Err(Fault::Stop(RangeReason::Query));
            }
        }
        self.verify_index()?;
        match &self.query.target {
            QueryTarget::Graph(_) => graph::fetch(self),
            QueryTarget::Unit(_) => Ok(units::fetch(self)?),
        }
    }

    /// Step LOCATE: the locator at the end of the segment names the index.
    fn locate(&mut self) -> Step<()> {
        let locator = Fault::Stop(RangeReason::Locator);
        let end = self.query.segment_end;
        if end < LOCATOR_LENGTH || end > self.r.length {
            return Err(locator);
        }
        self.locator = end - LOCATOR_LENGTH;
        let bytes = self.r.take(self.locator, LOCATOR_LENGTH)?;
        if bytes[..3] != [0x82, 0x03, 0x1b] {
            return Err(locator);
        }
        let mut distance = [0; 8];
        distance.copy_from_slice(&bytes[3..]);
        let distance = u64::from_be_bytes(distance);
        if distance == 0 || distance > self.locator {
            return Err(locator);
        }
        self.index_at = self.locator - distance;
        Ok(())
    }

    /// Step INDEX: the item at `q` whole, then the items from its end to the locator by their heads.
    fn read_index_item(&mut self) -> Step<Walked> {
        self.r.bound = self.locator;
        let outcome = self.walk_index_items();
        self.r.bound = self.r.length;
        outcome
    }

    fn walk_index_items(&mut self) -> Step<Walked> {
        let index_fail = Fault::Stop(RangeReason::IndexItem);
        let map = |fault: Fault| Fault::Stop(fault.reason(RangeReason::IndexItem));
        let hooks = Hooks {
            kind: TypeCheck::Index(self.registry),
            content_limit: true,
        };
        let mut frame = match self
            .r
            .frame_head(self.index_at, &mut read_every_string, hooks)
        {
            Err(Fault::NotBytes) => return Err(Fault::Stop(RangeReason::Payload)),
            Err(fault) => return Err(map(fault)),
            Ok(frame) => frame,
        };
        if !self.head_of_envelope(&frame) {
            return Err(index_fail);
        }
        self.judge_lengths(&frame)?;
        self.r
            .take(frame.payload_start, frame.payload_len)
            .map_err(map)?;
        let mut offset = frame.payload_end;
        for _ in 0..2 {
            offset = self.r.walk(offset, &mut |_, _, _| true).map_err(map)?;
        }
        frame.end = offset;
        let mut walked = Walked {
            offsets: vec![self.index_at],
            lengths: vec![frame.end - self.index_at],
        };
        while offset < self.locator {
            let end = self.walk_later(offset)?;
            walked.offsets.push(offset);
            walked.lengths.push(end - offset);
            offset = end;
        }
        let last = walked.offsets.len() - 1;
        if offset != self.locator || last == 0 {
            return Err(index_fail);
        }
        let (start, length) = (walked.offsets[last], walked.lengths[last]);
        let first = self.r.view(start, length.min(9));
        let is_offsets = read_head(&first, 0).is_ok_and(|head| {
            head.major == 4
                && length > head.end as u64
                && self.r.view(start + head.end as u64, 1)[0] == 4
        });
        if !is_offsets {
            return Err(index_fail);
        }
        self.r.walk(start, &mut |_, _, _| true).map_err(map)?;
        self.index_frame = frame;
        Ok(walked)
    }

    /// Walk an item after the index by its heads. A frame is walked by its head and its tail, so that
    /// an element `8` that is not a `bytes` item is found.
    fn walk_later(&mut self, offset: u64) -> Step<u64> {
        let map = |fault: Fault| Fault::Stop(fault.reason(RangeReason::IndexItem));
        let first = self.r.take(offset, 1).map_err(map)?;
        if first[0] == 0x8b {
            match self
                .r
                .frame_head(offset, &mut |_, _, _, _| false, Hooks::NONE)
            {
                Err(Fault::NotBytes) => return Err(Fault::Stop(RangeReason::Payload)),
                Ok(frame) => {
                    let mut end = frame.payload_end;
                    for _ in 0..2 {
                        end = self.r.walk(end, &mut |_, _, _| false).map_err(map)?;
                    }
                    return Ok(end);
                }
                Err(Fault::NotFrame) => {}
                Err(fault) => return Err(map(fault)),
            }
        }
        self.r.walk(offset, &mut |_, _, _| false).map_err(map)
    }

    /// Step OFFSETS: the `offsets` item gives the offset of every item.
    fn read_offsets(&mut self, walked: &Walked) -> Step<()> {
        let fail = Fault::Stop(RangeReason::Offsets);
        let last = walked.offsets.len() - 1;
        let body = self.r.view(walked.offsets[last], walked.lengths[last]);
        let lengths = parse_offsets_item(&body).ok_or(fail)?;
        if lengths.contains(&0) {
            return Err(fail);
        }
        if lengths.len() as u64 + 1 > self.r.capacity.items_per_read {
            return Err(CAPACITY);
        }
        let sum = lengths
            .iter()
            .try_fold(0_u64, |sum, &length| sum.checked_add(length))
            .ok_or(fail)?;
        let offsets_at = walked.offsets[last];
        if sum > offsets_at {
            return Err(fail);
        }
        self.header = offsets_at - sum;
        let mut at = self.header;
        self.offs = lengths
            .iter()
            .map(|&length| {
                let start = at;
                at += length;
                start
            })
            .collect();
        self.lens = lengths;
        let item = self.offs.partition_point(|&offset| offset < self.index_at);
        if self.offs.get(item) != Some(&self.index_at) || self.lens.len() - item != last {
            return Err(fail);
        }
        if (0..last).any(|i| self.lens[item + i] != walked.lengths[i]) {
            return Err(fail);
        }
        self.index_item = item;
        Ok(())
    }

    /// Step HEADER: the opener of the segment, read as one range.
    fn read_header(&mut self) -> Step<()> {
        let fail = Fault::Stop(RangeReason::Header);
        let Some(&first) = self.lens.first() else {
            return Err(fail);
        };
        self.r.bound = self.header + first;
        let body = self.r.take(self.header, first);
        self.r.bound = self.r.length;
        let body = body.map_err(|fault| Fault::Stop(fault.reason(RangeReason::Header)))?;
        let head = read_head(&body, 0).map_err(|_| fail)?;
        let kind = read_head(&body, head.end).map_err(|_| fail)?;
        if item_end(&body, 0).ok() != Some(body.len()) || head.major != 4 {
            return Err(fail);
        }
        let (registry, identifier) = match kind.argument {
            Some(1) => decode_header_for_reader(&body, 0, self.registry)
                .map(|decoded| (decoded.header.registry_version, decoded.identifier)),
            Some(5) => decode_resync(&body, 0, body.len(), self.registry)
                .map(|decoded| (decoded.header.registry_version, decoded.identifier)),
            _ => return Err(fail),
        }
        .map_err(|_| fail)?;
        match identifier {
            Some(identifier) if registry <= self.registry => {
                self.opener_registry = registry;
                self.h0 = identifier;
                Ok(())
            }
            _ => Err(fail),
        }
    }
}

/// Read the `offsets` item `[4, item_lengths]` in its grammar (P1, "The `offsets` item") and return
/// the lengths.
fn parse_offsets_item(item: &[u8]) -> Option<Vec<u64>> {
    let pair = read_head(item, 0).ok()?;
    if pair.major != 4 || pair.argument != Some(2) || !pair.shortest {
        return None;
    }
    if *item.get(pair.end)? != 4 {
        return None;
    }
    let list = read_head(item, pair.end + 1).ok()?;
    if list.major != 4 || !list.shortest {
        return None;
    }
    let mut at = list.end;
    let mut lengths = Vec::new();
    for _ in 0..list.argument? {
        let head = read_head(item, at).ok()?;
        if head.major != 0 || !head.shortest {
            return None;
        }
        lengths.push(head.argument?);
        at = head.end;
    }
    (at == item.len()).then_some(lengths)
}
