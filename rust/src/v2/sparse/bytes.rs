// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The byte-range layer of a read by range (P7 section 3.9, CHARGES): every range is charged
//! before it is read, a range that has been read is kept and is neither read nor charged again, a
//! CBOR item is walked by its heads (one range for the first byte of a head and one for its
//! argument), and no read passes the end of its item.

use std::{collections::BTreeMap, fmt};

use super::answer::RangeReason;
use crate::v2::{framing::read_head, payload::ReadCapacity};

/// The digits of a lowercase hexadecimal text.
pub(super) const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// The failure of a holder to return the bytes of a range (P1, "A failed read is not the end of
/// the input").
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RangeReadFailed;

impl fmt::Display for RangeReadFailed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "the holder cannot read the range")
    }
}

impl std::error::Error for RangeReadFailed {}

/// A byte string that a read by range reads in ranges. The reads of one answer are reads of one
/// byte string.
pub trait RangeSource {
    /// The length of the byte string.
    fn length(&self) -> u64;

    /// The `length` bytes at `offset`, which lie inside the byte string.
    ///
    /// # Errors
    ///
    /// Returns [`RangeReadFailed`] when the holder cannot read the range; it then gives no byte.
    fn read_range(&mut self, offset: u64, length: u64) -> Result<Vec<u8>, RangeReadFailed>;
}

/// A [`RangeSource`] over a byte slice that records the ranges read, in order, and fails each read
/// that overlaps the bytes of one failed read.
#[derive(Debug)]
pub struct RecordedBytes<'a> {
    data: &'a [u8],
    failed: Option<(u64, u64)>,
    ranges: Vec<(u64, u64)>,
}

impl<'a> RecordedBytes<'a> {
    /// The source over `data`; `failed` is the offset and length of a read that fails.
    #[must_use]
    pub fn new(data: &'a [u8], failed: Option<(u64, u64)>) -> Self {
        Self {
            data,
            failed,
            ranges: Vec::new(),
        }
    }

    /// The ranges that have been read, as `(offset, length)` pairs in the order of the reads.
    #[must_use]
    pub fn ranges(&self) -> &[(u64, u64)] {
        &self.ranges
    }
}

impl RangeSource for RecordedBytes<'_> {
    fn length(&self) -> u64 {
        self.data.len() as u64
    }

    fn read_range(&mut self, offset: u64, length: u64) -> Result<Vec<u8>, RangeReadFailed> {
        self.ranges.push((offset, length));
        let end = offset.checked_add(length).ok_or(RangeReadFailed)?;
        if end > self.length() {
            return Err(RangeReadFailed);
        }
        if let Some((from, size)) = self.failed {
            if size != 0 && offset < from.saturating_add(size) && from < end {
                return Err(RangeReadFailed);
            }
        }
        let (start, end) = (
            usize::try_from(offset).map_err(|_| RangeReadFailed)?,
            usize::try_from(end).map_err(|_| RangeReadFailed)?,
        );
        Ok(self.data[start..end].to_vec())
    }
}

/// Why a step of the procedure cannot continue.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Fault {
    /// A failed read or a refused capacity, which end the read with their own reason.
    Stop(RangeReason),
    /// The bytes cannot be delimited as an item.
    Undelimited,
    /// A head or a string declares more bytes than remain in the range of its item.
    Beyond,
    /// No frame stands at the offset.
    NotFrame,
    /// Element 8 of a frame is not a `bytes` item.
    NotBytes,
}

impl Fault {
    /// The reason that ends the read: a stop keeps its own, any other fault gives `otherwise`.
    pub(super) fn reason(self, otherwise: RangeReason) -> RangeReason {
        match self {
            Self::Stop(reason) => reason,
            _ => otherwise,
        }
    }
}

pub(super) const CAPACITY: Fault = Fault::Stop(RangeReason::Capacity);

/// A CBOR head read at an offset; `end` is the offset after its argument.
#[derive(Clone, Copy, Debug)]
pub(super) struct ReadHead {
    pub(super) major: u8,
    pub(super) value: u64,
    pub(super) indefinite: bool,
    pub(super) shortest: bool,
    pub(super) end: u64,
}

/// A container that a walk has opened.
struct Open {
    major: u8,
    remaining: u64,
    indefinite: bool,
    needs_value: bool,
    next: u64,
}

impl Open {
    fn definite(major: u8, remaining: u64) -> Self {
        Self {
            major,
            remaining,
            indefinite: false,
            needs_value: false,
            next: 0,
        }
    }
}

/// Decides whether a walk reads the content of a string: it is given the path of the string among
/// the children of each open container, outermost first, and the offset and length of its content.
pub(super) type StringPolicy<'p> = &'p mut dyn FnMut(&[u64], u64, u64) -> bool;

/// The reader of one answer.
pub(super) struct Reader<'s> {
    source: &'s mut dyn RangeSource,
    pub(super) length: u64,
    pub(super) capacity: ReadCapacity,
    /// The total decoded length charged so far.
    pub(super) total: u64,
    kept: BTreeMap<u64, Vec<u8>>,
    /// The end of the range inside which every read is made.
    pub(super) bound: u64,
}

impl<'s> Reader<'s> {
    pub(super) fn new(source: &'s mut dyn RangeSource, capacity: ReadCapacity) -> Self {
        let length = source.length();
        Self {
            source,
            length,
            capacity,
            total: 0,
            kept: BTreeMap::new(),
            bound: length,
        }
    }

    /// Debit `bytes` against `decoded_bytes_per_read`.
    pub(super) fn charge(&mut self, bytes: u64) -> Result<(), Fault> {
        let limit = self.capacity.decoded_bytes_per_read;
        if bytes > limit || self.total > limit - bytes {
            return Err(CAPACITY);
        }
        self.total += bytes;
        Ok(())
    }

    /// The `length` bytes at `offset`, charging and reading the part of them that has not been
    /// read. A range outside the bound of the item gives [`Fault::Beyond`] and no charge.
    pub(super) fn take(&mut self, offset: u64, length: u64) -> Result<Vec<u8>, Fault> {
        if length == 0 {
            return Ok(Vec::new());
        }
        if offset >= self.bound || length > self.bound - offset {
            return Err(Fault::Beyond);
        }
        for (from, to) in self.gaps(offset, offset + length) {
            self.charge(to - from)?;
            let data = self
                .source
                .read_range(from, to - from)
                .map_err(|_| Fault::Stop(RangeReason::Read))?;
            if data.len() as u64 != to - from {
                return Err(Fault::Stop(RangeReason::Read));
            }
            self.kept.insert(from, data);
        }
        Ok(self.view(offset, length))
    }

    /// The parts of `[from, to)` that no kept run covers, in order.
    fn gaps(&self, from: u64, to: u64) -> Vec<(u64, u64)> {
        let mut gaps = Vec::new();
        let mut at = from;
        let start = self
            .kept
            .range(..=from)
            .next_back()
            .map_or(from, |(offset, _)| *offset);
        for (&offset, data) in self.kept.range(start..) {
            if offset >= to {
                break;
            }
            let end = offset + data.len() as u64;
            if end <= at {
                continue;
            }
            if offset > at {
                gaps.push((at, offset));
            }
            at = at.max(end);
        }
        if at < to {
            gaps.push((at, to));
        }
        gaps
    }

    /// The `length` bytes at `offset` that have been kept, with a zero byte in place of each byte
    /// that has not been read.
    pub(super) fn view_filled(&self, offset: u64, length: u64) -> Vec<u8> {
        let mut out = vec![0; usize::try_from(length).unwrap_or(0)];
        let start = self
            .kept
            .range(..=offset)
            .next_back()
            .map_or(offset, |(from, _)| *from);
        for (&run, data) in self.kept.range(start..) {
            let run_end = run + data.len() as u64;
            let (from, to) = (offset.max(run), (offset + length).min(run_end));
            if run >= offset + length {
                break;
            }
            if from < to {
                let (target, source) = (from - offset, from - run);
                let size = to - from;
                if let (Ok(target), Ok(source), Ok(size)) = (
                    usize::try_from(target),
                    usize::try_from(source),
                    usize::try_from(size),
                ) {
                    out[target..target + size].copy_from_slice(&data[source..source + size]);
                }
            }
        }
        out
    }

    /// The `length` bytes at `offset`, all of which have been kept.
    pub(super) fn view(&self, offset: u64, length: u64) -> Vec<u8> {
        self.view_filled(offset, length)
    }

    /// The head at `offset`: its first byte as one range and, when it has one, its argument as a
    /// second range.
    pub(super) fn head(&mut self, offset: u64) -> Result<ReadHead, Fault> {
        let first = self.take(offset, 1)?;
        let mut buffer = vec![first[0]];
        let info = first[0] & 31;
        if (24..=27).contains(&info) {
            buffer.extend(self.take(offset + 1, 1 << (info - 24))?);
        }
        let head = read_head(&buffer, 0).map_err(|_| Fault::Undelimited)?;
        Ok(ReadHead {
            major: head.major,
            value: head.argument.unwrap_or(0),
            indefinite: head.argument.is_none(),
            shortest: head.shortest,
            end: offset + buffer.len() as u64,
        })
    }

    /// Walk the item at `offset` by its heads and return its end. The content of a byte or text
    /// string is skipped by its declared length unless `policy` says that the walk reads it.
    pub(super) fn walk(&mut self, offset: u64, policy: StringPolicy<'_>) -> Result<u64, Fault> {
        let mut offset = offset;
        let mut open = vec![Open::definite(0, 1)];
        while let Some(parent) = open.last_mut() {
            if !parent.indefinite && parent.remaining == 0 {
                open.pop();
                continue;
            }
            let (indefinite, major) = (parent.indefinite, parent.major);
            let needs_value = parent.needs_value;
            let head = self.head(offset)?;
            if head.major == 7 && head.indefinite {
                if !indefinite || needs_value {
                    return Err(Fault::Undelimited);
                }
                open.pop();
                offset = head.end;
                continue;
            }
            if indefinite && (major == 2 || major == 3) && (head.major != major || head.indefinite)
            {
                return Err(Fault::Undelimited);
            }
            offset = head.end;
            if let Some(parent) = open.last_mut() {
                if parent.major == 5 {
                    parent.needs_value = !parent.needs_value;
                }
                if !parent.indefinite && !parent.needs_value {
                    parent.remaining -= 1;
                }
                parent.next += 1;
            }
            offset = self.enter(&mut open, head, offset, policy)?;
        }
        Ok(offset)
    }

    /// Open the container that `head` begins, or pass the string that it heads.
    fn enter(
        &mut self,
        open: &mut Vec<Open>,
        head: ReadHead,
        offset: u64,
        policy: StringPolicy<'_>,
    ) -> Result<u64, Fault> {
        if head.indefinite {
            open.push(Open {
                major: head.major,
                remaining: 0,
                indefinite: true,
                needs_value: false,
                next: 0,
            });
            return Ok(offset);
        }
        match head.major {
            2 | 3 => {
                if head.value > self.bound || offset > self.bound - head.value {
                    return Err(Fault::Beyond);
                }
                let path: Vec<u64> = open[1..]
                    .iter()
                    .map(|container| container.next.saturating_sub(1))
                    .collect();
                if policy(&path, offset, head.value) {
                    self.take(offset, head.value)?;
                }
                Ok(offset + head.value)
            }
            4 | 5 => {
                open.push(Open::definite(head.major, head.value));
                Ok(offset)
            }
            6 => {
                open.push(Open::definite(0, 1));
                Ok(offset)
            }
            _ => Ok(offset),
        }
    }

    /// The value of the `uint` in its one form that the kept bytes `[from, to)` hold.
    pub(super) fn value_at(&self, from: u64, to: u64) -> Option<u64> {
        let bytes = self.view(from, to - from);
        let head = read_head(&bytes, 0).ok()?;
        if head.major == 0 && head.shortest && head.end as u64 == to - from {
            head.argument
        } else {
            None
        }
    }
}
