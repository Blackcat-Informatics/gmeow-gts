// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! File boundaries, resync openers and non-frame findings under forward access (P7 1.2).

use super::{bare_finding, count, ResultError, Writer};
use crate::v2::{
    read_result::{self, ReadResultError},
    reader::{
        Dispatch, FramingFailure, FramingReason, ItemKind, Opener, ParityFinding, ReadCapacity,
        ReadStop, ResyncRefusal, WireRead, WireSegment,
    },
    resync::walked_claimed_offset,
    Decoder, Header,
};

/// The `readers_claim` code of a reader that reads the second generation only (P9).
const SECOND_ONLY: u64 = 1;

fn span(
    code: u64,
    reason: Option<u64>,
    position: Option<usize>,
    offset: usize,
    length: usize,
    total: Option<u64>,
) -> Result<Vec<u8>, ResultError> {
    let mut writer = Writer::default();
    writer.array(7)?;
    writer.uint(code);
    writer.option_uint(reason);
    writer.absent();
    writer.option_uint(position.map(count).transpose()?);
    writer.option_uint(Some(count(offset)?));
    writer.option_uint(Some(count(length)?));
    writer.option_uint(total);
    Ok(writer.0)
}

fn refused(refusal: ResyncRefusal) -> Result<Vec<u8>, ResultError> {
    span(
        20,
        Some(86),
        Some(refusal.position),
        refusal.offset,
        refusal.length,
        Some(refusal.count),
    )
}

/// P7 1.4 orders the findings of framing by step and then encoded bytes. A final
/// framing stop may also be present on the last segment and counts only once.
#[derive(Default)]
pub(super) struct Boundaries {
    pub(super) findings: Vec<Vec<u8>>,
    pub(super) left_out: u64,
    pub(super) end: Option<u64>,
}

impl Boundaries {
    /// The file findings of framing and of the generation dispatch (P7 `R1` and `R2`) of `read`
    /// by a reader whose reader claim is `readers` (`1` `second_only`, `2` `first_and_second`).
    pub(super) fn forward(
        read: &WireRead<'_>,
        capacity: &ReadCapacity,
        readers: u64,
    ) -> Result<Self, ResultError> {
        let mut file = Self::default();
        match read.dispatch {
            Some(Dispatch::NotThisFormat) => {
                file.findings
                    .push(span(2, None, None, 0, read.first_item_length, None)?);
            }
            Some(Dispatch::Empty) => file.findings.push(bare_finding(1, None)?),
            // A `second_only` reader reports a first-generation file as `unsupported_generation`
            // and a file of a generation that no reader implements is refused by both (P9-2).
            Some(Dispatch::FirstGeneration) if readers == SECOND_ONLY => {
                file.findings
                    .push(span(3, None, None, 0, read.first_item_length, None)?);
            }
            Some(Dispatch::UnsupportedGeneration(_)) => {
                file.findings
                    .push(span(3, None, None, 0, read.first_item_length, None)?);
            }
            // A `first_and_second` read of a first-generation file is encoded before framing.
            Some(Dispatch::FirstGeneration) => {
                return Err(ResultError::Unsupported(
                    "framing of a file that the first-generation reader reads",
                ))
            }
            Some(Dispatch::SecondGeneration) | None => {}
        }
        let mut framing = Vec::new();
        let mut torn = std::collections::BTreeSet::new();
        let mut boundary = |failure: FramingFailure| -> Result<(), ResultError> {
            let code = match failure.reason {
                FramingReason::TornTail => {
                    torn.insert((failure.offset, failure.length));
                    9
                }
                FramingReason::UndelimitableInput => 8,
            };
            framing.push(span(
                code,
                None,
                None,
                failure.offset,
                failure.length,
                None,
            )?);
            Ok(())
        };
        if let Some(prefix) = read.prefix_failure {
            boundary(prefix)?;
        }
        for segment in &read.segments {
            if let Some(failure) = segment.framing_failure {
                boundary(failure)?;
            }
            for &failure in &segment.resumptions {
                boundary(failure)?;
            }
        }
        match read.stop {
            Some(ReadStop::Framing(failure)) => {
                boundary(failure)?;
                file.end = Some(match failure.reason {
                    FramingReason::TornTail => 5,
                    FramingReason::UndelimitableInput => 6,
                });
            }
            Some(ReadStop::ItemLimit { offset }) => {
                let length = read
                    .input_length
                    .checked_sub(offset)
                    .ok_or(ResultError::Unsupported("an item beyond the input"))?;
                framing.push(span(
                    20,
                    Some(87),
                    None,
                    offset,
                    length,
                    Some(capacity.items_per_read.saturating_add(1)),
                )?);
                file.end = Some(7);
            }
            Some(ReadStop::NestingDepth { offset }) => {
                framing.push(span(20, Some(100), None, offset, 1, Some(1025))?);
                file.end = Some(7);
            }
            Some(ReadStop::Work(_)) => {
                return Err(ResultError::Unsupported(
                    "a work stop instead of a read result",
                ))
            }
            None => {}
        }
        framing.sort();
        framing.dedup();
        // The bytes before an accepted resync item that no segment holds are a damaged region of
        // the file when they are not a torn tail, and count once (P1-102, P7-79).
        let damaged_prefix = read
            .prefix_failure
            .is_some_and(|prefix| prefix.reason == FramingReason::UndelimitableInput);
        file.left_out = count(torn.len())?.saturating_add(u64::from(damaged_prefix));
        file.findings.extend(framing);
        if let Some(refusal) = read.resync_refusal {
            file.findings.push(refused(refusal)?);
        }
        Ok(file)
    }
}

pub(super) fn header<'a>(segment: &WireSegment<'a>) -> Option<Header<'a>> {
    match segment.opener {
        Opener::Header(Ok(value)) => Some(value.header),
        Opener::Resync(Ok(value)) => Some(value.header),
        _ => None,
    }
}

/// The `opener` of a segment (P7 1.2). `input` is the input of the read, in which an unreadable
/// resync item is read again as far as its `offset` field to decide `displaced`.
pub(super) fn opener(
    writer: &mut Writer,
    segment: &WireSegment<'_>,
    input: &[u8],
    registry: u64,
) -> Result<(), ResultError> {
    let item = segment
        .items
        .first()
        .ok_or(ResultError::Unsupported("a missing opener"))?;
    let place = count(item.offset)?;
    match segment.opener {
        Opener::Header(_) => {
            writer.array(1)?;
            writer.uint(1);
        }
        Opener::Resync(Ok(value)) => {
            writer.array(5)?;
            writer.uint(2);
            writer.uint(if segment.scanned { 2 } else { 1 });
            writer.boolean(value.claimed_offset != place);
            writer.uint(match (value.past, segment.past_matches) {
                (None, _) => 1,
                (_, Some(true)) => 2,
                (_, Some(false)) => 3,
                (_, None) => 4,
            });
            writer.uint(
                ignored_marks(value.marks, value.claimed_offset, registry)
                    .map_err(|_error| ResultError::Unsupported("malformed marks"))?,
            );
        }
        // An unreadable resync item has no past and no marks that are judged, and it is
        // displaced unless its `offset` field was read and equals its place.
        Opener::Resync(Err(_)) => {
            let claimed = walked_claimed_offset(input, item.offset, item.end, registry);
            writer.array(5)?;
            writer.uint(2);
            writer.uint(if segment.scanned { 2 } else { 1 });
            writer.boolean(claimed != Some(place));
            writer.uint(1);
            writer.uint(0);
        }
    }
    Ok(())
}

/// An inapplicable advisory mark contributes to the count even when the read
/// requests no marks of its own (P1 2.4a). The opener checked the closed grammar.
fn ignored_marks(bytes: &[u8], offset: u64, registry: u64) -> Result<u64, crate::v2::HeaderError> {
    let codes = mark_codes(registry);
    let mut cursor = Decoder::new(bytes, 0);
    let mut ignored = 0;
    for _ in 0..cursor.head(4)? {
        let start = cursor.offset;
        cursor.closed_item()?;
        let mut mark = Decoder::new(&bytes[start..cursor.offset], 0);
        ignored += u64::from(!applicable(&mut mark, offset, codes).unwrap_or(false));
    }
    Ok(ignored)
}

/// The highest finding and reason code of the reader's registry version (P2 5.1 and 6.1, P8
/// 3.4 and 3.5, and the log of P2 "Registry versions"). A mark that names a code above them
/// is not applicable (P1-96).
fn mark_codes(registry: u64) -> (u64, u64) {
    match registry {
        0 | 1 => (48, 92),
        2 => (53, 98),
        _ => (53, 104),
    }
}

fn applicable(
    mark: &mut Decoder<'_>,
    offset: u64,
    (findings, reasons): (u64, u64),
) -> Result<bool, crate::v2::HeaderError> {
    let arity = mark.head(4)?;
    let tag = mark.uint()?;
    if !matches!((tag, arity), (1, 4) | (2, 5) | (3, 2)) {
        return Ok(false);
    }
    match (mark.head(4)?, mark.uint()?) {
        (1, 1) if tag == 1 => {}
        (3, 2) => {
            let start = mark.uint()?;
            let length = mark.positive()?;
            if start.checked_add(length).is_none_or(|end| end > offset) {
                return Ok(false);
            }
        }
        _ => return Ok(false),
    }
    match tag {
        1 => {
            mark.code(9)?;
            let mut previous = 0;
            for _ in 0..mark.head(4)? {
                mark.record(2)?;
                let field = mark.code(9)?;
                if field <= previous {
                    return Ok(false);
                }
                previous = field;
                mark.uint()?;
            }
        }
        2 => {
            mark.code(findings)?;
            mark.option(|cursor| cursor.code(reasons))?;
            mark.uint()?;
        }
        _ => {}
    }
    Ok(true)
}

pub(super) fn parity(finding: &ParityFinding) -> Result<Vec<u8>, ResultError> {
    let mut record = vec![0x87];
    record.extend(
        read_result::encode(finding)
            .map_err(|ReadResultError::OutOfRange { source }| ResultError::OutOfRange(source))?,
    );
    Ok(record)
}

pub(super) fn opaque(item: ItemKind) -> bool {
    matches!(
        item,
        ItemKind::Malformed(_)
            | ItemKind::DamagedRegion
            | ItemKind::Unknown(_)
            | ItemKind::Unchecked
    )
}

pub(super) fn item_findings(
    segment: &WireSegment<'_>,
    records: &mut Vec<Vec<u8>>,
) -> Result<(), ResultError> {
    for refusal in [segment.resync_refusal, segment.parity_refusal]
        .into_iter()
        .flatten()
    {
        records.push(refused(refusal)?);
    }
    for finding in &segment.parity_findings {
        if finding.position.is_none() && read_result::step(finding.code) != 9 {
            records.push(parity(finding)?);
        }
    }
    Ok(())
}
