// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The frames of registry version 3 that add nothing to the fold and are judged by their own
//! parts: the admission of a `summary` at `R11` and the comparison of its claims at `R19` (P5 4.5,
//! P5-23a to P5-23c), and the inert `state_page` and `executable` of P12-4 and P12-9.

use std::collections::{HashMap, VecDeque};

use super::{
    positioned_finding, Context, FoldState, Records, ResultError, SealedFinding, WireFrame,
    WireItem, WireSegment, SEALED,
};
use crate::v2::{
    frame::last_frame_type,
    operations,
    rdf::WireTerm,
    reader::{PayloadCheck, PayloadState},
    sealing::malformed_code,
    sparse::{decode_rows, SourceRow},
    summary::{check_content, check_payload, Payload, SummaryClaims, SummaryVerdict},
    HeaderError, MalformedReason,
};

/// The code of the finding `index_claim_failed`, and the reasons `summary_range` and
/// `summary_membership` (P2 9b).
const CLAIM_FAILED: u64 = 18;
const SUMMARY_RANGE: u64 = 101;
const SUMMARY_MEMBERSHIP: u64 = 102;
/// The step `R19` of the reader procedure (P7 1.4).
const CLAIM_STEP: u8 = 19;
/// The frame types of the row frames that a summary covers: `quads` through `empty_graphs`.
const FIRST_ROWS: u64 = 2;
const LAST_ROWS: u64 = 5;

/// A row frame of the segment kept until the summary that covers it is judged: where it stands,
/// whether the fold read its rows, and the definitions in force when it arrived (P5-23c).
struct Arrival {
    ordinary: u64,
    position: usize,
    kind: u64,
    folded: bool,
    next: u64,
    hidden_before: u64,
}

/// What the comparison of the summaries of one segment keeps between frames.
#[derive(Default)]
pub(super) struct Summaries {
    /// The ordinary position of the next ordinary frame.
    ordinary: u64,
    /// The exclusive end of the last admitted interval (P5-23a).
    end: u64,
    /// An ordinary frame that may contribute terms or rows without being read stands before the
    /// next summary, so no claim can be compared (P5-23c).
    blocked: bool,
    arrivals: VecDeque<Arrival>,
    /// The digest `D` of each term of the dictionary that a comparison has hashed (P5-23b).
    digests: HashMap<usize, [u8; 32]>,
}

fn verdict(unknown: bool, contradicted: bool) -> SummaryVerdict {
    if unknown {
        SummaryVerdict::Unverified
    } else if contradicted {
        SummaryVerdict::Contradicted
    } else {
        SummaryVerdict::Verified
    }
}

fn refused(reason: MalformedReason) -> HeaderError {
    HeaderError { reason, offset: 0 }
}

impl Context {
    /// Take in an ordinary frame after its fold state `fold` is decided: it advances the ordinary
    /// position, blocks the comparison when its content could not be read, and keeps the row
    /// frames for the summaries that follow (P5-23a and P5-23c). `registry` is the registry
    /// version of the reader.
    pub(in super::super) fn observe(
        &mut self,
        frame: &WireFrame<'_>,
        fold: &FoldState,
        registry: u64,
    ) {
        if frame.transparent || frame.link.effective_identifier.is_none() {
            return;
        }
        if frame
            .frame_type
            .is_none_or(|kind| kind == SEALED || kind > last_frame_type(registry))
            || self.in_doubt(frame)
        {
            self.summaries.blocked = true;
        }
        if let (Some(kind @ FIRST_ROWS..=LAST_ROWS), false) =
            (frame.frame_type, self.summaries.blocked)
        {
            self.summaries.arrivals.push_back(Arrival {
                ordinary: self.summaries.ordinary,
                position: frame.position,
                kind,
                folded: *fold == FoldState::Folded,
                next: self.dictionary.next(),
                hidden_before: self.hidden_before,
            });
        }
        self.summaries.ordinary += 1;
    }

    /// The malformed value of a frame of registry version 3: the outcome of a value of a newer
    /// registry version, or `malformed_value` with the reason of the failure, and the frame is
    /// `opaque` with `malformed`.
    fn refuse(
        &mut self,
        error: HeaderError,
        frame: &WireFrame<'_>,
        item: &WireItem,
        records: &mut Records,
    ) -> Result<FoldState, ResultError> {
        if let Some(fold) = self.unregistered(error, frame, records)? {
            return Ok(fold);
        }
        records.item(frame, item, 11, 7, Some(malformed_code(error.reason)), None)?;
        self.integrity = 3;
        Ok(FoldState::Opaque(2))
    }

    /// The judgement at `R11` of a `state_page` or an `executable` whose payload has verified: the
    /// checks of P12-4 and P12-9 give `malformed_value` with the reason of the first failure and
    /// the frame is `opaque` with `malformed`; any other keeps the fold state `not_content`. No
    /// page is selected, no slot is opened and no guest runs.
    pub(super) fn operation(
        &mut self,
        kind: u64,
        frame: &WireFrame<'_>,
        item: &WireItem,
        records: &mut Records,
    ) -> Result<FoldState, ResultError> {
        let (Ok(envelope), PayloadState::Verified(payload)) =
            (&frame.envelope, &frame.payload.state)
        else {
            return Err(ResultError::Unsupported(
                "an operation frame whose payload has not verified",
            ));
        };
        match operations::check(kind, envelope.content, payload, self.newer) {
            Ok(()) => Ok(FoldState::NotContent),
            Err(error) => self.refuse(error, frame, item, records),
        }
    }

    /// The admission at `R11` of a `summary` whose payload has verified, and the comparison of its
    /// claims at `R19` (P5-23a to P5-23c). An interval or a payload that fails a check gives
    /// `malformed_value` and the frame is `opaque` with `malformed`, and the interval stays open;
    /// an admitted summary keeps the fold state `not_content`, and a contradicted claim gives
    /// `index_claim_failed` once.
    pub(super) fn summary(
        &mut self,
        segment: &WireSegment<'_>,
        frame: &WireFrame<'_>,
        item: &WireItem,
        records: &mut Records,
    ) -> Result<FoldState, ResultError> {
        let (Ok(envelope), PayloadState::Verified(payload)) =
            (&frame.envelope, &frame.payload.state)
        else {
            return Err(ResultError::Unsupported(
                "a summary whose payload has not verified",
            ));
        };
        let (first, length) = check_content(envelope.content).map_err(|_error| {
            ResultError::Unsupported("a summary whose content the envelope check did not judge")
        })?;
        let ordinary = self.summaries.ordinary;
        let interval = if length == 0 || first > ordinary || length > ordinary - first {
            Err(refused(MalformedReason::OutOfRange))
        } else if first < self.summaries.end {
            Err(refused(MalformedReason::UnorderedOrRepeated))
        } else {
            Ok(())
        };
        let entries = match interval.and_then(|()| check_payload(payload)) {
            Ok(entries) => entries,
            Err(error) => return self.refuse(error, frame, item, records),
        };
        let end = first + length;
        self.summaries.end = end;
        let (range, membership) = self.compare(segment, frame, first..end, &entries)?;
        for (verdict, reason) in [(range, SUMMARY_RANGE), (membership, SUMMARY_MEMBERSHIP)] {
            if verdict == Some(SummaryVerdict::Contradicted) {
                let finding = SealedFinding::with_reason(frame.position, CLAIM_FAILED, reason);
                records
                    .findings
                    .push((CLAIM_STEP, positioned_finding(&finding, item)?));
            }
        }
        self.totals.claims.push(SummaryClaims {
            segment: self.totals.ordinal,
            position: frame.position,
            range,
            membership,
        });
        Ok(FoldState::NotContent)
    }

    /// Whether the id `id` names a term that was readable for a row frame at `position` when it
    /// arrived, with the `next` ids and the cutoff `hidden_before` then in force.
    fn readable_at(&self, id: u64, (position, next, hidden_before): (usize, u64, u64)) -> bool {
        id < next && !self.unreadable_at(id, position, hidden_before)
    }

    /// The verdicts of the two claims of the summary `summary` over the row frames at the ordinary
    /// positions `covered`, which it consumes (P5-23b and P5-23c). Each claim is unverified when a
    /// covered row frame that it reads is not folded or an id that it reads is unreadable, and
    /// contradicted when a comparison that is available fails.
    fn compare(
        &mut self,
        segment: &WireSegment<'_>,
        summary: &WireFrame<'_>,
        covered: std::ops::Range<u64>,
        entries: &Payload<'_>,
    ) -> Result<(Option<SummaryVerdict>, Option<SummaryVerdict>), ResultError> {
        let blocked = self.summaries.blocked;
        let (mut unknown_range, mut unknown_membership) = (blocked, blocked);
        let (mut bad_range, mut bad_membership) = (false, false);
        let mut selected = None;
        if let Some(bounds) = &entries.range {
            let place = (summary.position, self.dictionary.next(), self.hidden_before);
            if !self.readable_at(bounds.predicate, place) {
                unknown_range = true;
            } else if let Some(index) = self.dictionary.resolved_id(bounds.predicate) {
                // A readable predicate that is not an IRI contradicts the range.
                if self.dictionary.is_iri(index) {
                    selected = Some(index);
                } else {
                    bad_range = true;
                }
            } else {
                unknown_range = true;
            }
        }
        let (mut low, mut high) = (None, None);
        while let Some(arrival) = self
            .summaries
            .arrivals
            .pop_front_if(|arrival| arrival.ordinary < covered.end)
        {
            if arrival.ordinary < covered.start || blocked {
                continue;
            }
            let place = (arrival.position, arrival.next, arrival.hidden_before);
            let Some(read) = arrival
                .folded
                .then(|| rows_of(segment, &arrival))
                .transpose()?
            else {
                unknown_membership = true;
                unknown_range |= arrival.kind == FIRST_ROWS;
                continue;
            };
            for row in &read {
                if let Some(filter) = &entries.membership {
                    for id in row.ids() {
                        let index = self
                            .readable_at(id, place)
                            .then(|| self.dictionary.resolved_id(id))
                            .flatten()
                            .filter(|_| !self.dictionary.by_reference(id));
                        let Some(index) = index else {
                            unknown_membership = true;
                            continue;
                        };
                        let digest = self
                            .dictionary
                            .occurrence_digest(index, &mut self.summaries.digests);
                        bad_membership |= !filter.contains(&digest);
                    }
                }
                let (Some(bounds), Some(chosen), Some(predicate), Some(object)) =
                    (&entries.range, selected, row.predicate(), row.object())
                else {
                    continue;
                };
                if !self.readable_at(predicate, place) {
                    unknown_range = true;
                } else if self.dictionary.resolved_id(predicate) == Some(chosen) {
                    if !self.readable_at(object, place) {
                        unknown_range = true;
                    } else if let Some(WireTerm::Inline(_, _, value)) = self.dictionary.wire(object)
                    {
                        if value.kind() == bounds.kind {
                            low = low.into_iter().chain([value]).min();
                            high = high.into_iter().chain([value]).max();
                        } else {
                            bad_range = true;
                        }
                    } else {
                        // The object of a matching quad has another form than an inline value.
                        bad_range = true;
                    }
                }
            }
        }
        if let (Some(bounds), Some(_)) = (&entries.range, selected) {
            bad_range |= low != Some(&bounds.low) || high != Some(&bounds.high);
        }
        Ok((
            entries
                .range
                .as_ref()
                .map(|_| verdict(unknown_range, bad_range)),
            entries
                .membership
                .as_ref()
                .map(|_| verdict(unknown_membership, bad_membership)),
        ))
    }
}

/// The rows of the folded row frame of `arrival`, decoded again from its verified payload: the
/// frame decoded when it was folded, so no check can fail here.
fn rows_of(segment: &WireSegment<'_>, arrival: &Arrival) -> Result<Vec<SourceRow>, ResultError> {
    let frame = segment
        .frames
        .binary_search_by_key(&arrival.position, |frame| frame.position)
        .ok()
        .and_then(|at| segment.frames.get(at));
    let Some(WireFrame {
        envelope: Ok(envelope),
        payload:
            PayloadCheck {
                state: PayloadState::Verified(bytes),
                ..
            },
        ..
    }) = frame
    else {
        return Err(ResultError::Unsupported(
            "a folded row frame without verified bytes",
        ));
    };
    // The identity of a term for terms written alike only rejects repeated annotation rows, which
    // the fold already judged.
    decode_rows(arrival.kind, envelope.content, bytes, &|id| (true, id))
        .map_err(|_error| ResultError::Unsupported("a folded row frame whose rows do not decode"))
}
