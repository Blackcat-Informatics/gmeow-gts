// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The frames of registry version 3 that add nothing to the fold and are judged by their own
//! parts: the admission of a `summary` at `R11` and the comparison of its claims at `R19` (P5 4.5,
//! P5-23a to P5-23c), and the inert `state_page` and `executable` of P12-4 and P12-9.

use std::collections::HashMap;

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
    string_index::Verdict,
    summary::{check_content, check_payload, ClaimVerdict, Payload, SummaryClaims},
    HeaderError, MalformedReason,
};

/// The code of the finding `index_claim_failed`, and the reasons `summary_range` and
/// `summary_membership` (P2 9b).
const CLAIM_FAILED: u64 = 18;
const SUMMARY_RANGE: u64 = 101;
const SUMMARY_MEMBERSHIP: u64 = 102;
/// The reason `string_index` of `index_claim_failed` (P2 9b).
const STRING_INDEX: u64 = 104;
/// The step `R19` of the reader procedure (P7 1.4).
const CLAIM_STEP: u8 = 19;
/// The frame types of the row frames that a summary covers: `quads` through `empty_graphs`.
const FIRST_ROWS: u64 = 2;
const LAST_ROWS: u64 = 5;

/// A row frame of the segment kept until the summary that covers it is judged: where it stands,
/// whether the fold read its rows, and the definitions in force when it arrived (P5-23c).
#[derive(Clone, Copy)]
pub(super) struct Arrival {
    pub(super) position: usize,
    /// The frame type, `None` for a frame of no readable type.
    pub(super) kind: Option<u64>,
    pub(super) folded: bool,
    /// The first id of the dictionary that the frame does not define, and the first that it does.
    pub(super) next: u64,
    pub(super) before: u64,
    pub(super) hidden_before: u64,
}

/// What the comparison of the summaries of one segment keeps between frames.
#[derive(Default)]
pub(super) struct Summaries {
    /// The ordinary position of the next ordinary frame.
    pub(super) ordinary: u64,
    /// The exclusive end of the last admitted interval (P5-23a).
    end: u64,
    /// An ordinary frame that may contribute terms or rows without being read stands before the
    /// next summary, so no claim can be compared (P5-23c).
    pub(super) blocked: bool,
    /// Every ordinary frame of the segment, indexed by its ordinary position.
    pub(super) arrivals: Vec<Arrival>,
    /// The first id that the dictionary had not defined before the last frame arrived.
    seen: u64,
    /// The exclusive end of the last admitted interval of each `source_index` family (P5-23g).
    pub(super) source_ends: [u64; 7],
    /// The outcome of each `string_index` frame of the segment by position, once judged.
    strings: Option<Vec<(usize, Result<Verdict, HeaderError>)>>,
    /// The digest `D` of each term of the dictionary that a comparison has hashed (P5-23b).
    pub(super) digests: HashMap<usize, [u8; 32]>,
}

fn verdict(unknown: bool, contradicted: bool) -> ClaimVerdict {
    if unknown {
        ClaimVerdict::Unverified
    } else if contradicted {
        ClaimVerdict::Contradicted
    } else {
        ClaimVerdict::Verified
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
        let before = std::mem::replace(&mut self.summaries.seen, self.dictionary.next());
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
        self.summaries.arrivals.push(Arrival {
            position: frame.position,
            kind: frame.frame_type,
            folded: *fold == FoldState::Folded,
            next: self.dictionary.next(),
            before,
            hidden_before: self.hidden_before,
        });
        self.summaries.ordinary += 1;
    }

    /// The malformed value of a frame of registry version 3: the outcome of a value of a newer
    /// registry version, or `malformed_value` with the reason of the failure, and the frame is
    /// `opaque` with `malformed`.
    pub(super) fn refuse(
        &mut self,
        error: HeaderError,
        frame: &WireFrame<'_>,
        item: &WireItem,
        records: &mut Records,
    ) -> Result<FoldState, ResultError> {
        if let Some(fold) = self.unregistered(error, frame, records)? {
            return Ok(fold);
        }
        self.malformed(error, frame, item, records)
    }

    /// The outcome of a failure that no registry version changes: `malformed_value` with its
    /// reason, and the frame is `opaque` with `malformed`.
    pub(super) fn malformed(
        &mut self,
        error: HeaderError,
        frame: &WireFrame<'_>,
        item: &WireItem,
        records: &mut Records,
    ) -> Result<FoldState, ResultError> {
        records.item(frame, item, 11, 7, Some(malformed_code(error.reason)), None)?;
        self.integrity = 3;
        Ok(FoldState::Opaque(2))
    }

    /// The judgement of a `string_index` whose payload has verified (P5-23d and P5-23f): the pass of
    /// the segment decides its admission and compares its filter with the unit that it names. An
    /// index that fails a check gives `malformed_value` and is `opaque` with `malformed`; any
    /// other keeps `not_content`, and a contradicted binding gives `index_claim_failed` once.
    pub(super) fn string_index(
        &mut self,
        segment: &WireSegment<'_>,
        frame: &WireFrame<'_>,
        item: &WireItem,
        records: &mut Records,
    ) -> Result<FoldState, ResultError> {
        if let Some(error) = frame.payload.typed_failure {
            return self.malformed(error, frame, item, records);
        }
        let reader = self.reader_registry;
        let outcomes = self.summaries.strings.get_or_insert_with(|| {
            let read = segment.string_indexes(reader);
            let mut found: Vec<_> = read
                .indexes
                .iter()
                .map(|index| (index.position, Ok(index.status)))
                .chain(
                    read.faults
                        .iter()
                        .map(|fault| (fault.position, Err(fault.error))),
                )
                .collect();
            found.sort_by_key(|&(position, _)| position);
            found
        });
        let outcome = outcomes
            .binary_search_by_key(&frame.position, |&(position, _)| position)
            .ok()
            .map(|at| outcomes[at].1);
        match outcome {
            Some(Ok(Verdict::Contradicted)) => {
                let finding =
                    SealedFinding::with_reason(frame.position, CLAIM_FAILED, STRING_INDEX);
                records
                    .findings
                    .push((CLAIM_STEP, positioned_finding(&finding, item)?));
                Ok(FoldState::NotContent)
            }
            Some(Ok(_)) => Ok(FoldState::NotContent),
            Some(Err(error)) => self.refuse(error, frame, item, records),
            None => Err(ResultError::Unsupported(
                "a string index that the pass of its segment does not judge",
            )),
        }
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

    /// Check that the interval of the content record of a `summary` covers earlier ordinary frames
    /// after the last admitted interval (P5-23a).
    pub(super) fn summary_interval(&self, content: &[u8]) -> Result<(), HeaderError> {
        let (first, length) = check_content(content)?;
        let ordinary = self.summaries.ordinary;
        if length == 0 || first > ordinary || length > ordinary - first {
            Err(refused(MalformedReason::OutOfRange))
        } else if first < self.summaries.end {
            Err(refused(MalformedReason::UnorderedOrRepeated))
        } else {
            Ok(())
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
        if let Err(error) = self.summary_interval(envelope.content) {
            return self.refuse(error, frame, item, records);
        }
        if let Some(error) = frame.payload.typed_failure {
            return self.malformed(error, frame, item, records);
        }
        let entries = match check_payload(payload) {
            Ok(entries) => entries,
            Err(error) => return self.refuse(error, frame, item, records),
        };
        let end = first + length;
        self.summaries.end = end;
        let (range, membership) = self.compare(segment, frame, first..end, &entries)?;
        for (verdict, reason) in [(range, SUMMARY_RANGE), (membership, SUMMARY_MEMBERSHIP)] {
            if verdict == Some(ClaimVerdict::Contradicted) {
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
    pub(super) fn readable_at(
        &self,
        id: u64,
        (position, next, hidden_before): (usize, u64, u64),
    ) -> bool {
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
    ) -> Result<(Option<ClaimVerdict>, Option<ClaimVerdict>), ResultError> {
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
        let span = usize::try_from(covered.start)
            .ok()
            .zip(usize::try_from(covered.end).ok())
            .and_then(|(start, end)| self.summaries.arrivals.get(start..end))
            .ok_or(ResultError::Unsupported(
                "a summary whose interval holds no ordinary frame",
            ))?;
        for arrival in span {
            let Some(kind @ FIRST_ROWS..=LAST_ROWS) = arrival.kind else {
                continue;
            };
            if blocked {
                continue;
            }
            let place = (arrival.position, arrival.next, arrival.hidden_before);
            let Some(read) = arrival
                .folded
                .then(|| rows_of(segment, kind, arrival))
                .transpose()?
            else {
                unknown_membership = true;
                unknown_range |= kind == FIRST_ROWS;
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

/// The content record and the decoded payload of the frame at `position`, which verified when it
/// was folded.
pub(super) fn verified_bytes<'s>(
    segment: &'s WireSegment<'_>,
    position: usize,
) -> Result<(&'s [u8], &'s [u8]), ResultError> {
    let frame = segment
        .frames
        .binary_search_by_key(&position, |frame| frame.position)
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
            "a folded frame without verified bytes",
        ));
    };
    Ok((envelope.content, bytes))
}

/// The rows of the folded row frame of `arrival`, decoded again from its verified payload: the
/// frame decoded when it was folded, so no check can fail here.
pub(super) fn rows_of(
    segment: &WireSegment<'_>,
    kind: u64,
    arrival: &Arrival,
) -> Result<Vec<SourceRow>, ResultError> {
    let (content, bytes) = verified_bytes(segment, arrival.position)?;
    // The identity of a term for terms written alike only rejects repeated annotation rows, which
    // the fold already judged.
    decode_rows(kind, content, bytes, &|id| (true, id))
        .map_err(|_error| ResultError::Unsupported("a folded row frame whose rows do not decode"))
}
