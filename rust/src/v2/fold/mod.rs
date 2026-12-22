// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The labelling input of the P3 folds and their labelling debits (P3 sections 5 and 6.4, P7
//! sections 3.3 and 3.4).
//!
//! The own fold of a segment (stage tag `3`, P7 `R15`) and the labelled set of the file (stage tag
//! `4`, P7 `R18`) are formed from the rows and terms of their folded frames. They are lowered to
//! the typed L1 input of [`crate::v2::labelling`] and labelled under the labelling credit of the
//! read. Each fold passes its refusals in the order of the reference engine: size, weight, term
//! node and width. A refused fold is not labelled and debits nothing.
//!
//! The fold reads terms and row frames. A segment with a frame of another content type has no
//! fold yet, and its outcome is [`FoldOutcome::NotFormed`].

mod budget;
mod lines;
mod terms;

use crate::v2::{
    budget::{LabellingStage, ReadStopped, WorkBudget},
    frame::{
        unknown_ancillary, CERTIFICATION, EXECUTABLE, SNAPSHOT, SOURCE_INDEX, STATE_PAGE,
        STRING_INDEX, STRUCTURAL_INDEX, SUMMARY,
    },
    labelling::{label_metered, Input, Labelling, LabellingError, LabellingRefusal, WidthQuantity},
    rdf::{project_segments, FrameIssue, ProjectionError, RdfProjection, RecordFindings},
    reader::{Dispatch, ReadCapacity, ReadStop, WireRead, WireSegment},
    DEFAULT_VALUE_TEXT_LIMIT,
};

use budget::FoldBudget;
pub(in crate::v2) use terms::blank_source;

/// Why a labelling phase ended without its outcome.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FoldFailure {
    /// The labelling credit or the caller's signal stopped the read.
    Stopped(ReadStopped),
    /// The labelling reached a state that its algorithm rules out. The message names the broken
    /// invariant. The read has no result to return and does not stop as if on a budget.
    Invariant(&'static str),
}

impl From<ReadStopped> for FoldFailure {
    fn from(stopped: ReadStopped) -> Self {
        Self::Stopped(stopped)
    }
}

/// Terms, rows, bindings, suppression, chunks, blobs, recipes, values, externals, packs, commits,
/// either index, parity, keys, sealed, snapshot, certification, summary, state page, executable
/// source index and string index frames.
const FOLDED_FRAME_TYPES: [u64; 26] = [
    1,
    2,
    3,
    4,
    5,
    6,
    7,
    8,
    9,
    10,
    11,
    12,
    13,
    14,
    15,
    16,
    17,
    18,
    SNAPSHOT,
    CERTIFICATION,
    STRUCTURAL_INDEX,
    SUMMARY,
    STATE_PAGE,
    EXECUTABLE,
    SOURCE_INDEX,
    STRING_INDEX,
];

/// The reason a fold's labelled set is refused (P3, the refusals of the labelled set). A refused
/// fold is not labelled and debits no labelling charge.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FoldRefusal {
    /// The folded size, counted before the union of the resolved lines, is above the limit on
    /// labelled lines (`refusal_size`).
    Size,
    /// The total weight of the labelled lines of the read is above its limit (`refusal_weight`).
    /// Once refused, every later fold of the read is refused the same way.
    Weight,
    /// Two distinct nested terms would receive one source identifier (`refusal_term_node`).
    TermNode,
    /// A quantity of the labelled set does not fit in 64 bits (`refusal_width`).
    Width,
}

/// The outcome of the labelling of one fold (P7 R15 for an own fold, R18 for the file).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FoldOutcome {
    /// The fold was labelled, and its labelling debited the labelling credit.
    Labelled(Box<Labelling>),
    /// The fold was refused before it was labelled, and debited nothing.
    Refused(FoldRefusal),
    /// The fold has content that this reader does not fold yet, so the fold was not formed and
    /// debited nothing.
    NotFormed(ProjectionError),
}

/// The labelling phases of one whole read (P7 R15 and R18): the own fold of each segment, then the
/// labelled set of the file, debiting the labelling credit. The limits of the labelled folds are
/// shared by all the folds of the read.
///
/// Every segment with a readable opener has an own fold, and a segment without one has none. A read
/// that stopped at `items_per_read` or at a wire depth refusal forms no fold and its content
/// digests are `absent` (P7 3.1 and 1.2). A torn tail or bytes that cannot be delimited end the
/// framing without that consequence: the items read before them are folded. A read of another
/// generation forms no fold either. A forward read runs no labelling and does not use this type
/// (P7 2.2 and 3.7).
#[derive(Debug)]
pub(crate) struct Folds {
    budget: FoldBudget,
    active: bool,
    unformed: Option<ReadStop>,
}

impl Folds {
    /// The labelling phases of `read`, once its wire phase is done.
    pub(crate) fn new(read: &WireRead<'_>, capacity: ReadCapacity) -> Self {
        Self {
            budget: FoldBudget::new(capacity.labelled_lines, capacity.labelled_bytes_per_read),
            active: read.dispatch == Some(Dispatch::SecondGeneration),
            unformed: read.stop.filter(|stop| {
                matches!(
                    stop,
                    ReadStop::ItemLimit { .. } | ReadStop::NestingDepth { .. }
                )
            }),
        }
    }

    /// The weight of the labelled lines of the folds labelled so far, in bytes: what the read has
    /// used of `labelled_bytes_per_read`.
    pub(crate) fn labelled_bytes(&self) -> u64 {
        self.budget.used()
    }

    /// Label the own fold of the segment at `ordinal` (P7 R15) and store its outcome on the segment.
    ///
    /// # Errors
    ///
    /// Returns the [`ReadStopped`] of the first debit that the labelling credit cannot cover, or of
    /// the caller's signal when it is observed, and the broken invariant of a labelling that
    /// reaches a state its algorithm rules out.
    pub(crate) fn own(
        &mut self,
        read: &mut WireRead<'_>,
        ordinal: usize,
        work: &mut WorkBudget<'_>,
    ) -> Result<(), FoldFailure> {
        if !self.active || read.segments[ordinal].opener.state().1.is_none() {
            return Ok(());
        }
        let outcome = match self.unformed {
            Some(stop) => FoldOutcome::NotFormed(ProjectionError::Framing(stop)),
            None => label_own(
                read,
                ordinal,
                &mut self.budget,
                work,
                LabellingStage::OwnFold,
            )?,
        };
        read.segments[ordinal].fold = Some(outcome);
        Ok(())
    }

    /// Label the labelled set of the file (P7 R18) and store its outcome on the read.
    ///
    /// # Errors
    ///
    /// Returns the [`ReadStopped`] of the first debit that the labelling credit cannot cover, or of
    /// the caller's signal when it is observed, and the broken invariant of a labelling that
    /// reaches a state its algorithm rules out.
    pub(crate) fn file(
        &mut self,
        read: &mut WireRead<'_>,
        work: &mut WorkBudget<'_>,
    ) -> Result<(), FoldFailure> {
        if !self.active {
            return Ok(());
        }
        let file = if let Some(stop) = self.unformed {
            FoldOutcome::NotFormed(ProjectionError::Framing(stop))
        } else {
            let (file, findings) = label_file(read, &mut self.budget, work)?;
            read.record_findings = findings;
            file
        };
        read.file_fold = Some(file);
        Ok(())
    }
}

/// The own fold of the segment at `ordinal` of a whole read, labelled once more at `stage` and
/// debited from `work`, with no limit of size or weight: the `L1` run of the canonical check of a
/// segment that the read has already folded, for a caller that keeps the labelling credit of its
/// own procedure (P9 section 6 step 4).
///
/// # Errors
///
/// Returns [`FoldFailure::Stopped`] at the first debit that `work` cannot cover, and
/// [`FoldFailure::Invariant`] when the labelling reaches a state that its algorithm rules out.
pub(crate) fn relabel_own(
    read: &WireRead<'_>,
    ordinal: usize,
    work: &mut WorkBudget<'_>,
    stage: LabellingStage,
) -> Result<FoldOutcome, FoldFailure> {
    label_own(
        read,
        ordinal,
        &mut FoldBudget::new(u64::MAX, u64::MAX),
        work,
        stage,
    )
}

/// The own fold of the segment at `ordinal`, labelled at `stage`: stage `3` in a read (P7 R15).
fn label_own(
    read: &WireRead<'_>,
    ordinal: usize,
    budget: &mut FoldBudget,
    work: &mut WorkBudget<'_>,
    stage: LabellingStage,
) -> Result<FoldOutcome, FoldFailure> {
    let segment = [(ordinal, &read.segments[ordinal])];
    let projection =
        match fold_projection(segment, read.reader_registry, read.formed_bytes_per_read) {
            Ok(projection) => projection,
            Err(error) => return Ok(FoldOutcome::NotFormed(error)),
        };
    budget.label(&projection, work, stage)
}

/// The labelled set of the file, the folds of every readable segment together, labelled at stage
/// `4` (P7 R18), with the findings of the file's fold about its record frames.
fn label_file(
    read: &WireRead<'_>,
    budget: &mut FoldBudget,
    work: &mut WorkBudget<'_>,
) -> Result<(FoldOutcome, RecordFindings), FoldFailure> {
    let readable = read
        .segments
        .iter()
        .enumerate()
        .filter(|(_, segment)| segment.opener.state().1.is_some());
    let projection =
        match fold_projection(readable, read.reader_registry, read.formed_bytes_per_read) {
            Ok(projection) => projection,
            Err(error) => return Ok((FoldOutcome::NotFormed(error), RecordFindings::default())),
        };
    let outcome = budget.label(&projection, work, LabellingStage::FileFold)?;
    Ok((outcome, projection.record_findings().clone()))
}

/// Project the segments of one fold after the check of its frame types. A frame of a type that the
/// fold does not read is reported before any segment is projected; a frame of a type that the
/// reader's registry version `reader_registry` does not hold and that is not critical gives the
/// fold nothing (P2-58). A frame that stops the fold of its segment, and every later frame of that
/// segment, is not checked here.
pub(crate) fn fold_projection<'w>(
    segments: impl IntoIterator<Item = (usize, &'w WireSegment<'w>)>,
    reader_registry: u64,
    formed_limit: u64,
) -> Result<RdfProjection, ProjectionError> {
    let segments: Vec<(usize, &'w WireSegment<'w>)> = segments.into_iter().collect();
    for &(segment, wire) in &segments {
        // The fold of a segment stops at a frame that gives `unsupported_critical`; that frame and
        // every later one give the fold nothing (P7 1.3, FOLD, rule 1).
        for frame in wire
            .frames
            .iter()
            .take_while(|frame| !frame.unknown_type_stops_fold)
        {
            let Ok(envelope) = &frame.envelope else {
                continue;
            };
            if !FOLDED_FRAME_TYPES.contains(&envelope.frame_type)
                && !unknown_ancillary(envelope.frame_type, envelope.critical, reader_registry)
            {
                return Err(ProjectionError::Frame {
                    segment,
                    position: frame.position,
                    issue: FrameIssue::UnsupportedFrameType(envelope.frame_type),
                });
            }
        }
    }
    project_segments(
        segments,
        DEFAULT_VALUE_TEXT_LIMIT,
        true,
        reader_registry,
        formed_limit,
    )
}

/// Label the input of one fold under `stage`. A width refusal of the input is the fold's refusal
/// `Width`. Any other refusal of a well-formed fold, and any refusal of a metered run, is an
/// invariant of the fold's construction and is returned as [`FoldFailure::Invariant`].
pub(super) fn label_input(
    input: Result<Input, LabellingRefusal>,
    work: &mut WorkBudget<'_>,
    stage: LabellingStage,
) -> Result<Result<Labelling, FoldRefusal>, FoldFailure> {
    let input = match input {
        Ok(input) => input,
        Err(LabellingRefusal::Width(
            WidthQuantity::Incidences
            | WidthQuantity::Occurrences
            | WidthQuantity::Length
            | WidthQuantity::Count
            | WidthQuantity::Units,
        )) => return Ok(Err(FoldRefusal::Width)),
        Err(LabellingRefusal::Input(_) | LabellingRefusal::Graph { .. }) => {
            return Err(FoldFailure::Invariant(
                "the fold lowers to a well-formed L1 input",
            ))
        }
        Err(LabellingRefusal::Limit(_)) => {
            return Err(FoldFailure::Invariant("a metered run has no limit"))
        }
    };
    match label_metered(&input, work, stage, u64::MAX) {
        Ok(labelling) => Ok(Ok(labelling)),
        Err(LabellingError::Stopped(stopped)) => Err(FoldFailure::Stopped(stopped)),
        Err(LabellingError::Refused(_)) => Err(FoldFailure::Invariant(
            "a metered run without a limit is not refused",
        )),
        Err(LabellingError::Invariant(message)) => Err(FoldFailure::Invariant(message)),
    }
}
