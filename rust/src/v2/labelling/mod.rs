// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The canonical blank-node labelling of L1: the typed input, the walk, and the work budget of
//! L1 8.6, with the refusals of L1 7.11.
//!
//! A labelling is computed by [`label`], which takes the reader's limit, or by
//! [`label_metered`], which debits a read's labelling credit. Both run the same search-free pass
//! and the same walk; only the debits differ.

mod call;
mod canonical;
mod charges;
mod frames;
mod input;
mod meter;
mod partition;
mod run;
mod statistics;
mod terms;
mod twins;

use std::collections::BTreeMap;

use crate::v2::budget::ReadStopped;

pub use canonical::CanonicalNode;
pub use input::{Input, Line};
pub use run::{label, label_metered};
pub use statistics::{ComponentDimensions, ComponentStatistics, Factor, FactorKind, Statistics};
pub use terms::{TermId, TermPool};

/// The reason of an `input` refusal (L1 7.11, rules W1 to W4), in the order of the refusals.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum InputReason {
    /// A term does not fit the slot that holds it (W1 and W2).
    Slot,
    /// An annotation has a count below one (W3).
    Count,
    /// Two lines are identical (W4).
    Repeated,
}

/// The kind of term that a `graph` refusal names (L1 7.11, rule W5).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum GraphTerm {
    /// An IRI.
    Iri,
    /// A literal.
    Literal,
    /// A blank node.
    Blank,
    /// A triple term.
    Triple,
}

/// The quantity of a `width` refusal that does not fit in 64 bits (L1 7.11, rule W6).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum WidthQuantity {
    /// The total number of incidences.
    Incidences,
    /// The number of blank occurrences of the input.
    Occurrences,
    /// The encoded length of the input, or of one line with its occurrences.
    Length,
    /// A count, which is above `2^64 - 1` (L1 W6). An engine whose counts are `usize` cannot reach
    /// this refusal on a 64-bit target, but the refusal is kept for the rule.
    Count,
    /// A part of the result-path units exceeds the largest unsigned 64-bit value.
    Units,
}

/// The structural record of a failed twin test (L1 7.7).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Failure {
    /// The number of positions that were fixed when the test failed.
    pub path_position: u64,
    /// The number of nodes in the target cell of the failed test.
    pub tied_cell: u64,
    /// The number of blank nodes of the top component.
    pub component_nodes: u64,
    /// The number of lines of the top component.
    pub component_lines: u64,
}

/// A failed twin test and the source identifiers of its component and target cell (L1 7.7).
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Diagnostic {
    /// The four structural fields shared by the statistics and the limit refusal.
    pub failure: Failure,
    /// The source identifier of the smallest node of the top component.
    pub component_source: Vec<u8>,
    /// The source identifier of the first node of the target cell.
    pub cell_source: Vec<u8>,
}

/// The `limit` refusal of L1 8.3: the first charge that crossed the limit, with the failures that
/// the search-free pass found.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LimitRefusal {
    /// The failed twin tests of the search-free pass, in order.
    pub broken_by: Vec<Failure>,
    /// The source identifier of the smallest node of the top component that was walked.
    pub source: Vec<u8>,
    /// The number of blank nodes of that top component.
    pub nodes: u64,
    /// The running total of the walk when the limit was crossed.
    pub units: u64,
}

/// A refusal of the input or of the limit (L1 7.11).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LabellingRefusal {
    /// The input is not well formed (rules W1 to W4).
    Input(InputReason),
    /// An empty graph and a named graph share a term (rule W5). The `blank` field carries the
    /// smallest source identifier when the term is a blank node.
    Graph {
        /// The kind of the shared term.
        term: GraphTerm,
        /// The source identifier of the shared blank node, when `term` is [`GraphTerm::Blank`].
        blank: Option<Vec<u8>>,
    },
    /// A quantity does not fit in 64 bits (rule W6).
    Width(WidthQuantity),
    /// The walk passed the limit of the engine (L1 8.3).
    Limit(LimitRefusal),
}

/// Why a labelling did not complete.
#[derive(Debug)]
pub enum LabellingError {
    /// The input or the limit refused the labelling.
    Refused(LabellingRefusal),
    /// The read's labelling credit or caller's signal stopped a metered run (L1 8.6).
    Stopped(ReadStopped),
    /// An internal state that the algorithm should never reach was reached. The message names
    /// the broken invariant.
    Invariant(&'static str),
}

/// The canonical labelling of a valid input (L1 7.9, 7.6 and 7.15).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Labelling {
    /// The canonical node of each blank node, keyed by its source identifier.
    pub nodes: BTreeMap<Vec<u8>, CanonicalNode>,
    /// The sorted encodings of the lines, with each blank leaf fixed to its position.
    pub encodings: Vec<Vec<u8>>,
    /// The digest of the canonical line sequence.
    pub digest: [u8; 32],
    /// Whether the search-free pass found every twin test to pass (L1 7.10).
    pub guaranteed: bool,
    /// The statistics of the result path that the certificates define (L1 7.7).
    pub statistics: Statistics,
    /// Search-free failures in structural order, with source identifiers breaking ties.
    pub diagnostic: Vec<Diagnostic>,
}

/// The value of an identifier of the input as a `u64` (a mask or a fixed position).
///
/// INVARIANT: an identifier of the input is a count of the input's own nodes or lines, which is
/// below `usize::MAX`, and `usize` is at most 64 bits on every supported target.
#[expect(
    clippy::expect_used,
    reason = "INVARIANT: an identifier of the input fits in 64 bits"
)]
pub(crate) fn id64(id: usize) -> u64 {
    u64::try_from(id).expect("INVARIANT: an identifier of the input fits in 64 bits")
}
