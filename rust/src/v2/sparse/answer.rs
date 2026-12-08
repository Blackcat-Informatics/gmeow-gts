// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The query and the typed answer of a read by range (P7 section 3.9, THE QUERY and THE ANSWER),
//! and the deterministic encoding of the answer.

use crate::v2::{file_result::ResultCapacity, read_result::head};

/// The code of the `access` value `sparse` (P2, enumerations of the typed result).
const ACCESS_SPARSE: u64 = 3;

/// What a read by range is asked for (P2, `query_target`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum QueryTarget {
    /// The rows of one graph: the default graph when the text is absent, else the graph named by
    /// the IRI with that text.
    Graph(Option<String>),
    /// The units of the digest.
    Unit(Vec<u8>),
}

/// The query of a read by range (P7 3.9, THE QUERY).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Query {
    /// The offset of the end of the segment asked.
    pub segment_end: u64,
    /// What the read asks for.
    pub target: QueryTarget,
    /// Whether the suppression entries of the segment apply to the rows of the answer.
    pub suppression: bool,
}

/// The reason that a read by range stops (P2, `range_reason`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RangeReason {
    /// The locator is not as `segment_end` requires.
    Locator = 1,
    /// The index item or the items after it are not as step INDEX requires.
    IndexItem = 2,
    /// The `offsets` item is not in its grammar or disagrees with the walk.
    Offsets = 3,
    /// The opener of the segment is not readable.
    Header = 4,
    /// A frame is not linked to the item before it.
    Identifier = 5,
    /// A frame is not verified by its payload or envelope.
    Payload = 6,
    /// The claims of the index are not in their grammar or properties.
    IndexClaims = 7,
    /// The index names a sealed or keys frame.
    Sealed = 8,
    /// A covered frame has a type outside the registry.
    FrameType = 9,
    /// A frame does not hold what the claim that named it states.
    Contradiction = 10,
    /// A capacity refuses the next range.
    Capacity = 11,
    /// The target of the query is not well formed.
    Query = 12,
    /// The hiding rule needs a value that is named by reference.
    Value = 13,
    /// The items of the segment are not laid out by the rule of step PLACE.
    Placement = 14,
    /// The holder fails the read of a range.
    Read = 15,
}

/// The outcome of a read by range (P2, `answer_outcome`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AnswerOutcome {
    /// The read answered the query.
    Answered = 1,
    /// The read stopped at a check that failed, for the reason of the answer.
    Unknown = 2,
}

/// The visibility of one row of an answer whose query applies suppression (P2,
/// `item_visibility`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ItemVisibility {
    /// No entry of the segment hides the row.
    Visible = 1,
    /// An entry of the segment hides the row.
    Hidden = 2,
}

/// The scope of an answer that passed step HEADER (P7 3.9, `answer_scope`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AnswerScope {
    /// The offset of the header of the segment answered.
    pub header_offset: u64,
    /// The offset of the index that the locator names.
    pub index_offset: u64,
    /// The `frame_count` that the index claims, once its checks 1 to 4 hold.
    pub frame_count: Option<u64>,
}

/// The value that an answer item is delivered with beside its record (P7 3.9, THE ANSWER).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ItemValue {
    /// The typed line of a row: its kind and the plain JSON text of each term in the order
    /// subject, predicate, object, graph (`null` for the default graph); the count of an
    /// annotation.
    Row {
        /// The row kind: `quad`, `reifier_binding`, `annotation` or `empty_graph`.
        kind: &'static str,
        /// The plain JSON form of each term of the line.
        terms: Vec<String>,
        /// The count of an annotation, `1` for every other row.
        count: u64,
    },
    /// The bytes of a unit.
    Unit(Vec<u8>),
}

/// One row or unit of an answer (P7 3.9, `answer_item`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AnswerItem {
    /// The item number that the `offsets` item gives the frame.
    pub position: u64,
    /// The index of the member in the directory of a `pack` frame.
    pub member: Option<u64>,
    /// The zero-based index of the row in its frame, `0` for a unit.
    pub index: u64,
    /// Whether the row names a term by reference.
    pub by_reference: bool,
    /// The visibility of the row, absent when no suppression is applied.
    pub visibility: Option<ItemVisibility>,
    /// The value of the item, which is no part of its encoding.
    pub value: ItemValue,
}

/// The answer of a read with the access `sparse` (P7 3.9, `answer`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Answer {
    /// The registry version of the reader.
    pub registry_version: u64,
    /// The capacity of the read.
    pub capacity: ResultCapacity,
    /// The query of the read.
    pub query: Query,
    /// Whether the read answered or stopped.
    pub outcome: AnswerOutcome,
    /// The reason of an `unknown` outcome.
    pub reason: Option<RangeReason>,
    /// The scope, present once the read has passed step HEADER.
    pub scope: Option<AnswerScope>,
    /// The items of an `answered` answer.
    pub items: Vec<AnswerItem>,
}

fn uint(out: &mut Vec<u8>, value: u64) {
    head(0, value, out);
}

fn array(out: &mut Vec<u8>, length: u64) {
    head(4, length, out);
}

fn option_uint(out: &mut Vec<u8>, value: Option<u64>) {
    match value {
        None => out.extend([0x81, 0x01]),
        Some(value) => {
            out.extend([0x82, 0x02]);
            uint(out, value);
        }
    }
}

fn boolean(out: &mut Vec<u8>, value: bool) {
    out.push(if value { 0xf5 } else { 0xf4 });
}

impl Query {
    fn encode(&self, out: &mut Vec<u8>) {
        array(out, 3);
        uint(out, self.segment_end);
        array(out, 2);
        match &self.target {
            QueryTarget::Graph(graph) => {
                uint(out, 1);
                match graph {
                    None => out.extend([0x81, 0x01]),
                    Some(text) => {
                        out.extend([0x82, 0x02]);
                        head(3, text.len() as u64, out);
                        out.extend_from_slice(text.as_bytes());
                    }
                }
            }
            QueryTarget::Unit(digest) => {
                uint(out, 2);
                head(2, digest.len() as u64, out);
                out.extend_from_slice(digest);
            }
        }
        boolean(out, self.suppression);
    }
}

impl AnswerItem {
    fn encode(&self, out: &mut Vec<u8>) {
        array(out, 5);
        uint(out, self.position);
        option_uint(out, self.member);
        uint(out, self.index);
        boolean(out, self.by_reference);
        option_uint(out, self.visibility.map(|visibility| visibility as u64));
    }
}

impl Answer {
    /// The deterministic CBOR encoding of the answer: a definite array of seven fields, an option
    /// written `[1]` when absent and `[2, value]` when present (P7 3.9, THE ANSWER).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        array(&mut out, 7);
        uint(&mut out, self.registry_version);
        array(&mut out, 11);
        let read = &self.capacity.read;
        for value in [
            read.stored_bytes_per_frame,
            read.decoded_bytes_per_frame,
            read.labelling_units,
            self.capacity.cryptographic_units,
            read.labelled_lines,
            read.decoded_bytes_per_read,
            read.items_per_read,
            self.capacity.rebuilt_bytes_per_read,
            self.capacity.formed_bytes_per_read,
            read.labelled_bytes_per_read,
            ACCESS_SPARSE,
        ] {
            uint(&mut out, value);
        }
        self.query.encode(&mut out);
        uint(&mut out, self.outcome as u64);
        option_uint(&mut out, self.reason.map(|reason| reason as u64));
        match self.scope {
            None => out.extend([0x81, 0x01]),
            Some(scope) => {
                out.extend([0x82, 0x02]);
                array(&mut out, 3);
                uint(&mut out, scope.header_offset);
                uint(&mut out, scope.index_offset);
                option_uint(&mut out, scope.frame_count);
            }
        }
        array(&mut out, self.items.len() as u64);
        for item in &self.items {
            item.encode(&mut out);
        }
        out
    }
}
