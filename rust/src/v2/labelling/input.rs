// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The validated L1 input: typed lines, blank nodes in source order, and the encodings of
//! masked lines (L1 sections 3.2 to 3.7 and the well-formedness of 3.3).

use std::collections::{BTreeMap, BTreeSet};

use super::{
    terms::{TermId, TermNode, TermPool},
    GraphTerm, InputReason, LabellingRefusal, WidthQuantity,
};

/// The largest value of a 64-bit quantity (L1 2.1).
const MAX: u128 = u64::MAX as u128;

/// The node of a term that is not a blank node of the input.
const NO_NODE: usize = usize::MAX;

/// One typed line of the input (L1 3.2). Its terms are interned in one [`TermPool`].
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum Line {
    /// A `quad` line: `subject`, `predicate`, `object` and an optional graph.
    Quad {
        /// The subject term.
        subject: TermId,
        /// The predicate term, which must be an IRI.
        predicate: TermId,
        /// The object term.
        object: TermId,
        /// The graph term, or `None` for the default graph.
        graph: Option<TermId>,
    },
    /// A `reifier-binding` line: a reifier standing for a triple term.
    ReifierBinding {
        /// The reifier term.
        reifier: TermId,
        /// The triple term that the reifier stands for.
        triple: TermId,
        /// The graph term, or `None` for the default graph.
        graph: Option<TermId>,
    },
    /// An `annotation` line with its multiplicity, at least one.
    Annotation {
        /// The number of identical rows the line stands for.
        count: u64,
        /// The reifier term.
        reifier: TermId,
        /// The predicate term, which must be an IRI.
        predicate: TermId,
        /// The object term.
        object: TermId,
        /// The graph term, or `None` for the default graph.
        graph: Option<TermId>,
    },
    /// An `empty-graph` line for a named graph with no statement.
    EmptyGraph {
        /// The graph name.
        graph: TermId,
    },
    /// A `record` line: a constant payload and an ordered list of terms.
    Record {
        /// The payload, compared whole and never read.
        payload: Vec<u8>,
        /// The terms of the record, in list order.
        terms: Vec<TermId>,
    },
}

/// The fields of one line that encoding and counting need, checked by [`Input::new`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Shape {
    /// The tag of the kind (L1 3.7).
    pub(crate) tag: u8,
    /// The count of an annotation.
    pub(crate) count: Option<u64>,
    /// The payload of a record.
    pub(crate) payload: Option<Box<[u8]>>,
    /// The slots before the graph, in encoding order.
    pub(crate) terms: Vec<TermId>,
    /// The graph slot of a `quad`, `reifier-binding` or `annotation` line.
    pub(crate) graph: Option<TermId>,
    /// The encoding length of the line before its terms, with every leaf free.
    pub(crate) header: u128,
}

impl Shape {
    /// The slots of the line in table order (L1 3.2): its terms, then its graph.
    pub(crate) fn ordered(&self) -> impl Iterator<Item = TermId> + '_ {
        self.terms.iter().copied().chain(self.graph)
    }
}

/// Whether the terms of a line are checked against the rules of their slots (L1 3.2, W1).
fn shape_of(pool: &TermPool, line: &Line) -> Result<Shape, InputReason> {
    let is_iri = |term: TermId| matches!(pool.node(term), Some(TermNode::Iri(_)));
    let is_triple = |term: TermId| matches!(pool.node(term), Some(TermNode::Triple(_)));
    let known = |term: &TermId| pool.contains(*term);
    let shape = match line {
        Line::Quad {
            subject,
            predicate,
            object,
            graph,
        } => {
            if !is_iri(*predicate) {
                return Err(InputReason::Slot);
            }
            Shape {
                tag: 0x40,
                count: None,
                payload: None,
                terms: vec![*subject, *predicate, *object],
                graph: *graph,
                header: 2,
            }
        }
        Line::ReifierBinding {
            reifier,
            triple,
            graph,
        } => {
            if !is_triple(*triple) {
                return Err(InputReason::Slot);
            }
            Shape {
                tag: 0x41,
                count: None,
                payload: None,
                terms: vec![*reifier, *triple],
                graph: *graph,
                header: 2,
            }
        }
        Line::Annotation {
            count,
            reifier,
            predicate,
            object,
            graph,
        } => {
            if !is_iri(*predicate) {
                return Err(InputReason::Slot);
            }
            Shape {
                tag: 0x42,
                count: Some(*count),
                payload: None,
                terms: vec![*reifier, *predicate, *object],
                graph: *graph,
                header: 10,
            }
        }
        Line::EmptyGraph { graph } => Shape {
            tag: 0x43,
            count: None,
            payload: None,
            terms: vec![*graph],
            graph: None,
            header: 1,
        },
        Line::Record { payload, terms } => Shape {
            tag: 0x44,
            count: None,
            payload: Some(payload.as_slice().into()),
            terms: terms.clone(),
            graph: None,
            header: 17 + payload.len() as u128,
        },
    };
    if !shape.ordered().all(|term| known(&term)) {
        return Err(InputReason::Slot);
    }
    Ok(shape)
}

/// A labelling input whose lines have passed the well-formedness of L1 3.3 and whose blank
/// nodes are numbered in source order (L1 7.9, the source order).
#[derive(Debug)]
pub struct Input {
    node_count: usize,
    line_count: usize,
    pool: TermPool,
    shapes: Vec<Shape>,
    sources: Vec<Box<[u8]>>,
    node_of: Vec<usize>,
    occurrences: Vec<Vec<usize>>,
    line_nodes: Vec<Vec<usize>>,
}

impl Input {
    /// Check the lines of an input against L1 3.3 and number its blank nodes.
    ///
    /// # Errors
    ///
    /// Returns the typed refusal that L1 7.11 gives for the smallest code that applies: `input`
    /// for the rules W1 to W4, `graph` for W5 and `width` for W6.
    pub fn new(pool: TermPool, lines: &[Line]) -> Result<Self, LabellingRefusal> {
        let mut faults = BTreeSet::new();
        let mut seen = BTreeSet::new();
        let mut shapes = Vec::with_capacity(lines.len());
        let mut empty = BTreeSet::new();
        let mut named = BTreeSet::new();
        let mut widths = BTreeSet::new();
        let mut total_length = 0_u128;
        let mut total_occurrences = 0_u128;
        for line in lines {
            let shape = match shape_of(&pool, line) {
                Ok(shape) => shape,
                Err(reason) => {
                    faults.insert(reason);
                    continue;
                }
            };
            if shape.count == Some(0) {
                faults.insert(InputReason::Count);
            }
            let identity = (
                shape.tag,
                shape.terms.clone(),
                shape.graph,
                shape.payload.clone(),
            );
            if !seen.insert(identity) {
                faults.insert(InputReason::Repeated);
            }
            if shape.tag == 0x43 {
                empty.insert(shape.terms[0]);
            } else if let Some(graph) = shape.graph {
                named.insert(graph);
            }
            let (length, occurrences) = free_size(&pool, &shape);
            if length + 8 * occurrences > MAX {
                widths.insert(WidthQuantity::Length);
            }
            if occurrences > 0 {
                total_length += length;
            }
            total_occurrences += occurrences;
            shapes.push(shape);
        }
        if let Some(reason) = faults.into_iter().next() {
            return Err(LabellingRefusal::Input(reason));
        }
        if let Some(refusal) = graph_refusal(&pool, &empty, &named) {
            return Err(refusal);
        }
        if total_occurrences > MAX {
            widths.insert(WidthQuantity::Occurrences);
        }
        if total_length > MAX {
            widths.insert(WidthQuantity::Length);
        }
        if let Some(quantity) = widths.into_iter().next() {
            return Err(LabellingRefusal::Width(quantity));
        }
        let sources = blank_sources(&pool, &shapes);
        let node_count = sources.len();
        let line_count = shapes.len();
        let node_of = blank_nodes(&pool, &sources);
        let mut input = Self {
            node_count,
            line_count,
            pool,
            shapes,
            sources,
            node_of,
            occurrences: Vec::new(),
            line_nodes: Vec::new(),
        };
        input.occurrences = (0..input.shapes.len())
            .map(|line| input.walk_occurrences(line))
            .collect();
        input.line_nodes = input
            .occurrences
            .iter()
            .map(|found| {
                let mut distinct = found.clone();
                distinct.sort_unstable();
                distinct.dedup();
                distinct
            })
            .collect();
        Ok(input)
    }

    /// The number of blank nodes of the input.
    #[must_use]
    pub fn nodes(&self) -> usize {
        self.sources.len()
    }

    /// The number of lines of the input.
    #[must_use]
    pub fn lines(&self) -> usize {
        self.shapes.len()
    }

    /// The identifiers of the blank nodes, in source order.
    pub(crate) fn node_ids(&self) -> std::ops::Range<usize> {
        0..self.node_count
    }

    /// The identifiers of the lines, in input order.
    pub(crate) fn line_ids(&self) -> std::ops::Range<usize> {
        0..self.line_count
    }

    /// The source identifier of a node.
    pub(crate) fn source(&self, node: usize) -> &[u8] {
        &self.sources[node]
    }

    /// The encoding length of a line with every blank leaf free, and its blank occurrences
    /// (L1 3.7 and 3.4).
    pub(crate) fn free_size(&self, line: usize) -> (u128, u128) {
        free_size(&self.pool, &self.shapes[line])
    }

    /// The blank nodes of a line in occurrence order, one entry for each occurrence (L1 3.4).
    pub(crate) fn occurrences(&self, line: usize) -> &[usize] {
        &self.occurrences[line]
    }

    /// The distinct blank nodes of a line in ascending order (L1 4.1, the nodes of a line).
    pub(crate) fn line_nodes(&self, line: usize) -> &[usize] {
        &self.line_nodes[line]
    }

    fn walk_occurrences(&self, line: usize) -> Vec<usize> {
        let mut found = Vec::new();
        let mut pending: Vec<TermId> = self.shapes[line].ordered().collect();
        pending.reverse();
        while let Some(term) = pending.pop() {
            match self.pool.node(term) {
                Some(TermNode::Blank(_)) => found.push(self.node_of(term)),
                Some(TermNode::Triple(parts)) => {
                    pending.extend(parts.iter().rev().copied());
                }
                _ => {}
            }
        }
        found
    }

    /// The node of a blank term of a line. Every blank term of a line is numbered by
    /// [`blank_sources`], so the table holds a node for it.
    fn node_of(&self, term: TermId) -> usize {
        // INVARIANT: `blank_sources` numbers every blank term of every line, and a line's
        // occurrences are read only from its own terms, so the entry is never `NO_NODE`.
        self.node_of[term.index()]
    }

    /// The labels of a line's free nodes (L1 4.1): for each node not fixed, the ascending list of
    /// the numbers of its free occurrences in the line, numbered in walk order.
    pub(crate) fn incidences(
        &self,
        line: usize,
        fixed: &dyn Fn(usize) -> bool,
    ) -> BTreeMap<usize, Vec<u64>> {
        let mut labels: BTreeMap<usize, Vec<u64>> = BTreeMap::new();
        let mut number = 0_u64;
        for &node in self.occurrences(line) {
            if fixed(node) {
                continue;
            }
            labels.entry(node).or_default().push(number);
            number += 1;
        }
        labels
    }

    /// The encoding of a line (L1 3.7) with each blank leaf fixed to the position that `fixed`
    /// gives it, or free when `fixed` gives none.
    pub(crate) fn mask(&self, line: usize, fixed: &dyn Fn(usize) -> Option<u64>) -> Vec<u8> {
        let shape = &self.shapes[line];
        let mut out = vec![shape.tag];
        if let Some(count) = shape.count {
            push_u64(&mut out, count);
        }
        if let Some(payload) = &shape.payload {
            push_bytes(&mut out, payload);
            push_u64(&mut out, shape.terms.len() as u64);
        }
        self.encode_terms(&mut out, &shape.terms, fixed);
        if shape.tag != 0x43 && shape.tag != 0x44 {
            match shape.graph {
                None => out.push(0x20),
                Some(graph) => {
                    out.push(0x21);
                    self.encode_terms(&mut out, &[graph], fixed);
                }
            }
        }
        out
    }

    fn encode_terms(
        &self,
        out: &mut Vec<u8>,
        refs: &[TermId],
        fixed: &dyn Fn(usize) -> Option<u64>,
    ) {
        let mut pending: Vec<TermId> = refs.iter().rev().copied().collect();
        while let Some(term) = pending.pop() {
            match self.pool.node(term) {
                Some(TermNode::Iri(value)) => {
                    out.push(0x01);
                    push_bytes(out, value);
                }
                Some(TermNode::Literal {
                    lexical,
                    datatype,
                    language,
                    direction,
                }) => {
                    out.push(0x02);
                    push_bytes(out, lexical);
                    push_bytes(out, datatype);
                    match language {
                        None => out.push(0x20),
                        Some(tag) => {
                            out.push(0x21);
                            push_bytes(out, tag);
                        }
                    }
                    match direction {
                        None => out.push(0x20),
                        Some(direction) => {
                            out.push(0x21);
                            out.push(match direction {
                                crate::v2::rdf::Direction::Ltr => 0x30,
                                crate::v2::rdf::Direction::Rtl => 0x31,
                            });
                        }
                    }
                }
                Some(TermNode::Triple(parts)) => {
                    out.push(0x03);
                    pending.extend(parts.iter().rev().copied());
                }
                Some(TermNode::Blank(_)) => match fixed(self.node_of(term)) {
                    Some(position) => {
                        out.push(0x05);
                        push_u64(out, position);
                    }
                    None => out.push(0x04),
                },
                None => {}
            }
        }
    }
}

/// The encoding length with every blank leaf free, and the blank occurrences, of a shape.
fn free_size(pool: &TermPool, shape: &Shape) -> (u128, u128) {
    shape
        .ordered()
        .fold((shape.header, 0), |(length, occurrences), term| {
            let size = pool.size(term);
            (length + size.length, occurrences + size.occurrences)
        })
}

/// The variant code of a term: `iri` `0`, `literal` `1`, `blank` `2`, `triple` `3` (L1 7.11).
fn variant_code(node: &TermNode) -> u8 {
    match node {
        TermNode::Iri(_) => 0,
        TermNode::Literal { .. } => 1,
        TermNode::Blank(_) => 2,
        TermNode::Triple(_) => 3,
    }
}

/// The `graph` refusal of W5: the smallest variant among the terms that an `empty-graph` line
/// holds and another line carries, with the smallest source identifier of a blank one.
fn graph_refusal(
    pool: &TermPool,
    empty: &BTreeSet<TermId>,
    named: &BTreeSet<TermId>,
) -> Option<LabellingRefusal> {
    let conflicts: Vec<&TermNode> = empty
        .intersection(named)
        .filter_map(|id| pool.node(*id))
        .collect();
    let code = conflicts.iter().map(|node| variant_code(node)).min()?;
    let term = match code {
        0 => GraphTerm::Iri,
        1 => GraphTerm::Literal,
        2 => GraphTerm::Blank,
        _ => GraphTerm::Triple,
    };
    let blank = conflicts
        .iter()
        .filter_map(|node| match node {
            TermNode::Blank(source) if code == 2 => Some(source.as_ref()),
            _ => None,
        })
        .min()
        .map(<[u8]>::to_vec);
    Some(LabellingRefusal::Graph { term, blank })
}

fn blank_sources(pool: &TermPool, shapes: &[Shape]) -> Vec<Box<[u8]>> {
    let mut found = BTreeSet::new();
    for shape in shapes {
        let mut pending: Vec<TermId> = shape.ordered().collect();
        while let Some(term) = pending.pop() {
            match pool.node(term) {
                Some(TermNode::Blank(source)) => {
                    found.insert(source.clone());
                }
                Some(TermNode::Triple(parts)) => pending.extend(parts.iter().copied()),
                _ => {}
            }
        }
    }
    found.into_iter().collect()
}

// The positions below are indices of `sources`.
fn blank_nodes(pool: &TermPool, sources: &[Box<[u8]>]) -> Vec<usize> {
    (0..pool.len())
        .map(|index| match pool.node(TermId::from_index(index)) {
            Some(TermNode::Blank(source)) => sources
                .binary_search_by(|probe| probe.as_ref().cmp(source.as_ref()))
                .unwrap_or(NO_NODE),
            _ => NO_NODE,
        })
        .collect()
}

fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn push_bytes(out: &mut Vec<u8>, value: &[u8]) {
    push_u64(out, value.len() as u64);
    out.extend_from_slice(value);
}

#[cfg(test)]
mod tests {
    use crate::v2::labelling::terms::SIZE_CAP;

    /// INVARIANT: a triple term's size saturates at `2^64` rather than growing with its tree,
    /// so a shared deep term never makes a size overflow (L1 2.1, 7.11).
    #[test]
    fn a_nested_triple_size_saturates_at_the_width_cap() {
        let mut pool = super::TermPool::new();
        let blank = pool.blank(b"a");
        let predicate = pool.iri(b"p");
        let mut term = blank;
        for _ in 0..80 {
            term = pool
                .triple(term, predicate, term)
                .expect("a term of the pool");
        }
        assert_eq!(pool.size(term).occurrences, SIZE_CAP);
    }
}
