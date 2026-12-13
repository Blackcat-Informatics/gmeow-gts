// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The lines of a fold before lowering (P3 section 5.1): the rows of its folded frames with each
//! `quad` and `reifier-binding` row kept once, the multiplicities of each annotation summed, and
//! the empty graphs that no other row names.

use std::collections::{BTreeMap, BTreeSet};

use crate::v2::rdf::FoldRow;

/// The fields that identify an annotation: its reifier, predicate, object and graph.
pub(super) type AnnotationKey = (usize, usize, usize, Option<usize>);

/// The lines of one fold over the term indices of its projection.
#[derive(Debug, Default)]
pub(super) struct LineSet {
    /// The `quad` and `reifier-binding` rows, each once, in ascending order.
    pub(super) rows: BTreeSet<FoldRow>,
    /// The `annotation` rows, each with the sum of its multiplicities.
    pub(super) annotations: BTreeMap<AnnotationKey, u64>,
    /// The graphs of the `empty-graph` rows that no other row of the fold names.
    pub(super) empty: BTreeSet<usize>,
    /// Whether a sum of multiplicities is above `2^64 - 1` (L1 7.11, rule W6).
    pub(super) width_refused: bool,
}

impl LineSet {
    /// Fold the rows of the folded frames into the lines of the fold.
    pub(super) fn new(rows: &[FoldRow]) -> Self {
        let mut named = BTreeSet::new();
        let mut empty = BTreeSet::new();
        let mut set = Self::default();
        let mut sums: BTreeMap<AnnotationKey, u128> = BTreeMap::new();
        for &row in rows {
            match row {
                FoldRow::EmptyGraph { graph } => {
                    empty.insert(graph);
                }
                FoldRow::Quad { graph, .. } | FoldRow::ReifierBinding { graph, .. } => {
                    named.extend(graph);
                    set.rows.insert(row);
                }
                FoldRow::Annotation {
                    count,
                    reifier,
                    predicate,
                    object,
                    graph,
                } => {
                    named.extend(graph);
                    *sums.entry((reifier, predicate, object, graph)).or_default() +=
                        u128::from(count);
                }
            }
        }
        set.empty = empty.difference(&named).copied().collect();
        for (key, sum) in sums {
            set.width_refused |= sum > u128::from(u64::MAX);
            set.annotations
                .insert(key, u64::try_from(sum).unwrap_or(u64::MAX));
        }
        set
    }

    /// The header length and the ordered term indices of every line (L1 3.7 and P3 6.4): a line's
    /// terms in slot order, its graph last.
    pub(super) fn parts(&self) -> Vec<(u128, Vec<usize>)> {
        let mut parts = Vec::new();
        for row in &self.rows {
            parts.push(match *row {
                FoldRow::Quad {
                    subject,
                    predicate,
                    object,
                    graph,
                } => (2, with_graph(vec![subject, predicate, object], graph)),
                FoldRow::ReifierBinding {
                    reifier,
                    triple,
                    graph,
                } => (2, with_graph(vec![reifier, triple], graph)),
                FoldRow::Annotation { .. } | FoldRow::EmptyGraph { .. } => continue,
            });
        }
        for &(reifier, predicate, object, graph) in self.annotations.keys() {
            parts.push((10, with_graph(vec![reifier, predicate, object], graph)));
        }
        for &graph in &self.empty {
            parts.push((1, vec![graph]));
        }
        parts
    }
}

fn with_graph(mut terms: Vec<usize>, graph: Option<usize>) -> Vec<usize> {
    terms.extend(graph);
    terms
}

#[cfg(test)]
mod tests {
    use super::*;

    fn annotation(count: u64) -> FoldRow {
        FoldRow::Annotation {
            count,
            reifier: 0,
            predicate: 1,
            object: 2,
            graph: None,
        }
    }

    #[test]
    fn annotation_multiplicities_sum_and_a_sum_above_the_width_is_refused() {
        let summed = LineSet::new(&[annotation(3), annotation(4)]);
        assert_eq!(
            summed.annotations.values().copied().collect::<Vec<_>>(),
            [7]
        );
        assert!(!summed.width_refused);

        let wide = LineSet::new(&[annotation(u64::MAX), annotation(1)]);
        assert!(wide.width_refused);
        assert_eq!(
            wide.annotations.values().copied().collect::<Vec<_>>(),
            [u64::MAX]
        );
    }

    #[test]
    fn repeated_quads_are_kept_once_and_an_empty_graph_a_row_names_is_dropped() {
        let quad = FoldRow::Quad {
            subject: 0,
            predicate: 1,
            object: 2,
            graph: Some(3),
        };
        let lines = LineSet::new(&[
            quad,
            quad,
            FoldRow::EmptyGraph { graph: 3 },
            FoldRow::EmptyGraph { graph: 4 },
        ]);
        assert_eq!(lines.rows.len(), 1);
        assert_eq!(lines.empty.iter().copied().collect::<Vec<_>>(), [4]);
    }
}
