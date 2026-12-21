// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The row frames of a segment after their payload check (P3, "The row frames" and "Columns and
//! their fixed codings"): the rows as the wire states them, in ids.

use std::collections::HashSet;

use crate::v2::{
    rdf::{delta_column, expand_runs, one_item, run_values},
    Decoder, HeaderError, MalformedReason,
};

/// The kind of a graph row; the value is the frame type that carries it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RowKind {
    Quad = 2,
    ReifierBinding = 3,
    Annotation = 4,
    EmptyGraph = 5,
}

/// A row as a frame writes it, in ids of its segment. A quad names the subject `a`, the predicate
/// `b` and the object `c`; a reifier binding the reifier `a` and the triple `b`; an annotation the
/// reifier `a`, the predicate `b` and the object `c` with its count; an empty graph the graph name
/// `a`.
#[derive(Clone, Copy, Debug)]
pub(in crate::v2) struct SourceRow {
    pub(super) kind: RowKind,
    pub(super) a: u64,
    pub(super) b: u64,
    pub(super) c: u64,
    pub(super) graph: Option<u64>,
    pub(super) count: u64,
}

impl SourceRow {
    /// The id of the predicate of a quad, which `per_predicate` of the index statistics counts.
    pub(in crate::v2) fn predicate(&self) -> Option<u64> {
        (self.kind == RowKind::Quad).then_some(self.b)
    }

    /// The three term ids of the row in the order of its wire record: the subject, predicate and
    /// object of a quad, the reifier and triple of a reifier binding (the third is unused), the
    /// reifier, predicate and object of an annotation, and the graph name of an empty graph (the
    /// others are unused).
    pub(in crate::v2) fn terms(&self) -> (u64, u64, u64) {
        (self.a, self.b, self.c)
    }

    /// The id of the graph name of the row, or `None` for the default graph.
    pub(in crate::v2) fn graph(&self) -> Option<u64> {
        self.graph
    }

    /// The id of the object of a quad, whose value the `value_range` of a summary reads.
    pub(in crate::v2) fn object(&self) -> Option<u64> {
        (self.kind == RowKind::Quad).then_some(self.c)
    }

    fn new(kind: RowKind, graph: Option<u64>) -> Self {
        Self {
            kind,
            a: 0,
            b: 0,
            c: 0,
            graph,
            count: 1,
        }
    }

    /// The key of the row under the order of P3 11.2, comparing term ids: the graph first, the
    /// default graph before the named graphs.
    pub(in crate::v2) fn key(&self) -> Vec<u64> {
        let mut key = match self.graph {
            None => vec![0, 0],
            Some(graph) => vec![1, graph],
        };
        match self.kind {
            RowKind::Quad => key.extend([self.b, self.c, self.a]),
            RowKind::ReifierBinding => key.extend([self.a, self.b]),
            RowKind::Annotation => key.extend([self.a, self.b, self.c]),
            RowKind::EmptyGraph => key.push(self.a),
        }
        key
    }

    /// The ids that the row names, for the test of a term by reference.
    pub(in crate::v2) fn ids(&self) -> Vec<u64> {
        let mut ids = vec![self.a];
        match self.kind {
            RowKind::Quad | RowKind::Annotation => ids.extend([self.b, self.c]),
            RowKind::ReifierBinding => ids.push(self.b),
            RowKind::EmptyGraph => {}
        }
        ids.extend(self.graph);
        ids
    }
}

/// The rows of a frame of type `kind` with the `content` record and the decoded payload `payload`.
/// `alike` gives the identity of a term for terms written alike, for the check that no two
/// annotation rows repeat.
///
/// # Errors
///
/// Returns the first malformed field of the content or the payload.
pub(in crate::v2) fn decode_rows(
    kind: u64,
    content: &[u8],
    payload: &[u8],
    alike: &dyn Fn(u64) -> (bool, u64),
) -> Result<Vec<SourceRow>, HeaderError> {
    let mut fields = Decoder::new(content, 0);
    let mut cursor = Decoder::new(payload, 0);
    if kind == RowKind::EmptyGraph as u64 {
        fields.record(1)?;
        let count = fields.positive()?;
        fields.end()?;
        one_item(payload)?;
        cursor.record(1)?;
        let graphs = delta_column(&mut cursor, count)?;
        cursor.end()?;
        return Ok(graphs
            .into_iter()
            .map(|graph| SourceRow {
                a: graph,
                ..SourceRow::new(RowKind::EmptyGraph, None)
            })
            .collect());
    }
    fields.record(2)?;
    fields.code(2)?;
    let count = fields.positive()?;
    fields.end()?;
    one_item(payload)?;
    let (kind, arity) = match kind {
        2 => (RowKind::Quad, 4),
        3 => (RowKind::ReifierBinding, 3),
        4 => (RowKind::Annotation, 5),
        _ => return Err(fields.error(MalformedReason::UnregisteredValue)),
    };
    cursor.record(arity)?;
    let graphs = run_values(&mut cursor, count, |cursor| cursor.option(Decoder::uint))?;
    let mut rows: Vec<SourceRow> = expand_runs(&graphs)
        .map(|graph| SourceRow::new(kind, graph))
        .collect();
    match kind {
        RowKind::Quad => {
            let predicates = run_values(&mut cursor, count, Decoder::uint)?;
            let objects = delta_column(&mut cursor, count)?;
            let subjects = delta_column(&mut cursor, count)?;
            cursor.end()?;
            let columns = expand_runs(&predicates).zip(objects).zip(subjects);
            for (row, ((predicate, object), subject)) in rows.iter_mut().zip(columns) {
                (row.a, row.b, row.c) = (subject, predicate, object);
            }
        }
        RowKind::ReifierBinding => {
            let reifiers = delta_column(&mut cursor, count)?;
            let triples = delta_column(&mut cursor, count)?;
            cursor.end()?;
            for (row, (reifier, triple)) in rows.iter_mut().zip(reifiers.into_iter().zip(triples)) {
                (row.a, row.b) = (reifier, triple);
            }
        }
        _ => {
            let reifiers = delta_column(&mut cursor, count)?;
            let predicates = delta_column(&mut cursor, count)?;
            let objects = delta_column(&mut cursor, count)?;
            let counts = delta_column(&mut cursor, count)?;
            cursor.end()?;
            if counts.contains(&0) {
                return Err(cursor.error(MalformedReason::OutOfRange));
            }
            for (index, row) in rows.iter_mut().enumerate() {
                row.a = reifiers[index];
                row.b = predicates[index];
                row.c = objects[index];
                row.count = counts[index];
            }
            let mut seen = HashSet::new();
            for row in &rows {
                let key = (
                    alike(row.a),
                    alike(row.b),
                    alike(row.c),
                    row.graph.map(alike),
                );
                if !seen.insert(key) {
                    return Err(cursor.error(MalformedReason::UnorderedOrRepeated));
                }
            }
        }
    }
    Ok(rows)
}
