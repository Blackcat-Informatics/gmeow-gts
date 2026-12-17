// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

use std::{collections::HashSet, sync::Arc};

use super::{
    terms::{resolve, Dictionary},
    Binding, FoldRow, Projector, Term, RDF_REIFIES,
};
use crate::v2::{Decoder, HeaderError, MalformedReason};

const QUADS: u64 = 2;
const REIFIER_BINDINGS: u64 = 3;
const ANNOTATIONS: u64 = 4;
const EMPTY_GRAPHS: u64 = 5;

pub(in crate::v2) fn run_values<'a, T: Copy + Eq>(
    cursor: &mut Decoder<'a>,
    count: u64,
    value: impl FnMut(&mut Decoder<'a>) -> Result<T, HeaderError>,
) -> Result<Vec<(T, u64)>, HeaderError> {
    let mut runs = Vec::new();
    cursor.runs(count, value, |_, value, _, rows| {
        runs.push((value, rows));
        Ok(())
    })?;
    Ok(runs)
}

pub(in crate::v2) fn expand_runs<T: Copy>(runs: &[(T, u64)]) -> impl Iterator<Item = T> + '_ {
    runs.iter()
        .flat_map(|&(value, rows)| (0..rows).map(move |_| value))
}

pub(in crate::v2) fn delta_column(
    cursor: &mut Decoder<'_>,
    count: u64,
) -> Result<Vec<u64>, HeaderError> {
    let mut previous = 0;
    cursor.column(count, |cursor| {
        previous = cursor.delta(previous)?;
        Ok(previous)
    })
}

impl Projector {
    pub(super) fn read_rows(
        &mut self,
        dictionary: &Dictionary,
        kind: u64,
        content: &[u8],
        bytes: &[u8],
    ) -> Result<(), HeaderError> {
        let mut fields = Decoder::new(content, 0);
        let mut cursor = Decoder::new(bytes, 0);
        if kind == EMPTY_GRAPHS {
            fields.record(1)?;
            let count = fields.positive()?;
            fields.end()?;
            self.projection.fold_counts.rows += count;
            cursor.record(1)?;
            let graphs = delta_column(&mut cursor, count)?;
            cursor.end()?;
            for graph in graphs {
                let graph = self.node(dictionary, graph, &cursor)?;
                self.projection.empty_graphs.insert(graph);
                self.projection
                    .fold_rows
                    .push(FoldRow::EmptyGraph { graph });
            }
            return Ok(());
        }

        fields.record(2)?;
        fields.code(2)?;
        let count = fields.positive()?;
        fields.end()?;
        self.projection.fold_counts.rows += count;
        let arity = match kind {
            QUADS => 4,
            ANNOTATIONS => 5,
            REIFIER_BINDINGS => 3,
            _ => return Err(fields.error(MalformedReason::UnregisteredValue)),
        };
        cursor.record(arity)?;
        let graphs = run_values(&mut cursor, count, |cursor| cursor.option(Decoder::uint))?;
        match kind {
            QUADS => {
                let predicates = run_values(&mut cursor, count, Decoder::uint)?;
                let objects = delta_column(&mut cursor, count)?;
                let subjects = delta_column(&mut cursor, count)?;
                cursor.end()?;
                let rows = expand_runs(&graphs)
                    .zip(expand_runs(&predicates))
                    .zip(objects)
                    .zip(subjects);
                for (((graph, predicate), object), subject) in rows {
                    let graph = self.resolve_graph(dictionary, graph, &cursor)?;
                    let subject = self.node(dictionary, subject, &cursor)?;
                    let predicate = self.iri(dictionary, predicate, &cursor)?;
                    let object = resolve(dictionary, object, &cursor)?;
                    self.projection
                        .quads
                        .insert((subject, predicate, object, graph));
                    self.projection.fold_rows.push(FoldRow::Quad {
                        subject,
                        predicate,
                        object,
                        graph,
                    });
                }
            }
            REIFIER_BINDINGS => {
                self.project_reifier_bindings(dictionary, &graphs, &mut cursor, count)?;
            }
            _ => self.project_annotations(dictionary, &graphs, &mut cursor, count)?,
        }
        Ok(())
    }

    /// Record the bindings of a `bindings` frame whose leaf is a term of the segment, with whether
    /// the referent is a `blob` referent (P3 section 7). A leaf that is a ground reference or a
    /// triple of leaves names no term of the dictionary and is walked past.
    pub(super) fn read_bindings(
        &mut self,
        dictionary: &Dictionary,
        bytes: &[u8],
    ) -> Result<(), HeaderError> {
        let mut cursor = Decoder::new(bytes, 0);
        for _ in 0..cursor.head(4)? {
            cursor.record(2)?;
            let mut term = None;
            let mut pending = 1_u32;
            let mut root = true;
            while pending > 0 {
                pending -= 1;
                let is_root = std::mem::replace(&mut root, false);
                cursor.record(2)?;
                match cursor.uint()? {
                    1 => {
                        let id = cursor.uint()?;
                        if is_root {
                            term = Some(self.position(dictionary, id, &cursor, |_| true)?);
                        }
                    }
                    2 => {
                        cursor.record(2)?;
                        let digest = cursor.head(2)?;
                        cursor.take(
                            usize::try_from(digest)
                                .ok()
                                .ok_or_else(|| cursor.error(MalformedReason::OutOfRange))?,
                        )?;
                        let name = cursor.head(2)?;
                        cursor.take(
                            usize::try_from(name)
                                .ok()
                                .ok_or_else(|| cursor.error(MalformedReason::OutOfRange))?,
                        )?;
                    }
                    3 => {
                        cursor.record(3)?;
                        pending += 3;
                    }
                    _ => return Err(cursor.error(MalformedReason::UnregisteredValue)),
                }
            }
            cursor.record(2)?;
            let blob = cursor.uint()? == 1;
            if blob {
                cursor.record(2)?;
                cursor.uint()?;
            }
            let digest = cursor.head(2)?;
            cursor.take(
                usize::try_from(digest)
                    .ok()
                    .ok_or_else(|| cursor.error(MalformedReason::OutOfRange))?,
            )?;
            if let Some(term) = term {
                self.projection.bindings.push(Binding { term, blob });
            }
        }
        cursor.end()
    }

    /// Project annotation rows: each reifier, predicate and object is a quad, and its count is the
    /// folded count of the annotation.
    fn project_annotations(
        &mut self,
        dictionary: &Dictionary,
        graphs: &[(Option<u64>, u64)],
        cursor: &mut Decoder<'_>,
        count: u64,
    ) -> Result<(), HeaderError> {
        let reifiers = delta_column(cursor, count)?;
        let predicates = delta_column(cursor, count)?;
        let objects = delta_column(cursor, count)?;
        let counts = delta_column(cursor, count)?;
        cursor.end()?;
        if counts.contains(&0) {
            return Err(cursor.error(MalformedReason::OutOfRange));
        }
        let mut annotations = HashSet::new();
        let written = |id| dictionary.written(id);
        for (((graph, &reifier), &predicate), &object) in expand_runs(graphs)
            .zip(&reifiers)
            .zip(&predicates)
            .zip(&objects)
        {
            if !annotations.insert((
                written(reifier),
                written(predicate),
                written(object),
                graph.map(written),
            )) {
                return Err(cursor.error(MalformedReason::UnorderedOrRepeated));
            }
        }
        for ((((graph, reifier), predicate), object), count) in expand_runs(graphs)
            .zip(reifiers)
            .zip(predicates)
            .zip(objects)
            .zip(counts)
        {
            let graph = self.resolve_graph(dictionary, graph, cursor)?;
            let subject = self.node(dictionary, reifier, cursor)?;
            let predicate = self.iri(dictionary, predicate, cursor)?;
            let object = resolve(dictionary, object, cursor)?;
            self.projection
                .quads
                .insert((subject, predicate, object, graph));
            self.projection.fold_rows.push(FoldRow::Annotation {
                count,
                reifier: subject,
                predicate,
                object,
                graph,
            });
        }
        Ok(())
    }

    /// Project reifier-binding rows as `(reifier, rdf:reifies, triple)` quads.
    fn project_reifier_bindings(
        &mut self,
        dictionary: &Dictionary,
        graphs: &[(Option<u64>, u64)],
        cursor: &mut Decoder<'_>,
        count: u64,
    ) -> Result<(), HeaderError> {
        let reifiers = delta_column(cursor, count)?;
        let triples = delta_column(cursor, count)?;
        cursor.end()?;
        let predicate = self.intern(Term::Iri(Arc::from(RDF_REIFIES)));
        for ((graph, reifier), triple) in expand_runs(graphs).zip(reifiers).zip(triples) {
            let graph = self.resolve_graph(dictionary, graph, cursor)?;
            let subject = self.node(dictionary, reifier, cursor)?;
            let object = self.position(dictionary, triple, cursor, |term| {
                matches!(term, Term::Triple(_))
            })?;
            self.projection
                .quads
                .insert((subject, predicate, object, graph));
            self.projection.fold_rows.push(FoldRow::ReifierBinding {
                reifier: subject,
                triple: object,
                graph,
            });
        }
        Ok(())
    }

    fn resolve_graph(
        &self,
        dictionary: &Dictionary,
        graph: Option<u64>,
        cursor: &Decoder<'_>,
    ) -> Result<Option<usize>, HeaderError> {
        graph
            .map(|id| self.node(dictionary, id, cursor))
            .transpose()
    }
}
