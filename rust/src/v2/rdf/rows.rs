// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

use std::{collections::HashSet, sync::Arc};

use super::{
    terms::{Dictionary, Named},
    Binding, FoldRow, Projector, Term, RDF_REIFIES,
};
use crate::v2::{Decoder, HeaderError, MalformedReason};

const QUADS: u64 = 2;
const REIFIER_BINDINGS: u64 = 3;
const ANNOTATIONS: u64 = 4;
const EMPTY_GRAPHS: u64 = 5;

/// The check that the payload of a row frame is one item and no byte follows it (P3 1.4, step 2),
/// which is judged before any column of the item.
pub(in crate::v2) fn one_item(payload: &[u8]) -> Result<(), HeaderError> {
    let mut cursor = Decoder::new(payload, 0);
    cursor.closed_item()?;
    cursor.end()
}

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
            one_item(bytes)?;
            cursor.record(1)?;
            let graphs = delta_column(&mut cursor, count)?;
            cursor.end()?;
            self.projection.fold_counts.rows += count;
            for graph in graphs {
                let Some(placed) = self.place(dictionary, &[(graph, Position::Node)], &cursor)?
                else {
                    continue;
                };
                let graph = placed[0];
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
        one_item(bytes)?;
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
                self.projection.fold_counts.rows += count;
                for (((graph, predicate), object), subject) in rows {
                    let mut slots = vec![
                        (subject, Position::Node),
                        (predicate, Position::Iri),
                        (object, Position::Any),
                    ];
                    slots.extend(graph.map(|graph| (graph, Position::Node)));
                    let Some(placed) = self.place(dictionary, &slots, &cursor)? else {
                        continue;
                    };
                    let (subject, predicate, object, graph) =
                        (placed[0], placed[1], placed[2], placed.get(3).copied());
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
        self.projection.fold_counts.rows += count;
        for ((((graph, reifier), predicate), object), count) in expand_runs(graphs)
            .zip(reifiers)
            .zip(predicates)
            .zip(objects)
            .zip(counts)
        {
            let mut slots = vec![
                (reifier, Position::Node),
                (predicate, Position::Iri),
                (object, Position::Any),
            ];
            slots.extend(graph.map(|graph| (graph, Position::Node)));
            let Some(placed) = self.place(dictionary, &slots, cursor)? else {
                continue;
            };
            let (subject, predicate, object, graph) =
                (placed[0], placed[1], placed[2], placed.get(3).copied());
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
        self.projection.fold_counts.rows += count;
        for ((graph, reifier), triple) in expand_runs(graphs).zip(reifiers).zip(triples) {
            let mut slots = vec![(reifier, Position::Node), (triple, Position::Triple)];
            slots.extend(graph.map(|graph| (graph, Position::Node)));
            let Some(placed) = self.place(dictionary, &slots, cursor)? else {
                continue;
            };
            let (subject, object, graph) = (placed[0], placed[1], placed.get(2).copied());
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

    /// The term of the projection that each of `slots` names, or none when the rules of P3 4.2
    /// leave the row out of the fold: a row that names an id that is not defined is dropped, a row
    /// that names an unreadable term is held, and a row that breaks a position rule is dropped. A
    /// projection that is not lenient refuses the frame instead.
    fn place(
        &mut self,
        dictionary: &Dictionary,
        slots: &[(u64, Position)],
        cursor: &Decoder<'_>,
    ) -> Result<Option<Vec<usize>>, HeaderError> {
        let mut indexes = Vec::with_capacity(slots.len());
        let mut refusal = None;
        for &(id, _) in slots {
            match dictionary.named(id) {
                Named::Term(index) => indexes.push(index),
                Named::Unreadable => {
                    self.projection.held_rows = true;
                    refusal = Some(MalformedReason::OutOfRange);
                    break;
                }
                Named::Undefined => {
                    refusal = Some(MalformedReason::OutOfRange);
                    break;
                }
            }
        }
        if refusal.is_none()
            && slots
                .iter()
                .zip(&indexes)
                .any(|(&(_, position), &index)| !position.admits(&self.projection.terms[index]))
        {
            refusal = Some(MalformedReason::ForbiddenCombination);
        }
        let Some(refusal) = refusal else {
            return Ok(Some(indexes));
        };
        if self.lenient {
            Ok(None)
        } else {
            Err(cursor.error(refusal))
        }
    }
}

/// What a field of a row may name (P3 1.2).
#[derive(Clone, Copy)]
enum Position {
    /// An `iri` or a `blank`.
    Node,
    /// An `iri`.
    Iri,
    /// A `triple`.
    Triple,
    /// Any term.
    Any,
}

impl Position {
    fn admits(self, term: &Term) -> bool {
        match self {
            Self::Node => matches!(term, Term::Iri(_) | Term::Blank { .. }),
            Self::Iri => matches!(term, Term::Iri(_)),
            Self::Triple => matches!(term, Term::Triple(_)),
            Self::Any => true,
        }
    }
}
