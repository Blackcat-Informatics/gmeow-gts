// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The default graph of the visible dataset of the fold of the whole file, and the VALUES of that
//! fold, as the checks of a profile read them (P3 9.4; P7-42).

use std::collections::HashMap;

use crate::v2::rdf::{value_kind, BlobName, RdfProjection, Term};

/// `rdf:type`.
pub(super) const RDF_TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";
const LANG_STRING: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#langString";
const DIR_LANG_STRING: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#dirLangString";

/// The `value_kind` codes `uint` and `octets` (P3 1.5).
pub(super) const UINT: u8 = 2;
pub(super) const OCTETS: u8 = 5;

/// The typed value of a literal that has a pair in VALUES (P3, "Typed values").
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum Value {
    /// A `uint`.
    Uint(u64),
    /// `octets`.
    Octets(Vec<u8>),
    /// A value of another kind, with its `value_kind` code.
    Other(u8),
}

/// The `quad` lines of the default graph of the visible dataset, by subject and predicate, with
/// the terms and VALUES of the fold, by term index.
pub(super) struct Graph<'p> {
    projection: &'p RdfProjection,
    out: HashMap<usize, HashMap<usize, Vec<usize>>>,
    iris: HashMap<&'p str, usize>,
    bindings: Vec<(usize, Option<BlobName>)>,
}

impl<'p> Graph<'p> {
    /// The default graph of the visible dataset of `projection`.
    pub(super) fn new(projection: &'p RdfProjection) -> Self {
        let mut out: HashMap<usize, HashMap<usize, Vec<usize>>> = HashMap::new();
        for (subject, predicate, object, graph) in projection.visible_quads() {
            if graph.is_none() {
                out.entry(subject)
                    .or_default()
                    .entry(predicate)
                    .or_default()
                    .push(object);
            }
        }
        let iris = projection
            .terms()
            .iter()
            .enumerate()
            .filter_map(|(index, term)| match term {
                Term::Iri(text) => Some((text.as_ref(), index)),
                _ => None,
            })
            .collect();
        Self {
            projection,
            out,
            iris,
            bindings: projection.visible_bindings(),
        }
    }

    /// The visible bindings whose term is a term of the fold, each with the name of its referent
    /// when that is a blob.
    pub(super) fn bindings(&self) -> &[(usize, Option<BlobName>)] {
        &self.bindings
    }

    /// The subjects of the statements.
    pub(super) fn subjects(&self) -> impl Iterator<Item = usize> + '_ {
        self.out.keys().copied()
    }

    /// Every statement as its subject, predicate and object.
    pub(super) fn statements(&self) -> impl Iterator<Item = (usize, usize, usize)> + '_ {
        self.out.iter().flat_map(|(&subject, predicates)| {
            predicates.iter().flat_map(move |(&predicate, objects)| {
                objects
                    .iter()
                    .map(move |&object| (subject, predicate, object))
            })
        })
    }

    /// The index of the IRI `text`, when the fold holds it.
    pub(super) fn iri(&self, text: &str) -> Option<usize> {
        self.iris.get(text).copied()
    }

    /// The term at `index`.
    pub(super) fn term(&self, index: usize) -> Option<&'p Term> {
        self.projection.terms().get(index)
    }

    /// The text of the IRI at `index`.
    pub(super) fn iri_text(&self, index: usize) -> Option<&'p str> {
        match self.term(index) {
            Some(Term::Iri(text)) => Some(text),
            _ => None,
        }
    }

    /// The objects of the statements of `node` with the predicate `predicate`, which is `None`
    /// when the fold does not hold the predicate.
    pub(super) fn objects(&self, node: usize, predicate: Option<usize>) -> &[usize] {
        predicate
            .and_then(|predicate| self.out.get(&node)?.get(&predicate))
            .map_or(&[], Vec::as_slice)
    }

    /// The IRIs and blank nodes that state `(node, rdf:type, class)`, in ascending term index.
    pub(super) fn nodes_of(&self, class: Option<usize>) -> Vec<usize> {
        let (Some(class), Some(kind)) = (class, self.iri(RDF_TYPE)) else {
            return Vec::new();
        };
        let mut nodes: Vec<usize> = self
            .out
            .iter()
            .filter(|(node, predicates)| {
                predicates
                    .get(&kind)
                    .is_some_and(|classes| classes.contains(&class))
                    && matches!(self.term(**node), Some(Term::Iri(_) | Term::Blank { .. }))
            })
            .map(|(node, _)| *node)
            .collect();
        nodes.sort_unstable();
        nodes
    }

    /// The typed value of the literal at `index` when it has a pair in VALUES (P3, "Typed values"):
    /// a literal that the fold holds only as text has none.
    pub(super) fn value(&self, index: usize) -> Option<Value> {
        if !self.projection.value_terms().contains(&index) {
            return None;
        }
        let Some(Term::Literal { lexical, datatype }) = self.term(index) else {
            return None;
        };
        Some(match value_kind(self.iri_text(*datatype)?)? {
            UINT => Value::Uint(lexical.parse().ok()?),
            OCTETS => Value::Octets(hex(lexical)?),
            kind => Value::Other(kind),
        })
    }

    /// The value of the one statement of `node` with `predicate`, when there is exactly one.
    pub(super) fn one(&self, node: usize, predicate: Option<usize>) -> Option<Value> {
        match self.objects(node, predicate) {
            &[object] => self.value(object),
            _ => None,
        }
    }

    /// The datatype IRI of the literal at `index`: its datatype for a typed literal, and
    /// `rdf:langString` or `rdf:dirLangString` for a language literal; `None` for any other term.
    pub(super) fn datatype(&self, index: usize) -> Option<&'p str> {
        match self.term(index)? {
            Term::Literal { datatype, .. } => self.iri_text(*datatype),
            Term::Language { direction, .. } => Some(if direction.is_none() {
                LANG_STRING
            } else {
                DIR_LANG_STRING
            }),
            _ => None,
        }
    }
}

/// The bytes of the hexadecimal lexical form of an `octets` value.
fn hex(lexical: &str) -> Option<Vec<u8>> {
    let (pairs, rest) = lexical.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    pairs
        .iter()
        .map(|pair| {
            let text = std::str::from_utf8(pair).ok()?;
            u8::from_str_radix(text, 16).ok()
        })
        .collect()
}
