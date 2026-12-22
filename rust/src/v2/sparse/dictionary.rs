// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The dictionary of the covered `terms` frames of a segment, formed with no value rebuilt (P7
//! section 3.9, THE DICTIONARY; P3, "The `terms` frame" and "Unreadable terms"), and the rules that
//! turn the ids of a row into a typed line.

use std::collections::{HashMap, HashSet};

use ciborium::value::Value;
use sha2::{Digest, Sha256};

use super::{
    bytes::HEX_DIGITS,
    rows::{RowKind, SourceRow},
};
use crate::v2::rdf::{Direction, Gaps, LiteralShape, Located, WireTerm};

/// The datatype of a value named by reference whose octets are not read.
const OCTETS: &str = "http://www.w3.org/2001/XMLSchema#hexBinary";

/// A term of the dictionary once its wire form is resolved.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) enum Term {
    Iri(String),
    Blank(String),
    Typed(String, String),
    Language(String, String, Option<Direction>),
    Triple([usize; 3]),
}

/// One id of the dictionary.
#[derive(Debug)]
struct Entry {
    wire: WireTerm,
    resolved: Option<usize>,
    written: u64,
}

/// A row after the rules of P3 turned its ids into terms.
#[derive(Clone, Copy, Debug)]
pub(in crate::v2) struct Line {
    pub(super) kind: RowKind,
    pub(super) a: usize,
    pub(super) b: usize,
    pub(super) c: usize,
    pub(super) graph: Option<usize>,
    pub(super) count: u64,
}

/// The terms of a segment and the ids that name them.
#[derive(Debug, Default)]
pub(in crate::v2) struct Dictionary {
    terms: Vec<Term>,
    interned: HashMap<Term, usize>,
    entries: Vec<Entry>,
    /// The ids that `terms` frames that are not decoded reserve.
    gaps: Gaps,
    written: HashMap<Vec<u8>, u64>,
    /// The terms of the pool that stand for a value named by reference.
    referenced: HashSet<usize>,
}

/// The digest `D` of the IRI `iri` (P5-23b): the SHA-256 digest of the deterministic encoding of
/// `[1, iri]`.
pub(in crate::v2) fn iri_digest(iri: &str) -> [u8; 32] {
    let record = Value::Array(vec![Value::from(1), Value::Text(iri.to_owned())]);
    Sha256::digest(crate::wire::encode(&record)).into()
}

/// The kind code of a wire term (P3, "The term model").
fn kind_code(wire: &WireTerm) -> u64 {
    match wire {
        WireTerm::Iri(_) => 1,
        WireTerm::Literal(..) => 2,
        WireTerm::Blank(_) => 3,
        WireTerm::Triple(_) => 4,
        WireTerm::LiteralRef(..) => 5,
        WireTerm::Inline(..) => 6,
        WireTerm::ValueRef(..) => 7,
    }
}

fn prefixed(out: &mut Vec<u8>, data: &[u8]) {
    out.extend((data.len() as u64).to_be_bytes());
    out.extend_from_slice(data);
}

fn placeholder(digest: &[u8; 32], length: u64) -> String {
    let hex: String = digest
        .iter()
        .flat_map(|byte| {
            [
                HEX_DIGITS[usize::from(byte >> 4)],
                HEX_DIGITS[usize::from(byte & 15)],
            ]
        })
        .map(char::from)
        .collect();
    format!("{hex}/{length}")
}

impl Dictionary {
    /// The first id that no term of the dictionary has.
    pub(in crate::v2) fn next(&self) -> u64 {
        u64::try_from(self.entries.len() as u128 + self.gaps.total()).unwrap_or(u64::MAX)
    }

    /// Reserve the `length` ids of a `terms` frame that is not decoded and has a well formed `runs`
    /// field: every one is an unreadable term (P3 2.1 and 2.8).
    pub(in crate::v2) fn reserve_ids(&mut self, length: u128) {
        self.gaps
            .reserve(self.entries.len() as u128 + self.gaps.total(), length);
    }

    fn entry(&self, id: u64) -> Option<&Entry> {
        match self.gaps.locate(id) {
            Located::Reserved => None,
            Located::Entry(index) => self.entries.get(index),
        }
    }

    /// The term of the pool with index `index`.
    pub(super) fn term(&self, index: usize) -> &Term {
        &self.terms[index]
    }

    pub(super) fn intern(&mut self, term: Term) -> usize {
        if let Some(&index) = self.interned.get(&term) {
            return index;
        }
        let index = self.terms.len();
        self.terms.push(term.clone());
        self.interned.insert(term, index);
        index
    }

    /// The pool index of the `iri` term with the text `text`.
    pub(super) fn lookup_iri(&self, text: &str) -> Option<usize> {
        self.interned.get(&Term::Iri(text.to_owned())).copied()
    }

    /// The pool index of the term with id `id`, when it resolved.
    pub(in crate::v2) fn resolved_id(&self, id: u64) -> Option<usize> {
        self.entry(id).and_then(|entry| entry.resolved)
    }

    /// The wire form of the term that a `terms` frame defines with id `id`, or `None` for an id
    /// that no frame defines or that a frame left undecoded reserves.
    pub(in crate::v2) fn wire(&self, id: u64) -> Option<&WireTerm> {
        self.entry(id).map(|entry| &entry.wire)
    }

    /// Whether the term of the pool with index `index` is an IRI.
    pub(in crate::v2) fn is_iri(&self, index: usize) -> bool {
        matches!(self.terms[index], Term::Iri(_))
    }

    /// The pool indexes of the three components of the triple term of the pool with index `index`,
    /// or `None` for any other term.
    pub(in crate::v2) fn triple_parts(&self, index: usize) -> Option<[usize; 3]> {
        match self.terms[index] {
            Term::Triple(parts) => Some(parts),
            _ => None,
        }
    }

    /// The digest `D` of the term of the pool with index `index` (P5-23b): the SHA-256 digest of
    /// the deterministic encoding of its record. A literal hashes its datatype or language text
    /// once more, and a triple term holds the digests of its three components. `cache` keeps each
    /// digest, so a term is hashed once however many rows name it.
    pub(in crate::v2) fn occurrence_digest(
        &self,
        index: usize,
        cache: &mut HashMap<usize, [u8; 32]>,
    ) -> [u8; 32] {
        if let Some(digest) = cache.get(&index) {
            return *digest;
        }
        let text = |text: &str| Value::Text(text.to_owned());
        let hashed = |value: &Value| Sha256::digest(crate::wire::encode(value));
        let record = match &self.terms[index] {
            Term::Iri(iri) => vec![Value::from(1), text(iri)],
            Term::Blank(label) => vec![Value::from(0), text(label)],
            Term::Typed(lexical, datatype) => vec![
                Value::from(2),
                text(lexical),
                Value::from(1),
                Value::Bytes(hashed(&text(datatype)).to_vec()),
            ],
            Term::Language(lexical, language, direction) => vec![
                Value::from(2),
                text(lexical),
                Value::from(match direction {
                    None => 2,
                    Some(Direction::Ltr) => 3,
                    Some(Direction::Rtl) => 4,
                }),
                Value::Bytes(hashed(&text(language)).to_vec()),
            ],
            Term::Triple(parts) => {
                let mut record = vec![Value::from(3)];
                for &part in parts {
                    record.push(Value::Bytes(self.occurrence_digest(part, cache).to_vec()));
                }
                record
            }
        };
        let digest: [u8; 32] = hashed(&Value::Array(record)).into();
        cache.insert(index, digest);
        digest
    }

    /// The kind of the term with id `id`, `0` when none is known.
    fn kind_at(&self, id: u64) -> u64 {
        self.entry(id).map_or(0, |entry| kind_code(&entry.wire))
    }

    pub(in crate::v2) fn invalid_position(&self, id: u64, valid: &[u64]) -> bool {
        let kind = self.kind_at(id);
        kind != 0 && !valid.contains(&kind)
    }

    /// The identity of the term with id `id` for terms written alike: whether it is defined, and the
    /// index of the first term written like it, else the id.
    pub(in crate::v2) fn alike(&self, id: u64) -> (bool, u64) {
        match (self.gaps.locate(id), self.entry(id)) {
            (Located::Reserved, _) => (true, u64::MAX - id),
            (_, Some(entry)) => (true, entry.written),
            (_, None) => (false, id),
        }
    }

    /// Whether the term with id `id` is named by reference, directly or inside a `triple` at any
    /// depth.
    pub(in crate::v2) fn by_reference(&self, id: u64) -> bool {
        match self.entry(id).map(|entry| &entry.wire) {
            Some(WireTerm::LiteralRef(..) | WireTerm::ValueRef(..)) => true,
            Some(WireTerm::Triple(parts)) => parts.iter().any(|&part| self.by_reference(part)),
            _ => false,
        }
    }

    /// Whether the term of the pool with index `index` stands for a value named by reference.
    pub(super) fn referenced(&self, index: usize) -> bool {
        self.referenced.contains(&index)
    }

    /// Add the terms of one decoded `terms` frame, in order.
    pub(in crate::v2) fn add(&mut self, terms: Vec<WireTerm>) {
        self.push(terms, true);
    }

    /// Reserve the ids of the terms of a `terms` frame that is not folded: each is an unreadable term
    /// (P3 2.8, item 6) that keeps its id.
    pub(in crate::v2) fn reserve(&mut self, terms: Vec<WireTerm>) {
        self.push(terms, false);
    }

    fn push(&mut self, terms: Vec<WireTerm>, folded: bool) {
        for wire in terms {
            let id = self.next();
            let resolved = self
                .resolve(&wire, id)
                .filter(|_| folded)
                .map(|term| self.intern(term));
            if let (Some(index), WireTerm::LiteralRef(..) | WireTerm::ValueRef(..)) =
                (resolved, &wire)
            {
                self.referenced.insert(index);
            }
            let key = self.written_key(&wire);
            let index = self.written.len() as u64;
            let written = *self.written.entry(key).or_insert(index);
            self.entries.push(Entry {
                wire,
                resolved,
                written,
            });
        }
    }

    fn written_key(&self, wire: &WireTerm) -> Vec<u8> {
        let mut key = vec![u8::try_from(kind_code(wire)).unwrap_or(0)];
        let alike = |key: &mut Vec<u8>, id: u64| {
            let (defined, index) = self.alike(id);
            key.push(u8::from(defined));
            key.extend(index.to_be_bytes());
        };
        let form = |key: &mut Vec<u8>, shape: &LiteralShape| match shape {
            LiteralShape::Typed(datatype) => {
                key.push(1);
                alike(key, *datatype);
            }
            LiteralShape::Language(language, direction) => {
                key.push(match direction {
                    None => 2,
                    Some(Direction::Ltr) => 3,
                    Some(Direction::Rtl) => 4,
                });
                prefixed(key, language.as_bytes());
            }
        };
        match wire {
            WireTerm::Iri(text) | WireTerm::Blank(text) => prefixed(&mut key, text),
            WireTerm::Literal(text, shape) => {
                prefixed(&mut key, text);
                form(&mut key, shape);
            }
            WireTerm::LiteralRef(digest, length, shape) => {
                key.extend_from_slice(digest);
                key.extend(length.to_be_bytes());
                form(&mut key, shape);
            }
            WireTerm::Triple(parts) => {
                for &part in parts {
                    alike(&mut key, part);
                }
            }
            WireTerm::Inline(lexical, datatype, _) => {
                prefixed(&mut key, lexical.as_bytes());
                prefixed(&mut key, datatype.as_bytes());
            }
            WireTerm::ValueRef(digest, length) => {
                key.extend_from_slice(digest);
                key.extend(length.to_be_bytes());
            }
        }
        key
    }

    /// The term that the wire term with id `id` resolves to, or `None` when the rules of P3 leave it
    /// unreadable.
    fn resolve(&self, wire: &WireTerm, id: u64) -> Option<Term> {
        match wire {
            WireTerm::Iri(text) => Some(Term::Iri(String::from_utf8(text.clone()).ok()?)),
            WireTerm::Blank(label) => {
                Some(Term::Blank(String::from_utf8_lossy(label).into_owned()))
            }
            WireTerm::Literal(text, shape) => {
                self.literal(String::from_utf8(text.clone()).ok()?, shape, id)
            }
            WireTerm::LiteralRef(digest, length, shape) => {
                self.literal(placeholder(digest, *length), shape, id)
            }
            WireTerm::Triple(parts) => {
                if parts.iter().any(|&part| part >= id) {
                    return None;
                }
                if self.invalid_position(parts[0], &[1, 3]) || self.invalid_position(parts[1], &[1])
                {
                    return None;
                }
                let mut resolved = [0; 3];
                for (slot, &part) in resolved.iter_mut().zip(parts) {
                    *slot = self.resolved_id(part)?;
                }
                Some(Term::Triple(resolved))
            }
            WireTerm::Inline(lexical, datatype, _) => {
                Some(Term::Typed(lexical.to_string(), (*datatype).to_owned()))
            }
            WireTerm::ValueRef(digest, length) => {
                Some(Term::Typed(placeholder(digest, *length), OCTETS.to_owned()))
            }
        }
    }

    fn literal(&self, lexical: String, shape: &LiteralShape, id: u64) -> Option<Term> {
        match shape {
            LiteralShape::Typed(datatype) => {
                if *datatype >= id || self.invalid_position(*datatype, &[1]) {
                    return None;
                }
                let Term::Iri(text) = self.term(self.resolved_id(*datatype)?) else {
                    return None;
                };
                Some(Term::Typed(lexical, text.clone()))
            }
            LiteralShape::Language(language, direction) => {
                Some(Term::Language(lexical, language.to_string(), *direction))
            }
        }
    }

    /// The line that `row` resolves to over the ids below `next`, or `None` when the rules of P3
    /// drop or hold it (P3, "What happens to a row").
    pub(in crate::v2) fn line(&self, row: &SourceRow, next: u64) -> Option<Line> {
        let mut slots: Vec<(u64, &[u64])> = match row.kind {
            RowKind::Quad | RowKind::Annotation => {
                vec![(row.a, &[1, 3][..]), (row.b, &[1]), (row.c, &[])]
            }
            RowKind::ReifierBinding => vec![(row.a, &[1, 3][..]), (row.b, &[4])],
            RowKind::EmptyGraph => Vec::new(),
        };
        let named = row.graph.is_some() || row.kind == RowKind::EmptyGraph;
        match (row.kind, row.graph) {
            (RowKind::EmptyGraph, _) => slots.push((row.a, &[1, 3])),
            (_, Some(graph)) => slots.push((graph, &[1, 3])),
            (_, None) => {}
        }
        if slots.iter().any(|&(id, _)| id >= next) {
            return None;
        }
        let mut ids = Vec::with_capacity(slots.len());
        for &(id, _) in &slots {
            ids.push(self.resolved_id(id)?);
        }
        if slots
            .iter()
            .any(|&(id, valid)| !valid.is_empty() && self.invalid_position(id, valid))
        {
            return None;
        }
        let graph = if named { ids.last().copied() } else { None };
        let mut line = Line {
            kind: row.kind,
            a: ids[0],
            b: 0,
            c: 0,
            graph,
            count: row.count,
        };
        match row.kind {
            RowKind::Quad | RowKind::Annotation => {
                line.b = ids[1];
                line.c = ids[2];
            }
            RowKind::ReifierBinding => line.b = ids[1],
            RowKind::EmptyGraph => line.graph = None,
        }
        Some(line)
    }
}
