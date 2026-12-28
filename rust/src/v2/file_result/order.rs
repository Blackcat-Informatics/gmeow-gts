// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The check of a declared `canonical` order of a `terms` frame (P3 2.9, 11.1) and of a row frame
//! (P3 3.4, 11.2), by the finding `declared_order_violated` (P7 R11).

use std::collections::{HashMap, HashSet};

use super::{positioned_finding, FoldState, ResultError, SealedFinding, WireFrame, WireItem};
use crate::v2::{
    rdf::{decode_terms, reserved_runs, Gaps, LiteralShape, Located, ValueKey, WireTerm},
    reader::PayloadState,
    sparse::decode_rows,
    Decoder,
};

/// The code of the finding `declared_order_violated` (P2, section 6.1).
const DECLARED_ORDER_VIOLATED: u64 = 21;
/// The code `canonical` of `term_order` and of `row_order` (P2, section 4.3).
const CANONICAL: u64 = 1;
const TERMS: u64 = 1;
/// The code `triple` of `term_kind` and the last code of that enumeration (P2, section 4.3).
const TRIPLE: u64 = 4;
const LAST_TERM_KIND: u64 = 7;

/// The key of a term under the order of P3 11.1: the kind order first, then the key of the kind.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Key {
    Iri(Vec<u8>),
    Literal(Vec<u8>, u8, Vec<u8>),
    LiteralRef([u8; 32], u64, u8, Vec<u8>),
    Value(ValueKey),
    ValueRef([u8; 32], u64),
    Blank(Vec<u8>),
    Triple(u64, [u64; 3]),
}

/// What a later term needs of a term of a decoded frame: the text of an `iri`, which a datatype
/// names, and the depth of a `triple`, or `None` for a `triple` that is skipped.
enum Slot {
    Iri(Vec<u8>),
    Triple(Option<u64>),
    Other,
}

/// The decoded terms of a segment and the last term and row of each frame type, which the next
/// frame of the type follows when it declares `canonical`.
#[derive(Default)]
pub(super) struct Order {
    /// The terms of the folded frames, in the order of their ids.
    slots: Vec<Slot>,
    /// The ids of the frames that are not decoded or are refused, which name no term here.
    gaps: Gaps,
    /// The first and the last of the ids of each run of those frames whose terms are triples or of a
    /// kind that the reader does not know, in ascending order.
    unread_triples: Vec<(u64, u64)>,
    /// The last term of the nearest earlier `terms` frame, when it is decoded and canonical.
    last_term: Option<Key>,
    /// The last row of the nearest earlier frame of each row type, when it is decoded and canonical.
    last_row: HashMap<u64, Vec<u64>>,
}

/// The `order` that the content record of a `terms` frame declares.
fn terms_order(content: &[u8]) -> Option<u64> {
    let mut fields = Decoder::new(content, 0);
    fields.record(4).ok()?;
    fields.uint().ok()?;
    fields
        .list(|cursor| {
            cursor.record(2)?;
            cursor.uint()?;
            cursor.uint()
        })
        .ok()?;
    fields.code(2).ok()
}

/// The `order` that the content record of a `quads`, `reifier_bindings` or `annotations` frame
/// declares.
fn rows_order(content: &[u8]) -> Option<u64> {
    let mut fields = Decoder::new(content, 0);
    fields.record(2).ok()?;
    fields.code(2).ok()
}

fn form(shape: &LiteralShape) -> (u8, Vec<u8>) {
    match shape {
        LiteralShape::Typed(_) => (1, Vec::new()),
        LiteralShape::Language(tag, direction) => (
            match direction {
                None => 2,
                Some(crate::v2::rdf::Direction::Ltr) => 3,
                Some(crate::v2::rdf::Direction::Rtl) => 4,
            },
            tag.as_bytes().to_vec(),
        ),
    }
}

impl Order {
    /// The first id that no earlier `terms` frame reserves.
    fn next(&self) -> u64 {
        u64::try_from(self.slots.len() as u128 + self.gaps.total()).unwrap_or(u64::MAX)
    }

    /// Reserve the ids below `next`, the next id of the segment after a frame, that the frame does
    /// not define (P3 2.1). The runs of its `terms` content record `record` give their kinds.
    pub(super) fn reserve_to(&mut self, next: u64, record: Option<&[u8]>) {
        let mut first = self.next();
        if next <= first {
            return;
        }
        self.gaps.reserve(first.into(), (next - first).into());
        let runs = record.and_then(|content| reserved_runs(content, first.into(), true));
        for (kind, count) in runs.unwrap_or_default() {
            let last = first.saturating_add(count - 1);
            if kind == TRIPLE || kind > LAST_TERM_KIND {
                self.unread_triples.push((first, last));
            }
            first = last.saturating_add(1);
        }
    }

    /// The depth of the component `id` of a `triple`, 0 for a term that is no `triple`, or `None` for
    /// a `triple` that is skipped or stands in a frame that is not decoded (P3 2.9).
    fn depth(&self, id: u64) -> Option<u64> {
        match self.slot(id) {
            Some(Slot::Triple(depth)) => *depth,
            Some(_) => Some(0),
            None => {
                let at = self.unread_triples.partition_point(|&(_, last)| last < id);
                let unread = self.unread_triples.get(at);
                unread.is_none_or(|&(first, _)| id < first).then_some(0)
            }
        }
    }

    /// Take in an inner frame of type `kind` that is not decoded: the next frame of the type has no
    /// earlier term or row to follow (P3-79).
    pub(super) fn skip(&mut self, kind: u64) {
        if kind == TERMS {
            self.last_term = None;
        }
        self.last_row.remove(&kind);
    }

    /// The term with the id `id`, or `None` for an id that names no term here.
    fn slot(&self, id: u64) -> Option<&Slot> {
        match self.gaps.locate(id) {
            Located::Reserved => None,
            Located::Entry(index) => self.slots.get(index),
        }
    }

    /// The text of the datatype `id` of a typed literal that is defined as `own`, when it names an
    /// `iri` of a decoded frame that precedes the term.
    fn datatype(&self, id: u64, own: u64) -> Option<Vec<u8>> {
        if id >= own {
            return None;
        }
        match self.slot(id)? {
            Slot::Iri(text) => Some(text.clone()),
            _ => None,
        }
    }

    fn shape(&self, shape: &LiteralShape, own: u64) -> Option<(u8, Vec<u8>)> {
        match shape {
            LiteralShape::Typed(id) => Some((1, self.datatype(*id, own)?)),
            LiteralShape::Language(..) => Some(form(shape)),
        }
    }

    /// The key of the term `own` and the slot that later terms see, or `None` for a term whose key
    /// cannot be formed.
    fn key(&self, own: u64, term: &WireTerm) -> (Option<Key>, Slot) {
        match term {
            WireTerm::Iri(text) => (Some(Key::Iri(text.clone())), Slot::Iri(text.clone())),
            WireTerm::Literal(text, shape) => (
                self.shape(shape, own)
                    .map(|(form, tail)| Key::Literal(text.clone(), form, tail)),
                Slot::Other,
            ),
            WireTerm::LiteralRef(digest, length, shape) => (
                self.shape(shape, own)
                    .map(|(form, tail)| Key::LiteralRef(*digest, *length, form, tail)),
                Slot::Other,
            ),
            WireTerm::Inline(_, _, value) => (Some(Key::Value(value.clone())), Slot::Other),
            WireTerm::ValueRef(digest, length) => {
                (Some(Key::ValueRef(*digest, *length)), Slot::Other)
            }
            WireTerm::Blank(label) => (Some(Key::Blank(label.clone())), Slot::Other),
            WireTerm::Triple(parts) => {
                let depth = parts
                    .iter()
                    .map(|&part| self.depth(part).filter(|_| part < own))
                    .try_fold(0, |depth, part| part.map(|part| depth.max(part)))
                    .map(|depth| depth + 1);
                (
                    depth.map(|depth| Key::Triple(depth, *parts)),
                    Slot::Triple(depth),
                )
            }
        }
    }

    /// Judge a `terms` frame, which defines the ids from `base`, against its declared order.
    /// A frame that is not folded defines no term that a later frame can name.
    pub(super) fn terms(
        &mut self,
        frame: &WireFrame<'_>,
        item: &WireItem,
        fold: &FoldState,
        found: &mut Vec<(u8, Vec<u8>)>,
    ) -> Result<(), ResultError> {
        let (Ok(envelope), PayloadState::Verified(bytes)) = (&frame.envelope, &frame.payload.state)
        else {
            self.last_term = None;
            return Ok(());
        };
        if !matches!(fold, FoldState::Folded) {
            self.last_term = None;
            return Ok(());
        }
        let base = self.next();
        let mut formed = 0;
        let Ok(terms) = decode_terms(envelope.content, bytes, base, &mut formed, u64::MAX) else {
            self.last_term = None;
            return Ok(());
        };
        let canonical = terms_order(envelope.content) == Some(CANONICAL);
        let mut previous = self.last_term.take();
        let mut broken = false;
        let mut last = None;
        let mut typed = HashSet::new();
        for (index, term) in terms.iter().enumerate() {
            let own = base + index as u64;
            let (key, slot) = self.key(own, term);
            self.slots.push(slot);
            if let Some(key) = key {
                // One literal stored in two kinds is one term (P3-89): the typed literal as text
                // and as a typed value have one lexical form and one datatype.
                let whole = match (term, &key) {
                    (WireTerm::Literal(text, _), Key::Literal(_, 1, datatype)) => {
                        Some((text.clone(), datatype.clone()))
                    }
                    (WireTerm::Inline(text, datatype, _), _) => {
                        Some((text.as_bytes().to_vec(), datatype.as_bytes().to_vec()))
                    }
                    _ => None,
                };
                if canonical && whole.is_some_and(|whole| !typed.insert(whole)) {
                    broken = true;
                }
                if canonical && previous.as_ref().is_some_and(|before| *before >= key) {
                    broken = true;
                }
                previous = Some(key.clone());
                last = Some(key);
            }
        }
        if canonical {
            self.last_term = last;
            if broken {
                let finding = SealedFinding::at_position(frame.position, DECLARED_ORDER_VIOLATED);
                found.push((finding.step, positioned_finding(&finding, item)?));
            }
        }
        Ok(())
    }

    /// Judge a `quads`, `reifier_bindings` or `annotations` frame against its declared order.
    pub(super) fn rows(
        &mut self,
        frame: &WireFrame<'_>,
        item: &WireItem,
        fold: &FoldState,
        found: &mut Vec<(u8, Vec<u8>)>,
    ) -> Result<(), ResultError> {
        let (Ok(envelope), PayloadState::Verified(bytes), Some(kind)) =
            (&frame.envelope, &frame.payload.state, frame.frame_type)
        else {
            return Ok(());
        };
        let before = self.last_row.remove(&kind);
        if !matches!(fold, FoldState::Folded) || rows_order(envelope.content) != Some(CANONICAL) {
            return Ok(());
        }
        let Ok(rows) = decode_rows(kind, envelope.content, bytes, &|id| (true, id)) else {
            return Ok(());
        };
        let mut previous = before;
        let mut broken = false;
        for row in &rows {
            let key = row.key();
            if previous.as_ref().is_some_and(|before| *before >= key) {
                broken = true;
            }
            previous = Some(key);
        }
        if let Some(last) = previous {
            self.last_row.insert(kind, last);
        }
        if broken {
            let finding = SealedFinding::at_position(frame.position, DECLARED_ORDER_VIOLATED);
            found.push((finding.step, positioned_finding(&finding, item)?));
        }
        Ok(())
    }

    /// Judge a frame of type `kind` that is a `terms` frame or a row frame.
    pub(super) fn frame(
        &mut self,
        frame: &WireFrame<'_>,
        item: &WireItem,
        fold: &FoldState,
        found: &mut Vec<(u8, Vec<u8>)>,
    ) -> Result<(), ResultError> {
        match frame.frame_type {
            Some(TERMS) => self.terms(frame, item, fold, found),
            Some(2..=4) => self.rows(frame, item, fold, found),
            _ => Ok(()),
        }
    }
}
