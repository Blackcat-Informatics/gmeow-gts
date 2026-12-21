// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The mapping of first-generation terms and rows to the terms and lines of this generation
//! (P9 5.2 to 5.5), with the rules of 8.2 that judge them (5, 8, 9, 10 and 13).

use std::collections::{BTreeMap, HashMap};

use super::legacy::{encode_value, FloatForm, Value};
use crate::v2::rdf::Direction;

pub(crate) const RDF: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#";
pub(crate) const XSD_STRING: &str = "http://www.w3.org/2001/XMLSchema#string";

/// A term of this generation (P3, the term model).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) enum Term {
    Iri(String),
    Typed {
        lexical: String,
        datatype: String,
    },
    Lang {
        lexical: String,
        language: String,
        direction: Option<Direction>,
    },
    /// A blank node of a scope: the segment of the source (`-1` for the conversion vocabulary)
    /// and its label bytes.
    Blank {
        segment: i64,
        label: Vec<u8>,
    },
    Triple(usize, usize, usize),
}

/// The terms of the conversion, each once.
#[derive(Debug, Default)]
pub(crate) struct TermPool {
    terms: Vec<Term>,
    ids: HashMap<Term, usize>,
}

impl TermPool {
    pub(crate) fn intern(&mut self, term: Term) -> usize {
        if let Some(found) = self.ids.get(&term) {
            return *found;
        }
        let id = self.terms.len();
        self.ids.insert(term.clone(), id);
        self.terms.push(term);
        id
    }

    pub(crate) fn term(&self, id: usize) -> &Term {
        &self.terms[id]
    }

    /// The number of terms of the pool.
    pub(crate) fn len(&self) -> usize {
        self.terms.len()
    }

    pub(crate) fn is_node(&self, id: usize) -> bool {
        matches!(self.term(id), Term::Iri(_) | Term::Blank { .. })
    }

    pub(crate) fn is_iri(&self, id: usize) -> bool {
        matches!(self.term(id), Term::Iri(_))
    }
}

/// A line of the graph of the source (P3 5.1).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(crate) enum Row {
    Quad(usize, usize, usize, Option<usize>),
    Reifier(usize, usize, Option<usize>),
    Annotation(u64, usize, usize, usize, Option<usize>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RowKind {
    Quads,
    Reifies,
    Annot,
}

impl RowKind {
    fn width(self) -> usize {
        match self {
            Self::Quads | Self::Annot => 3,
            Self::Reifies => 4,
        }
    }
}

/// Which frame types the RDF mapping reads.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RdfFrame {
    Terms,
    Rows(RowKind),
    Snapshot,
}

impl RdfFrame {
    pub(crate) fn of(kind: &str) -> Option<Self> {
        Some(match kind {
            "terms" => Self::Terms,
            "quads" => Self::Rows(RowKind::Quads),
            "reifies" => Self::Rows(RowKind::Reifies),
            "annot" => Self::Rows(RowKind::Annot),
            "snapshot" => Self::Snapshot,
            _ => return None,
        })
    }
}

fn term_fields(kind: i128) -> &'static [&'static str] {
    match kind {
        0 | 2 => &["k", "v"],
        1 => &["k", "v", "l", "dt", "dir"],
        _ => &["k", "tt"],
    }
}

fn text(value: Option<&Value>) -> Result<&str, u8> {
    match value {
        Some(Value::Text(text)) => Ok(text),
        _ => Err(9),
    }
}

fn blank_label(
    value: Option<&Value>,
    anonymous: usize,
    snapshot: Option<usize>,
) -> Result<Vec<u8>, u8> {
    let label = match value {
        None => Vec::new(),
        Some(Value::InvalidText(bytes)) => bytes.clone(),
        Some(other) => text(Some(other))?.as_bytes().to_vec(),
    };
    let int = |number: usize| Value::Int(i128::try_from(number).unwrap_or(i128::MAX));
    // The label of the node within its segment (P3 6.1 `E([ordinal, label])`): the bare text of a
    // named blank node of the segment, `[ordinal, text]` in a snapshot, `[index]` for an anonymous
    // blank node of the segment and `[ordinal, index]` in a snapshot. The four shapes differ, so no
    // two nodes of one segment share a label.
    let inner = match (snapshot, label.is_empty()) {
        (None, false) => Value::Bytes(label),
        (None, true) => Value::Array(vec![int(anonymous)]),
        (Some(ordinal), false) => Value::Array(vec![int(ordinal), Value::Bytes(label)]),
        (Some(ordinal), true) => Value::Array(vec![int(ordinal), int(anonymous)]),
    };
    Ok(encode_value(&inner, FloatForm::Key))
}

fn integer_id(value: &Value) -> Result<i128, u8> {
    match value {
        Value::Int(number) => Ok(*number),
        _ => Err(9),
    }
}

/// The term ids that a term map names, for the check of earlier references.
fn reference_values<'v>(fields: &BTreeMap<&str, &'v Value>) -> Vec<&'v Value> {
    match fields.get("k") {
        Some(Value::Int(1)) => fields.get("dt").copied().into_iter().collect(),
        Some(Value::Int(3)) => match fields.get("tt") {
            Some(Value::Array(items)) => items.iter().collect(),
            _ => Vec::new(),
        },
        _ => Vec::new(),
    }
}

/// The extension keys of a map: the keys that are not text or not in `known`.
pub(crate) fn extensions(value: &Value, known: &[&str]) -> Value {
    Value::Map(
        value
            .entries()
            .unwrap_or_default()
            .iter()
            .filter(|(key, _)| key.text().is_none_or(|name| !known.contains(&name)))
            .cloned()
            .collect(),
    )
}

/// The fields of a frame that the generic value mapping carries (5.6a): `"to"`, the `"pub"` of a
/// frame that is not a `blob` frame, and the extension keys of the frame and its payload map.
pub(crate) fn frame_values(
    frame_type: &str,
    envelope: &Value,
    payload: &Value,
) -> Vec<(&'static str, Value)> {
    let mut values: Vec<(&'static str, Value)> = Vec::new();
    for (key, value) in envelope.entries().unwrap_or_default() {
        if key.is_text_key("to") {
            values.push(("to", value.clone()));
        } else if key.is_text_key("pub") && frame_type != "blob" {
            values.push(("pub", value.clone()));
        }
    }
    let extras = extensions(envelope, &["t", "d", "id", "prev", "x", "sig", "to", "pub"]);
    if !extras.entries().unwrap_or_default().is_empty() {
        values.push(("extension", extras));
    }
    let payload_fields: Option<&[&str]> = match frame_type {
        "snapshot" => Some(&["terms", "quads", "reifies", "annot", "blobs", "meta"]),
        "index" => Some(&["count", "head", "off", "ti", "dict", "mmr"]),
        _ => None,
    };
    if let (Some(fields), Value::Map(_)) = (payload_fields, payload) {
        let extras = extensions(payload, fields);
        if !extras.entries().unwrap_or_default().is_empty() {
            values.push(("payloadExtension", extras));
        }
    }
    values
}

/// One segment's source ids resolved into the common term pool (5.3, 5.4).
#[derive(Debug)]
pub(crate) struct RdfSegment {
    ordinal: usize,
    refs: Vec<usize>,
    notes: Vec<TermNote>,
}

/// One term map that holds keys the fold ignores (P9 5.6a): its zero-based index in the frame's
/// term list, the term it was converted to, and the map of the ignored keys.
#[derive(Clone, Debug)]
pub(crate) struct TermNote {
    pub(crate) index: usize,
    pub(crate) term: usize,
    pub(crate) keys: Value,
}

type Groups<'v> = Vec<(RowKind, &'v Value)>;

impl RdfSegment {
    pub(crate) fn new(ordinal: usize) -> Self {
        Self {
            ordinal,
            refs: Vec::new(),
            notes: Vec::new(),
        }
    }

    /// The term notes of the frame that `add_frame` accepted last, which the next call replaces.
    pub(crate) fn take_notes(&mut self) -> Vec<TermNote> {
        std::mem::take(&mut self.notes)
    }

    /// The term of a source id defined by an accepted frame (rule 5 otherwise).
    pub(crate) fn term(&self, source_id: i128) -> Result<usize, u8> {
        usize::try_from(source_id)
            .ok()
            .and_then(|id| self.refs.get(id).copied())
            .ok_or(5)
    }

    fn reference(&self, ident: i128, pending: &[usize]) -> usize {
        let existing = self.refs.len();
        let ident = usize::try_from(ident).unwrap_or(usize::MAX);
        if ident < existing {
            self.refs[ident]
        } else {
            pending[ident - existing]
        }
    }

    fn literal(
        &self,
        pool: &TermPool,
        fields: &BTreeMap<&str, &Value>,
        base: usize,
        pending: &[usize],
    ) -> Result<Term, u8> {
        let lexical = text(fields.get("v").copied())?.to_owned();
        let mut datatype = None;
        if let Some(dt) = fields.get("dt") {
            let reference = integer_id(dt)?;
            let target = self.reference(i128::try_from(base).unwrap_or(0) + reference, pending);
            let Term::Iri(iri) = pool.term(target) else {
                return Err(9);
            };
            datatype = Some(iri.clone());
        }
        let Some(language) = fields.get("l") else {
            if fields.contains_key("dir") {
                return Err(9);
            }
            return Ok(Term::Typed {
                lexical,
                datatype: datatype.unwrap_or_else(|| XSD_STRING.to_owned()),
            });
        };
        let language = text(Some(language))?.to_owned();
        let direction = match fields.get("dir") {
            None => None,
            Some(Value::Text(value)) if value == "ltr" => Some(Direction::Ltr),
            Some(Value::Text(value)) if value == "rtl" => Some(Direction::Rtl),
            Some(_) => return Err(9),
        };
        let expected = format!(
            "{RDF}{}",
            if direction.is_none() {
                "langString"
            } else {
                "dirLangString"
            }
        );
        if datatype.is_some_and(|datatype| datatype != expected) {
            return Err(9);
        }
        Ok(Term::Lang {
            lexical,
            language,
            direction,
        })
    }

    fn map_term(
        &self,
        pool: &TermPool,
        fields: &BTreeMap<&str, &Value>,
        kind: i128,
        pending: &[usize],
        snapshot: Option<usize>,
    ) -> Result<Term, u8> {
        let base = if snapshot.is_some() {
            self.refs.len()
        } else {
            0
        };
        match kind {
            0 => Ok(Term::Iri(text(fields.get("v").copied())?.to_owned())),
            1 => self.literal(pool, fields, base, pending),
            2 => Ok(Term::Blank {
                segment: i64::try_from(self.ordinal).unwrap_or(i64::MAX),
                label: blank_label(
                    fields.get("v").copied(),
                    self.refs.len() + pending.len(),
                    snapshot,
                )?,
            }),
            _ => {
                let Some(Value::Array(ids)) = fields.get("tt").copied() else {
                    return Err(9);
                };
                if ids.len() != 3 {
                    return Err(9);
                }
                let mut resolved = [0_usize; 3];
                let mut numbers = [0_i128; 3];
                for (slot, id) in numbers.iter_mut().zip(ids) {
                    *slot = integer_id(id)?;
                }
                let base = i128::try_from(base).unwrap_or(0);
                for (slot, number) in resolved.iter_mut().zip(numbers) {
                    *slot = self.reference(base + number, pending);
                }
                Ok(Term::Triple(resolved[0], resolved[1], resolved[2]))
            }
        }
    }

    fn row_positions(pool: &TermPool, kind: RowKind, resolved: &[Option<usize>]) -> Result<(), u8> {
        let predicate = if kind == RowKind::Reifies { 2 } else { 1 };
        let width = kind.width();
        for (index, id) in resolved.iter().enumerate() {
            let Some(id) = *id else { continue };
            if index == predicate && !pool.is_iri(id) {
                return Err(10);
            }
            if (index < predicate || index == width) && !pool.is_node(id) {
                return Err(10);
            }
        }
        Ok(())
    }

    /// The positions rule for the quad of a `quad` suppression target (rule 10).
    pub(crate) fn quad_positions(pool: &TermPool, resolved: &[Option<usize>]) -> Result<(), u8> {
        Self::row_positions(pool, RowKind::Quads, resolved)
    }

    fn reference_check(
        terms: &Value,
        groups: &Groups<'_>,
        already_defined: usize,
        snapshot: bool,
    ) -> Result<(), u8> {
        let shift = if snapshot { 0 } else { already_defined };
        let outside = |id: &Value, bound: usize| matches!(id, Value::Int(number) if !(0..i128::try_from(bound).unwrap_or(i128::MAX)).contains(number));
        if let Value::Array(items) = terms {
            for (index, term) in items.iter().enumerate() {
                let fields = term.fields();
                if reference_values(&fields)
                    .into_iter()
                    .any(|id| outside(id, shift + index))
                {
                    return Err(5);
                }
            }
        }
        let available = match terms {
            Value::Array(items) if snapshot => items.len(),
            _ => shift,
        };
        for (kind, group) in groups {
            let Value::Array(rows) = group else { continue };
            for row in rows {
                if let Value::Array(ids) = row {
                    if ids
                        .iter()
                        .take(kind.width() + 1)
                        .any(|id| outside(id, available))
                    {
                        return Err(5);
                    }
                }
            }
        }
        Ok(())
    }

    fn map_rows(
        &self,
        pool: &mut TermPool,
        groups: &Groups<'_>,
        base: usize,
        pending: &[usize],
    ) -> Result<Vec<Row>, u8> {
        let mut rows = Vec::new();
        let mut malformed = false;
        for (kind, group) in groups {
            let width = kind.width();
            let Value::Array(group) = group else { continue };
            for row in group {
                let Value::Array(ids) = row else {
                    malformed = true;
                    continue;
                };
                let resolved: Vec<Option<usize>> = ids
                    .iter()
                    .take(width + 1)
                    .map(|id| match id {
                        Value::Int(number) => Some(
                            self.reference(i128::try_from(base).unwrap_or(0) + number, pending),
                        ),
                        _ => None,
                    })
                    .collect();
                Self::row_positions(pool, *kind, &resolved)?;
                let refs: Vec<usize> = resolved.iter().copied().flatten().collect();
                if refs.len() != ids.len() || ![width, width + 1].contains(&refs.len()) {
                    malformed = true;
                    continue;
                }
                let graph = (refs.len() > width).then(|| refs[refs.len() - 1]);
                rows.push(match kind {
                    RowKind::Reifies => {
                        let triple = pool.intern(Term::Triple(refs[1], refs[2], refs[3]));
                        Row::Reifier(refs[0], triple, graph)
                    }
                    RowKind::Annot => Row::Annotation(1, refs[0], refs[1], refs[2], graph),
                    RowKind::Quads => Row::Quad(refs[0], refs[1], refs[2], graph),
                });
            }
        }
        if malformed {
            return Err(13);
        }
        Ok(rows)
    }

    /// Project one decoded RDF payload and retain its frame contribution.
    ///
    /// # Errors
    ///
    /// Returns the number of the rule of 8.2 that the frame breaks first in the order of this
    /// reading: 5, 8, 9, 10 or 13.
    pub(crate) fn add_frame(
        &mut self,
        pool: &mut TermPool,
        frame: RdfFrame,
        ordinal: usize,
        payload: &Value,
        envelope: &Value,
    ) -> Result<Vec<Row>, u8> {
        let fields = payload.fields();
        let empty = Value::Array(Vec::new());
        let (terms, groups): (&Value, Groups<'_>) = match frame {
            RdfFrame::Snapshot => {
                if !matches!(payload, Value::Map(_)) {
                    return Err(8);
                }
                let groups = [
                    (RowKind::Quads, "quads"),
                    (RowKind::Reifies, "reifies"),
                    (RowKind::Annot, "annot"),
                ]
                .into_iter()
                .filter_map(|(kind, key)| fields.get(key).map(|group| (kind, *group)))
                .collect();
                (fields.get("terms").copied().unwrap_or(&empty), groups)
            }
            RdfFrame::Terms => (payload, Vec::new()),
            RdfFrame::Rows(kind) => (&empty, vec![(kind, payload)]),
        };
        let snapshot = (frame == RdfFrame::Snapshot).then_some(ordinal);
        Self::reference_check(terms, &groups, self.refs.len(), snapshot.is_some())?;
        let Value::Array(terms) = terms else {
            return Err(8);
        };
        if groups
            .iter()
            .any(|(_, group)| !matches!(group, Value::Array(_)))
        {
            return Err(8);
        }
        if frame == RdfFrame::Snapshot
            && fields
                .get("blobs")
                .is_some_and(|blobs| !matches!(blobs, Value::Map(_)))
        {
            return Err(8);
        }
        let name = match frame {
            RdfFrame::Terms => "terms",
            RdfFrame::Rows(RowKind::Quads) => "quads",
            RdfFrame::Rows(RowKind::Reifies) => "reifies",
            RdfFrame::Rows(RowKind::Annot) => "annot",
            RdfFrame::Snapshot => "snapshot",
        };
        if frame_values(name, envelope, payload)
            .iter()
            .any(|(_, value)| value.contains_invalid_text())
        {
            return Err(9);
        }
        let mut pending: Vec<usize> = Vec::new();
        let mut invalid_triple = false;
        self.notes.clear();
        for (index, raw) in terms.iter().enumerate() {
            let fields = raw.fields();
            let kind = match (raw, fields.get("k")) {
                (Value::Map(_), Some(Value::Int(kind))) if (0..=3).contains(kind) => *kind,
                _ => return Err(9),
            };
            let mapped = self.map_term(pool, &fields, kind, &pending, snapshot)?;
            if let Term::Triple(subject, predicate, _) = &mapped {
                invalid_triple |= !(pool.is_node(*subject) && pool.is_iri(*predicate));
            }
            let id = pool.intern(mapped);
            pending.push(id);
            let ignored = Value::Map(
                raw.entries()
                    .unwrap_or_default()
                    .iter()
                    .filter(|(key, _)| {
                        key.text()
                            .is_none_or(|name| !term_fields(kind).contains(&name))
                    })
                    .cloned()
                    .collect(),
            );
            if ignored.contains_invalid_text() {
                return Err(9);
            }
            if !ignored.entries().unwrap_or_default().is_empty() {
                self.notes.push(TermNote {
                    index,
                    term: id,
                    keys: ignored,
                });
            }
        }
        if invalid_triple {
            return Err(10);
        }
        let base = if snapshot.is_some() {
            self.refs.len()
        } else {
            0
        };
        let rows = self.map_rows(pool, &groups, base, &pending)?;
        self.refs.extend(pending);
        Ok(rows)
    }
}
