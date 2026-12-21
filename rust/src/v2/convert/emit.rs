// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The wire form of the mapped fold (P9 step 3, the route through the wire reader): the quads of
//! the labelled input written as one segment that the existing reader and compaction consume.

use std::collections::HashMap;

use super::{blobs::HeldBlob, ConvertError};
use crate::model::{Quad, Term, TermKind};
use crate::v2::attachments::unit_digest;
use crate::v2::{
    import::{write_dataset, OtherRows},
    labelling::{Line, TermId, TermNode, TermPool},
    rdf::Direction,
    reader::ReadCapacity,
};
use ciborium::Value;

/// The segment bytes of the labelled set `lines` over `pool`, with the held blobs `held`: its quad,
/// reifier-binding and annotation lines as rows, its binding and suppression records as entries,
/// each literal of a pair of VALUES as a `literal_value` term (P3 2.2), and each held blob as a
/// `blob` frame. The wire reader forms its nested terms from the triple terms of the segment, so
/// nested-term and blob-declaration records are not written.
///
/// # Errors
///
/// Returns [`ConvertError::Invariant`] when a term of a line is outside `pool`, a term is not text,
/// a record has an unknown shape, or the importer refuses the segment.
pub(super) fn segment(
    pool: &TermPool,
    lines: &[Line],
    held: &[HeldBlob],
) -> Result<Vec<u8>, ConvertError> {
    let mut mapper = Mapper {
        pool,
        ids: HashMap::new(),
        iris: HashMap::new(),
        terms: Vec::new(),
        typed: typed_values(pool, lines)?,
        values: HashMap::new(),
    };
    let mut quads: Vec<Quad> = Vec::new();
    let mut other = OtherRows {
        blobs: held
            .iter()
            .map(|blob| {
                (
                    unit_digest(&blob.bytes),
                    blob.merged.media_type.clone(),
                    blob.bytes.clone(),
                )
            })
            .collect(),
        ..OtherRows::default()
    };
    for line in lines {
        match *line {
            Line::Quad {
                subject,
                predicate,
                object,
                graph,
            } => {
                let graph = graph.map(|graph| mapper.term(graph)).transpose()?;
                quads.push((
                    mapper.term(subject)?,
                    mapper.term(predicate)?,
                    mapper.term(object)?,
                    graph,
                ));
            }
            Line::ReifierBinding {
                reifier,
                triple,
                graph,
            } => {
                let graph = graph.map(|graph| mapper.term(graph)).transpose()?;
                other
                    .reifiers
                    .push((mapper.term(reifier)?, mapper.term(triple)?, graph));
            }
            Line::Annotation {
                count,
                reifier,
                predicate,
                object,
                graph,
            } => {
                let graph = graph.map(|graph| mapper.term(graph)).transpose()?;
                other.annotations.push((
                    count,
                    mapper.term(reifier)?,
                    mapper.term(predicate)?,
                    mapper.term(object)?,
                    graph,
                ));
            }
            Line::Record { .. } => {
                if let Line::Record { payload, terms } = line {
                    match record_kind(payload)? {
                        BINDING_RECORD => {
                            other
                                .bindings
                                .push(record_entry(&mut mapper, payload, terms)?);
                        }
                        SUPPRESSION_RECORD => {
                            other
                                .suppress
                                .push(record_entry(&mut mapper, payload, terms)?);
                        }
                        VALUE_RECORD => {
                            for term in terms {
                                mapper.term(*term)?;
                            }
                        }
                        _ => {}
                    }
                }
            }
            Line::EmptyGraph { .. } => {}
        }
    }
    other.values = mapper.values;
    write_dataset(&mapper.terms, quads, other, ReadCapacity::default())
        .map_err(|_error| ConvertError::Invariant("the wire segment of the mapped fold is refused"))
}

/// The `record_kind` of a binding and of a suppression entry (P3 6.2).
const BINDING_RECORD: i128 = 1;
const SUPPRESSION_RECORD: i128 = 2;
/// The `record_kind` of a pair of VALUES, `[4, [value_kind, [1]]]` (P3 6.2 item 4).
const VALUE_RECORD: i128 = 4;

/// The `typed_value` of the literal of each pair of VALUES in `lines`, keyed by the literal (P3
/// 1.5): `[1, bool]`, `[3, int]` or `[5, octets]`, read back from the lexical form that the
/// conversion generated for the value.
///
/// # Errors
///
/// Returns [`ConvertError::Invariant`] when a value record has an unknown shape, or its literal is
/// not one the conversion generates for its kind.
fn typed_values(pool: &TermPool, lines: &[Line]) -> Result<HashMap<TermId, Value>, ConvertError> {
    let mut typed = HashMap::new();
    for line in lines {
        let Line::Record { payload, terms } = line else {
            continue;
        };
        let (kind, body) = decode_record(payload)?;
        if kind != VALUE_RECORD {
            continue;
        }
        let ([Value::Integer(value_kind), _slot], [literal]) = (body.as_slice(), terms.as_slice())
        else {
            return Err(shape());
        };
        let Some(TermNode::Literal { lexical, .. }) = pool.node(*literal) else {
            return Err(shape());
        };
        let value = match (i128::from(*value_kind), &lexical[..]) {
            (1, b"true") => Value::Bool(true),
            (1, b"false") => Value::Bool(false),
            (3, digits) => {
                let number: i128 = text(digits)?.parse().map_err(|_cause| shape())?;
                Value::Integer(number.try_into().map_err(|_cause| shape())?)
            }
            (5, digits) => Value::Bytes(unhex(digits).ok_or_else(shape)?),
            _ => return Err(shape()),
        };
        typed.insert(
            *literal,
            Value::Array(vec![Value::Integer(*value_kind), value]),
        );
    }
    Ok(typed)
}

/// The bytes of an even-length text of hexadecimal digits.
fn unhex(digits: &[u8]) -> Option<Vec<u8>> {
    let (pairs, rest) = digits.as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    let nibble = |digit: u8| {
        char::from(digit)
            .to_digit(16)
            .and_then(|n| u8::try_from(n).ok())
    };
    pairs
        .iter()
        .map(|&[high, low]| Some(nibble(high)? << 4 | nibble(low)?))
        .collect()
}

/// The `record_kind` of a labelled record payload, `[record_kind, body]` (P3 6.2).
fn record_kind(payload: &[u8]) -> Result<i128, ConvertError> {
    let (kind, _body) = decode_record(payload)?;
    Ok(kind)
}

/// The record kind and the body of a labelled record payload.
fn decode_record(payload: &[u8]) -> Result<(i128, Vec<Value>), ConvertError> {
    let value: Value = ciborium::de::from_reader(payload).map_err(|_error| shape())?;
    let Value::Array(fields) = value else {
        return Err(shape());
    };
    let [Value::Integer(kind), Value::Array(body)] = fields.as_slice() else {
        return Err(shape());
    };
    Ok((i128::from(*kind), body.clone()))
}

/// The wire entry of a labelled record: a binding `[leaf, referent]` or a suppression entry
/// `[kind, body]` (P3 6.2 and 7.1, 9.1), with each term slot written as the wire leaf `[1, index]`
/// of the next term of the record's term list.
///
/// # Errors
///
/// Returns [`ConvertError::Invariant`] when the payload has an unknown shape, or the term list does
/// not match its slots.
fn record_entry(
    mapper: &mut Mapper<'_>,
    payload: &[u8],
    terms: &[TermId],
) -> Result<Value, ConvertError> {
    let (kind, body) = decode_record(payload)?;
    let mut slots = Slots {
        mapper,
        terms: terms.iter(),
    };
    if kind == BINDING_RECORD {
        let [slot, referent] = body.as_slice() else {
            return Err(shape());
        };
        return Ok(Value::Array(vec![slots.leaf(slot)?, referent.clone()]));
    }
    let Some((Value::Integer(entry_kind), fields)) = body.split_first() else {
        return Err(shape());
    };
    let entry_kind = u64::try_from(*entry_kind).map_err(|_error| shape())?;
    let entry = match (entry_kind, fields) {
        (1 | 3 | 4, [slot]) => slots.leaf(slot)?,
        (5, [name]) => name.clone(),
        (2 | 7, [subject, predicate, object, graph]) => Value::Array(vec![
            slots.leaf(subject)?,
            slots.leaf(predicate)?,
            slots.leaf(object)?,
            slots.option(graph)?,
        ]),
        (6, [reifier, triple, graph]) => Value::Array(vec![
            slots.leaf(reifier)?,
            slots.leaf(triple)?,
            slots.option(graph)?,
        ]),
        (8, [slot, referent]) => Value::Array(vec![slots.leaf(slot)?, referent.clone()]),
        _ => return Err(shape()),
    };
    Ok(Value::Array(vec![Value::from(entry_kind), entry]))
}

fn shape() -> ConvertError {
    ConvertError::Invariant("a labelled record of an unknown shape")
}

/// Writes the term slots of one record in order, each taking the next term of its term list.
struct Slots<'a, 'p, 't> {
    mapper: &'a mut Mapper<'p>,
    terms: std::slice::Iter<'t, TermId>,
}

impl Slots<'_, '_, '_> {
    /// The wire leaf `[1, index]` of a slot `[1]`, with the index of the next term.
    fn leaf(&mut self, slot: &Value) -> Result<Value, ConvertError> {
        if *slot != Value::Array(vec![Value::from(1)]) {
            return Err(shape());
        }
        let term = self.terms.next().ok_or(ConvertError::Invariant(
            "a labelled record has fewer terms than slots",
        ))?;
        let index = self.mapper.term(*term)?;
        Ok(Value::Array(vec![
            Value::from(1),
            Value::from(u64::try_from(index).map_err(|_error| shape())?),
        ]))
    }

    /// The wire form of an `option` slot: `[1]` when absent, `[2, leaf]` when present.
    fn option(&mut self, slot: &Value) -> Result<Value, ConvertError> {
        match slot {
            Value::Array(parts) => match parts.as_slice() {
                [Value::Integer(tag)] if u64::try_from(*tag) == Ok(1) => Ok(slot.clone()),
                [Value::Integer(tag), inner] if u64::try_from(*tag) == Ok(2) => {
                    Ok(Value::Array(vec![Value::from(2), self.leaf(inner)?]))
                }
                _ => Err(shape()),
            },
            _ => Err(shape()),
        }
    }
}

/// Interns the labelled terms as wire terms, each once, components before the terms that hold them.
struct Mapper<'p> {
    pool: &'p TermPool,
    ids: HashMap<TermId, usize>,
    /// The index of each IRI text, so that an IRI node and a datatype with one text are one term.
    iris: HashMap<String, usize>,
    terms: Vec<Term>,
    /// The `typed_value` of each literal of a pair of VALUES, by its labelled term.
    typed: HashMap<TermId, Value>,
    /// The `typed_value` of each such literal, by its wire term.
    values: HashMap<usize, Value>,
}

impl Mapper<'_> {
    fn term(&mut self, id: TermId) -> Result<usize, ConvertError> {
        if let Some(&index) = self.ids.get(&id) {
            return Ok(index);
        }
        let node = self.pool.node(id).cloned().ok_or(ConvertError::Invariant(
            "a labelled line names a term outside its pool",
        ))?;
        let term = match node {
            TermNode::Iri(bytes) => {
                let index = self.iri(&bytes)?;
                self.ids.insert(id, index);
                return Ok(index);
            }
            TermNode::Blank(source) => plain(TermKind::Bnode, hex(&source)),
            TermNode::Literal {
                lexical,
                datatype,
                language,
                direction,
            } => {
                if let Some(value) = self.typed.get(&id).cloned() {
                    let index = self.push(id, plain(TermKind::Literal, text(&lexical)?));
                    self.values.insert(index, value);
                    return Ok(index);
                }
                let datatype = match language {
                    Some(_) => None,
                    None => Some(self.iri(&datatype)?),
                };
                Term {
                    kind: TermKind::Literal,
                    value: Some(text(&lexical)?),
                    datatype,
                    lang: language.as_deref().map(text).transpose()?,
                    direction: direction.map(direction_text),
                    reifier: None,
                    triple: None,
                }
            }
            TermNode::Triple([subject, predicate, object]) => {
                let parts = (
                    self.term(subject)?,
                    self.term(predicate)?,
                    self.term(object)?,
                );
                Term {
                    kind: TermKind::Triple,
                    value: None,
                    datatype: None,
                    lang: None,
                    direction: None,
                    reifier: None,
                    triple: Some(parts),
                }
            }
        };
        Ok(self.push(id, term))
    }

    /// The wire term of the IRI `bytes`, made once.
    fn iri(&mut self, bytes: &[u8]) -> Result<usize, ConvertError> {
        let text = text(bytes)?;
        if let Some(&index) = self.iris.get(&text) {
            return Ok(index);
        }
        let index = self.terms.len();
        self.terms.push(plain(TermKind::Iri, text.clone()));
        self.iris.insert(text, index);
        Ok(index)
    }

    fn push(&mut self, id: TermId, term: Term) -> usize {
        let index = self.terms.len();
        self.terms.push(term);
        self.ids.insert(id, index);
        index
    }
}

fn plain(kind: TermKind, value: String) -> Term {
    Term {
        kind,
        value: Some(value),
        datatype: None,
        lang: None,
        direction: None,
        reifier: None,
        triple: None,
    }
}

fn text(bytes: &[u8]) -> Result<String, ConvertError> {
    String::from_utf8(bytes.to_vec())
        .map_err(|_error| ConvertError::Invariant("a labelled text is not UTF-8"))
}

/// The lower-case hexadecimal text of a blank node's source identifier, which is binary.
fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0F)]));
    }
    out
}

fn direction_text(direction: Direction) -> String {
    match direction {
        Direction::Ltr => "ltr".to_owned(),
        Direction::Rtl => "rtl".to_owned(),
    }
}
