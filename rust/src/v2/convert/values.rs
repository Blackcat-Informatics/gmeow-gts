// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The conversion vocabulary and the value function `V` of P9 4.1, as the typed lines of the
//! labelling (L1 3.2).
//!
//! Every statement of the vocabulary is a `quad` in the named graph `D` (P9-16). The fresh blank
//! nodes of `V` are named in the scope `-1` of the conversion vocabulary (5.3), each by a counter,
//! so no two of them is one node and no source node is one of them.

use std::collections::{BTreeMap, BTreeSet};

use super::{
    legacy::{encode_value, FloatForm, Value},
    rdf::RDF,
    ConvertError,
};
use crate::v2::labelling::{Line, TermId, TermPool as LabelPool};

/// The namespace of the conversion vocabulary (P9 4).
pub(crate) const GTSC: &str = "https://w3id.org/gts/conversion#";
const XSD: &str = "http://www.w3.org/2001/XMLSchema#";

/// The uppercase hexadecimal digits of a byte string (P9 4.1).
const HEX_DIGITS: &[u8; 16] = b"0123456789ABCDEF";

/// The `record_kind` of a pair of VALUES (P3 6.2).
const VALUE_RECORD: i128 = 4;
/// The `value_kind` of `bool`, `int` and `octets` (P2).
const KIND_BOOL: i128 = 1;
const KIND_INT: i128 = 3;
const KIND_OCTETS: i128 = 5;

/// The scope of the conversion vocabulary (5.3): the segment that a blank node of it names.
const CONVERSION_SCOPE: i64 = -1;

/// The typed lines of `M(SF)` under construction, with the blank nodes and the vocabulary terms
/// that they name.
pub(crate) struct Builder {
    pub(crate) pool: LabelPool,
    pub(crate) lines: Vec<Line>,
    fresh: u64,
    /// The node `D` of the file, which is the subject of `D gtsc:segment S`.
    dataset: TermId,
    /// The graph `D` in which the vocabulary statements are stated (P9-16).
    graph: TermId,
    iris: BTreeMap<String, TermId>,
    /// The pairs of VALUES (P9 5.11): the `value_kind` and the literal that a typed field states.
    pairs: BTreeSet<(i128, TermId)>,
}

impl Builder {
    pub(crate) fn new() -> Self {
        let mut pool = LabelPool::new();
        let graph = conversion_blank(&mut pool, b"D");
        let dataset = graph;
        Self {
            pool,
            lines: Vec::new(),
            fresh: 0,
            dataset,
            graph,
            iris: BTreeMap::new(),
            pairs: BTreeSet::new(),
        }
    }

    /// The `value` record of each pair of VALUES (P3 6.2 item 4): the payload `[4, [kind, [1]]]`
    /// and the literal as the one term of the list.
    pub(crate) fn value_records(&self) -> Vec<Line> {
        self.pairs
            .iter()
            .map(|&(kind, literal)| Line::Record {
                payload: encode_value(
                    &Value::Array(vec![
                        Value::Int(VALUE_RECORD),
                        Value::Array(vec![Value::Int(kind), Value::Array(vec![Value::Int(1)])]),
                    ]),
                    FloatForm::Key,
                ),
                terms: vec![literal],
            })
            .collect()
    }

    /// The literal of a byte string, `xsd:hexBinary` of its uppercase digits, with its pair of
    /// VALUES of kind `octets`.
    pub(crate) fn octets(&mut self, bytes: &[u8]) -> TermId {
        let hex: String = bytes
            .iter()
            .flat_map(|byte| {
                [
                    char::from(HEX_DIGITS[usize::from(byte >> 4)]),
                    char::from(HEX_DIGITS[usize::from(byte & 0x0F)]),
                ]
            })
            .collect();
        let literal = self.typed_literal(&hex, "hexBinary");
        self.pairs.insert((KIND_OCTETS, literal));
        literal
    }

    /// The literal of a signed integer, `xsd:integer`, with its pair of VALUES of kind `int`.
    fn signed(&mut self, number: i128) -> TermId {
        let literal = self.typed_literal(&number.to_string(), "integer");
        self.pairs.insert((KIND_INT, literal));
        literal
    }

    /// The node `D` of the file.
    pub(crate) fn dataset(&self) -> TermId {
        self.dataset
    }

    /// A blank node of the conversion vocabulary named by `label`.
    pub(crate) fn named(&mut self, label: &[u8]) -> TermId {
        conversion_blank(&mut self.pool, label)
    }

    /// A fresh blank node of the conversion vocabulary.
    pub(crate) fn fresh_blank(&mut self) -> TermId {
        let mut label = b"v".to_vec();
        label.extend_from_slice(&self.fresh.to_be_bytes());
        self.fresh += 1;
        conversion_blank(&mut self.pool, &label)
    }

    /// The IRI term of `full`, made once.
    fn iri(&mut self, full: String) -> TermId {
        if let Some(id) = self.iris.get(&full) {
            return *id;
        }
        let id = self.pool.iri(full.as_bytes());
        self.iris.insert(full, id);
        id
    }

    fn vocabulary(&mut self, local: &str) -> TermId {
        self.iri(format!("{GTSC}{local}"))
    }

    fn rdf(&mut self, local: &str) -> TermId {
        self.iri(format!("{RDF}{local}"))
    }

    /// A `quad` of the vocabulary, stated in the graph `D` (P9-16).
    pub(crate) fn statement(&mut self, subject: TermId, predicate: TermId, object: TermId) {
        self.lines.push(Line::Quad {
            subject,
            predicate,
            object,
            graph: Some(self.graph),
        });
    }

    /// `subject gtsc:<local> object`, a statement of the vocabulary.
    pub(crate) fn vocab_statement(&mut self, subject: TermId, local: &str, object: TermId) {
        let predicate = self.vocabulary(local);
        self.statement(subject, predicate, object);
    }

    /// `subject rdf:type gtsc:<local>`.
    pub(crate) fn type_statement(&mut self, subject: TermId, local: &str) {
        let predicate = self.rdf("type");
        let class = self.vocabulary(local);
        self.statement(subject, predicate, class);
    }

    /// The literal of `text` as a plain string.
    pub(crate) fn text_literal(&mut self, text: &str) -> TermId {
        self.typed_literal(text, "string")
    }

    /// The literal of `text` with the datatype `xsd:<local>`.
    pub(crate) fn typed_literal(&mut self, text: &str, local: &str) -> TermId {
        let datatype = format!("{XSD}{local}");
        self.pool
            .literal(text.as_bytes(), datatype.as_bytes(), None, None)
    }

    /// The literal of a `gtsc` integer of the value `number`, typed `xsd:integer`.
    pub(crate) fn integer(&mut self, number: u64) -> TermId {
        self.signed(i128::from(number))
    }

    /// `V(value)` of P9 4.1: the term of the value, with the statements that define it.
    ///
    /// # Errors
    ///
    /// Returns [`ConvertError::Invariant`] for invalid text, which the earlier judgement of the
    /// frames rules out.
    pub(crate) fn value(&mut self, value: &Value) -> Result<TermId, ConvertError> {
        Ok(match value {
            Value::Text(text) => self.typed_literal(text, "string"),
            Value::Int(number) => self.signed(*number),
            Value::Bool(flag) => {
                let literal = self.typed_literal(if *flag { "true" } else { "false" }, "boolean");
                self.pairs.insert((KIND_BOOL, literal));
                literal
            }
            Value::Bytes(bytes) => self.octets(bytes),
            Value::Float(bits) => {
                let text = format!("{bits:016X}");
                let datatype = format!("{GTSC}Float64");
                self.pool
                    .literal(text.as_bytes(), datatype.as_bytes(), None, None)
            }
            Value::Null => self.vocabulary("Null"),
            Value::Simple(23) => self.vocabulary("Undefined"),
            Value::Simple(number) => {
                let datatype = format!("{GTSC}Simple");
                self.pool.literal(
                    number.to_string().as_bytes(),
                    datatype.as_bytes(),
                    None,
                    None,
                )
            }
            Value::Array(items) => self.array(items)?,
            Value::Map(entries) => self.map(entries)?,
            Value::Tagged(tag, content) => {
                let node = self.fresh_blank();
                self.type_statement(node, "Tagged");
                let tag = self.integer(*tag);
                self.vocab_statement(node, "tag", tag);
                let content = self.value(content)?;
                self.vocab_statement(node, "content", content);
                node
            }
            Value::InvalidText(_) => {
                return Err(ConvertError::Invariant(
                    "a value holds invalid text after its frame was judged",
                ))
            }
        })
    }

    /// An array: `rdf:nil` for no value, otherwise a chain of fresh cells (P9 4.1).
    fn array(&mut self, items: &[Value]) -> Result<TermId, ConvertError> {
        let nil = self.rdf("nil");
        if items.is_empty() {
            return Ok(nil);
        }
        let mut heads = Vec::with_capacity(items.len());
        let mut elements = Vec::with_capacity(items.len());
        for item in items {
            heads.push(self.fresh_blank());
            elements.push(self.value(item)?);
        }
        let first = self.rdf("first");
        let rest = self.rdf("rest");
        for (index, (head, element)) in heads.iter().zip(&elements).enumerate() {
            self.statement(*head, first, *element);
            let next = heads.get(index + 1).copied().unwrap_or(nil);
            self.statement(*head, rest, next);
        }
        Ok(heads[0])
    }

    /// A map: a fresh node of type `gtsc:Map` with one fresh entry for each pair (P9 4.1).
    fn map(&mut self, entries: &[(Value, Value)]) -> Result<TermId, ConvertError> {
        let node = self.fresh_blank();
        self.type_statement(node, "Map");
        for (key, value) in entries {
            let entry = self.fresh_blank();
            self.vocab_statement(node, "entry", entry);
            let key = self.value(key)?;
            self.vocab_statement(entry, "key", key);
            let value = self.value(value)?;
            self.vocab_statement(entry, "value", value);
        }
        Ok(node)
    }
}

/// A blank node of the conversion vocabulary: the scope `-1`, then the label (5.3).
fn conversion_blank(pool: &mut LabelPool, label: &[u8]) -> TermId {
    // The vocabulary is no segment of the source, so its ordinal is the largest one: no segment
    // ordinal reaches it, and `E([ordinal, label])` (P3 6.1) cannot equal a source identifier.
    let mut source = vec![0x82];
    source.extend(encode_value(
        &Value::Int(i128::from(CONVERSION_SCOPE)),
        FloatForm::Key,
    ));
    source.extend(encode_value(&Value::Bytes(label.to_vec()), FloatForm::Key));
    pool.blank(&source)
}
