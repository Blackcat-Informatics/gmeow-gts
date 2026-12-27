// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The terms of a fold as L1 terms (P3 section 6.4, the reference engine's `FoldTerms`): the weight
//! of each term that the lines reach, the nested triple terms with their source identifiers, and the
//! lowering of the reached terms to a labelling pool.
//!
//! A triple term that is a component of another triple term is a nested term. It is labelled as a
//! blank node whose source identifier is a digest of its components, and it is a record line of its
//! own with the fixed payload of the nested term.

use std::collections::{BTreeSet, HashMap, HashSet};

use ciborium::value::Value;

use crate::v2::{
    labelling::{TermId, TermPool},
    rdf::{Direction, Term},
    wire,
};

/// The derivation context of the digests of nested terms and of blank node sources.
const NESTED_CONTEXT: &str = "gts2 nested term";

/// The payload of every nested-term record line (P3 6.4): `[2, 5, [4, 1, 1, 1, 1]]` in deterministic
/// CBOR.
pub(super) const NESTED_PAYLOAD: [u8; 11] = [
    0x82, 0x05, 0x84, 0x81, 0x01, 0x81, 0x01, 0x81, 0x01, 0x81, 0x01,
];

/// The failures of lowering. A term node collision is the refusal `refusal_term_node`; the other is
/// an invariant of the fold's own construction.
#[derive(Debug, Eq, PartialEq)]
pub(super) enum LowerFailure {
    /// Two distinct nested terms would receive one source identifier.
    TermNode,
    /// A term that the fold relies on is absent or has an unexpected kind.
    Invariant(&'static str),
}

/// The weights of the terms that a fold's lines reach, with the nested triple terms they contain.
#[derive(Debug, Default)]
pub(super) struct Measure {
    weights: HashMap<usize, u128>,
    order: Vec<usize>,
    nested: BTreeSet<usize>,
}

/// The lowered terms of a fold: the L1 term of each reached term, and the node and record line of
/// each nested triple term.
#[derive(Debug, Default)]
pub(super) struct Lowered {
    ids: HashMap<usize, TermId>,
    records: Vec<(TermId, [TermId; 3])>,
}

impl Measure {
    /// Weigh `root` and every term it reaches, discovering its nested triple terms (P3 6.4).
    ///
    /// # Errors
    ///
    /// Returns [`LowerFailure::Invariant`] when a term of the frames is not a term of its projection.
    pub(super) fn reach(&mut self, terms: &[Term], root: usize) -> Result<(), LowerFailure> {
        let mut pending = vec![root];
        while let Some(&current) = pending.last() {
            if self.weights.contains_key(&current) {
                pending.pop();
                continue;
            }
            let term = terms.get(current).ok_or(LowerFailure::Invariant(
                "a reached term is in the projection",
            ))?;
            let weight = match term {
                Term::Triple((subject, predicate, object)) => {
                    let children = [*subject, *predicate, *object];
                    let unmeasured: Vec<usize> = children
                        .into_iter()
                        .filter(|child| !self.weights.contains_key(child))
                        .collect();
                    if !unmeasured.is_empty() {
                        pending.extend(unmeasured);
                        continue;
                    }
                    let mut weight = 1_u128;
                    for child in children {
                        if matches!(terms.get(child), Some(Term::Triple(_))) {
                            self.nested.insert(child);
                            weight = weight.saturating_add(9);
                        } else {
                            let measured = self.weights.get(&child).copied().ok_or(
                                LowerFailure::Invariant(
                                    "a component is measured before its triple",
                                ),
                            )?;
                            weight = weight.saturating_add(measured);
                        }
                    }
                    weight
                }
                leaf => leaf_weight(terms, leaf)?,
            };
            self.weights.insert(current, weight);
            self.order.push(current);
            pending.pop();
        }
        Ok(())
    }

    /// The weight of a term that has been measured.
    pub(super) fn weight(&self, index: usize) -> Result<u128, LowerFailure> {
        self.weights
            .get(&index)
            .copied()
            .ok_or(LowerFailure::Invariant("a line's term is measured"))
    }

    /// The fixed term-node weight of every nested triple term (P3 6.4).
    pub(super) fn nested_weight(&self) -> Result<u128, LowerFailure> {
        self.nested.iter().try_fold(0_u128, |sum, &index| {
            Ok(sum.saturating_add(36).saturating_add(self.weight(index)?))
        })
    }

    /// Lower every reached term to `pool` in discovery order, and every nested triple term to a node
    /// with its record line.
    ///
    /// # Errors
    ///
    /// Returns [`LowerFailure::TermNode`] when two distinct nested terms have one digest, and
    /// [`LowerFailure::Invariant`] when a term that the fold relies on is absent.
    pub(super) fn lower(
        &self,
        terms: &[Term],
        pool: &mut TermPool,
    ) -> Result<Lowered, LowerFailure> {
        let mut lowered = Lowered::default();
        let mut sources: HashMap<usize, Vec<u8>> = HashMap::new();
        let mut nodes: HashMap<usize, TermId> = HashMap::new();
        let mut seen: HashSet<[u8; 32]> = HashSet::new();
        for &index in &self.order {
            let term = terms.get(index).ok_or(LowerFailure::Invariant(
                "a reached term is in the projection",
            ))?;
            let id = match term {
                Term::Blank { segment, label } => pool.blank(&blank_source(*segment, label)),
                Term::Iri(text) => pool.iri(text.as_bytes()),
                Term::Literal { lexical, datatype } => pool.literal(
                    lexical.as_bytes(),
                    iri_text(terms, *datatype)?.as_bytes(),
                    None,
                    None,
                ),
                Term::Language {
                    lexical,
                    language,
                    direction,
                } => pool.literal(
                    lexical.as_bytes(),
                    language_datatype(*direction).as_bytes(),
                    Some(language.as_bytes()),
                    *direction,
                ),
                Term::Triple((subject, predicate, object)) => {
                    let parts = [*subject, *predicate, *object];
                    let children = parts.map(|child| {
                        nodes
                            .get(&child)
                            .copied()
                            .or_else(|| lowered.ids.get(&child).copied())
                    });
                    let [Some(s), Some(p), Some(o)] = children else {
                        return Err(LowerFailure::Invariant(
                            "a component is lowered before its triple",
                        ));
                    };
                    if self.nested.contains(&index) {
                        let mut components = Vec::with_capacity(3);
                        for child in parts {
                            components.push(source_of(terms, child, &sources)?);
                        }
                        let digest = derive(&cbor(&Value::Array(
                            components.into_iter().map(Value::Bytes).collect(),
                        )));
                        if !seen.insert(digest) {
                            return Err(LowerFailure::TermNode);
                        }
                        let source = cbor(&Value::Array(vec![Value::Bytes(digest.to_vec())]));
                        let node = pool.blank(&source);
                        sources.insert(index, source);
                        nodes.insert(index, node);
                        lowered.records.push((node, [s, p, o]));
                    }
                    pool.triple(s, p, o).ok_or(LowerFailure::Invariant(
                        "a triple's components are terms of the pool",
                    ))?
                }
            };
            lowered.ids.insert(index, id);
        }
        Ok(lowered)
    }
}

impl Lowered {
    /// The L1 term of a reached term.
    pub(super) fn id(&self, index: usize) -> Result<TermId, LowerFailure> {
        self.ids
            .get(&index)
            .copied()
            .ok_or(LowerFailure::Invariant("a line's term is lowered"))
    }

    /// The record line of each nested triple term, in discovery order: the node of the term, then
    /// the L1 terms of its three components.
    pub(super) fn records(&self) -> impl Iterator<Item = (Vec<u8>, Vec<TermId>)> + '_ {
        self.records
            .iter()
            .map(|&(node, [s, p, o])| (NESTED_PAYLOAD.to_vec(), vec![node, s, p, o]))
    }
}

/// The weight of a term that has no components (P3 6.4, `_leaf_weight`).
fn leaf_weight(terms: &[Term], term: &Term) -> Result<u128, LowerFailure> {
    let length = |text: &str| text.len() as u128;
    Ok(match term {
        Term::Blank { .. } => 9,
        Term::Iri(text) => 9 + length(text),
        Term::Literal { lexical, datatype } => {
            19 + length(lexical) + length(iri_text(terms, *datatype)?)
        }
        Term::Language {
            lexical,
            language,
            direction,
        } => {
            27 + length(lexical)
                + length(language)
                + length(language_datatype(*direction))
                + u128::from(direction.is_some())
        }
        Term::Triple(_) => {
            return Err(LowerFailure::Invariant(
                "a triple's weight depends on its components",
            ))
        }
    })
}

/// The datatype IRI text of a literal, which is an IRI term of the projection.
fn iri_text(terms: &[Term], index: usize) -> Result<&str, LowerFailure> {
    match terms.get(index) {
        Some(Term::Iri(text)) => Ok(text),
        _ => Err(LowerFailure::Invariant(
            "a literal's datatype is an IRI term",
        )),
    }
}

/// The datatype of a language-tagged literal (P3 6.4): `langString`, or `dirLangString` with a
/// direction.
fn language_datatype(direction: Option<Direction>) -> &'static str {
    if direction.is_some() {
        "http://www.w3.org/1999/02/22-rdf-syntax-ns#dirLangString"
    } else {
        "http://www.w3.org/1999/02/22-rdf-syntax-ns#langString"
    }
}

/// The source identifier of a blank node: `cbor([segment, label])` (P3 6.4).
pub(in crate::v2) fn blank_source(segment: usize, label: &[u8]) -> Vec<u8> {
    cbor(&Value::Array(vec![
        Value::from(segment as u64),
        Value::Bytes(label.to_vec()),
    ]))
}

/// The source identifier of one term as a component of a nested triple (P3 6.4, `_source`).
fn source_of(
    terms: &[Term],
    index: usize,
    nested_sources: &HashMap<usize, Vec<u8>>,
) -> Result<Vec<u8>, LowerFailure> {
    let term = terms.get(index).ok_or(LowerFailure::Invariant(
        "a component is a term of the projection",
    ))?;
    let text = |value: &str| Value::Text(value.to_owned());
    Ok(match term {
        Term::Triple(_) => nested_sources
            .get(&index)
            .cloned()
            .ok_or(LowerFailure::Invariant("a nested triple has a source"))?,
        Term::Blank { segment, label } => {
            let digest = derive(&blank_source(*segment, label));
            cbor(&Value::Array(vec![
                Value::from(0_u64),
                Value::Bytes(digest.to_vec()),
            ]))
        }
        Term::Iri(value) => cbor(&Value::Bytes(cbor(&Value::Array(vec![
            Value::from(1_u64),
            text(value),
        ])))),
        Term::Literal { lexical, datatype } => cbor(&Value::Bytes(cbor(&Value::Array(vec![
            Value::from(2_u64),
            text(lexical),
            Value::from(1_u64),
            text(iri_text(terms, *datatype)?),
        ])))),
        Term::Language {
            lexical,
            language,
            direction,
        } => {
            let form = match direction {
                None => 2_u64,
                Some(Direction::Ltr) => 3,
                Some(Direction::Rtl) => 4,
            };
            cbor(&Value::Bytes(cbor(&Value::Array(vec![
                Value::from(2_u64),
                text(lexical),
                Value::from(form),
                text(language),
            ]))))
        }
    })
}

/// The derived digest of a nested term's components or of a blank node source (P3 6.4).
fn derive(data: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(NESTED_CONTEXT);
    hasher.update(data);
    *hasher.finalize().as_bytes()
}

fn cbor(value: &Value) -> Vec<u8> {
    wire::encode(value)
}
