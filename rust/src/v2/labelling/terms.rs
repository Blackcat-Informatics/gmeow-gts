// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Typed terms of an L1 input (L1 section 3.1) and their sizes (section 3.7).
//!
//! A [`TermPool`] interns every term once, so that two terms are equal exactly when they have
//! one [`TermId`]. A triple term names its three components by identifier, so a term never
//! owns another term.

use std::collections::HashMap;

use crate::v2::rdf::Direction;

/// The capacity of a size: `2^64`, one above the largest quantity of a credit (L1 7.11).
pub(crate) const SIZE_CAP: u128 = 1 << 64;

/// A term of one [`TermPool`]. Identifiers are assigned in order of first interning.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct TermId(usize);

impl TermId {
    pub(crate) fn index(self) -> usize {
        self.0
    }

    pub(crate) const fn from_index(index: usize) -> Self {
        Self(index)
    }
}

/// One typed term, with its components named by identifier.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub(crate) enum TermNode {
    /// `iri(bytes)`.
    Iri(Box<[u8]>),
    /// `literal(lexical, datatype, language, direction)`.
    Literal {
        lexical: Box<[u8]>,
        datatype: Box<[u8]>,
        language: Option<Box<[u8]>>,
        direction: Option<Direction>,
    },
    /// `blank(b)`, with `b` the source identifier of the node.
    Blank(Box<[u8]>),
    /// `triple(s, p, o)`.
    Triple([TermId; 3]),
}

/// The encoding length of a term with every blank leaf free, and the number of its blank
/// occurrences (L1 3.4 and 3.7). A triple term's sizes saturate at [`SIZE_CAP`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Size {
    pub(crate) length: u128,
    pub(crate) occurrences: u128,
}

/// The interned terms of one labelling input.
#[derive(Debug, Default)]
pub struct TermPool {
    nodes: Vec<TermNode>,
    sizes: Vec<Size>,
    ids: HashMap<TermNode, TermId>,
}

impl TermPool {
    /// An empty pool.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Intern `iri(value)`.
    pub fn iri(&mut self, value: &[u8]) -> TermId {
        let length = 9 + value.len() as u128;
        self.intern(
            TermNode::Iri(value.into()),
            Size {
                length,
                occurrences: 0,
            },
        )
    }

    /// Intern `literal(lexical, datatype, language, direction)`.
    pub fn literal(
        &mut self,
        lexical: &[u8],
        datatype: &[u8],
        language: Option<&[u8]>,
        direction: Option<Direction>,
    ) -> TermId {
        let language_length = language.map_or(0, |tag| 8 + tag.len() as u128);
        let length = 19
            + lexical.len() as u128
            + datatype.len() as u128
            + language_length
            + u128::from(direction.is_some());
        self.intern(
            TermNode::Literal {
                lexical: lexical.into(),
                datatype: datatype.into(),
                language: language.map(Into::into),
                direction,
            },
            Size {
                length,
                occurrences: 0,
            },
        )
    }

    /// Intern `blank(source)`, the blank node whose source identifier is `source`.
    pub fn blank(&mut self, source: &[u8]) -> TermId {
        self.intern(
            TermNode::Blank(source.into()),
            Size {
                length: 1,
                occurrences: 1,
            },
        )
    }

    /// Intern `triple(subject, predicate, object)`.
    ///
    /// # Errors
    ///
    /// Returns [`None`] when a component is not a term of this pool.
    #[must_use]
    pub fn triple(&mut self, subject: TermId, predicate: TermId, object: TermId) -> Option<TermId> {
        let parts = [subject, predicate, object];
        let sizes = parts
            .iter()
            .map(|part| self.sizes.get(part.index()).copied())
            .collect::<Option<Vec<Size>>>()?;
        let length = sizes.iter().fold(1_u128, |sum, size| sum + size.length);
        let occurrences = sizes
            .iter()
            .fold(0_u128, |sum, size| sum + size.occurrences);
        Some(self.intern(
            TermNode::Triple(parts),
            Size {
                length: length.min(SIZE_CAP),
                occurrences: occurrences.min(SIZE_CAP),
            },
        ))
    }

    fn intern(&mut self, node: TermNode, size: Size) -> TermId {
        if let Some(found) = self.ids.get(&node) {
            return *found;
        }
        let id = TermId(self.nodes.len());
        self.ids.insert(node.clone(), id);
        self.nodes.push(node);
        self.sizes.push(size);
        id
    }

    pub(crate) fn node(&self, id: TermId) -> Option<&TermNode> {
        self.nodes.get(id.index())
    }

    pub(crate) fn size(&self, id: TermId) -> Size {
        self.sizes[id.index()]
    }

    pub(crate) fn contains(&self, id: TermId) -> bool {
        id.index() < self.nodes.len()
    }

    pub(crate) fn len(&self) -> usize {
        self.nodes.len()
    }
}
