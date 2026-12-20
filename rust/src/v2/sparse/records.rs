// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The `suppress` frames of a segment (P3, "The records" and "Suppression") and the rule by which
//! their entries hide the rows of an answer (P7 section 3.9, step SUPPRESSION).
//!
//! A read by range folds the entries of the covered `suppress` frames of one segment over the rows
//! that it fetched. The segment is the only one that it holds, so a blank pair that names the
//! label of a frame is never a term of the dictionary.

use std::collections::{HashMap, HashSet};

use super::{
    dictionary::{Dictionary, Line, Term},
    rows::RowKind,
};
use crate::v2::{Decoder, HeaderError, MalformedReason};

/// The kinds of suppression entry (P3, "The `suppress` frame"); the value is the wire code.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(in crate::v2) enum Kind {
    Term = 1,
    Quad = 2,
    Reifier = 3,
    Graph = 4,
    Blob = 5,
    ReifierBinding = 6,
    Annotation = 7,
    Binding = 8,
}

impl Kind {
    fn from_code(code: u64) -> Option<Self> {
        Some(match code {
            1 => Self::Term,
            2 => Self::Quad,
            3 => Self::Reifier,
            4 => Self::Graph,
            5 => Self::Blob,
            6 => Self::ReifierBinding,
            7 => Self::Annotation,
            8 => Self::Binding,
            _ => return None,
        })
    }
}

/// A node of a leaf in preorder (P3, "Leaves"): a term id, a blank pair, or a triple whose three
/// children follow it.
#[derive(Clone, Debug)]
pub(in crate::v2) enum Node {
    Term(u64),
    Blank { frame: [u8; 32], label: Vec<u8> },
    Triple,
}

pub(in crate::v2) type Leaf = Vec<Node>;

/// A suppression entry as the frame writes it.
#[derive(Debug)]
pub(in crate::v2) struct Entry {
    pub(in crate::v2) kind: Kind,
    /// The leaves of the entry in the order of its wire record, the graph excluded.
    pub(in crate::v2) leaves: Vec<Leaf>,
    /// The graph leaf of a `quad`, `reifier_binding` or `annotation` entry, when present.
    pub(in crate::v2) graph: Option<Leaf>,
    /// The qualified name `[algorithm, digest]` of a `blob` entry.
    pub(in crate::v2) blob: Option<(u64, [u8; 32])>,
    /// The referent of a `binding` entry.
    pub(in crate::v2) referent: Option<Referent>,
}

/// The referent of a binding (P3 7.1).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(in crate::v2) enum Referent {
    /// A blob, by the algorithm and the digest of its qualified name.
    Blob(u64, [u8; 32]),
    /// The effective identifier of a frame of the file.
    Frame([u8; 32]),
    /// The effective identifier of a commit frame that names a state.
    State([u8; 32]),
}

impl Entry {
    /// The leaves of the entry that name terms, in order, the graph last.
    fn named(&self) -> Vec<&Leaf> {
        let mut named: Vec<&Leaf> = self.leaves.iter().collect();
        named.extend(&self.graph);
        named
    }
}

/// The decoder of the records of one frame.
struct Records<'a> {
    cursor: Decoder<'a>,
    /// The leaves that hold a triple.
    triples: Vec<Leaf>,
}

impl Records<'_> {
    /// The tag of a tagged record: a pair of a code in `1..=last` and a body.
    fn tag(&mut self, last: u64) -> Result<u64, HeaderError> {
        let error = self.cursor.error(MalformedReason::WrongLength);
        let size = self.cursor.list_len()?;
        if size == 0 {
            return Err(error);
        }
        let kind = self.cursor.code(last)?;
        if size != 2 {
            return Err(error);
        }
        Ok(kind)
    }

    fn leaf(&mut self) -> Result<Leaf, HeaderError> {
        let mut nodes = Vec::new();
        let mut pending = 1_u64;
        let mut has_triple = false;
        while pending > 0 {
            pending -= 1;
            match self.tag(3)? {
                1 => nodes.push(Node::Term(self.cursor.uint()?)),
                2 => {
                    self.cursor.record(2)?;
                    let frame = *self.cursor.fixed::<32>()?;
                    let label = self.cursor.byte_string(None)?.to_vec();
                    nodes.push(Node::Blank { frame, label });
                }
                _ => {
                    self.cursor.record(3)?;
                    nodes.push(Node::Triple);
                    pending += 3;
                    has_triple = true;
                }
            }
        }
        if has_triple {
            self.triples.push(nodes.clone());
        }
        Ok(nodes)
    }

    /// A reference to a blob: an algorithm and a digest.
    fn blob(&mut self) -> Result<(u64, [u8; 32]), HeaderError> {
        self.cursor.record(2)?;
        let algorithm = self.cursor.code(1)?;
        Ok((algorithm, *self.cursor.fixed::<32>()?))
    }

    fn referent(&mut self) -> Result<Referent, HeaderError> {
        Ok(match self.tag(3)? {
            1 => {
                let (algorithm, digest) = self.blob()?;
                Referent::Blob(algorithm, digest)
            }
            2 => Referent::Frame(*self.cursor.fixed::<32>()?),
            _ => Referent::State(*self.cursor.fixed::<32>()?),
        })
    }

    fn entry(&mut self) -> Result<Entry, HeaderError> {
        let code = self.tag(8)?;
        let Some(kind) = Kind::from_code(code) else {
            return Err(self.cursor.error(MalformedReason::UnregisteredValue));
        };
        let mut entry = Entry {
            kind,
            leaves: Vec::new(),
            graph: None,
            blob: None,
            referent: None,
        };
        match kind {
            Kind::Term | Kind::Reifier | Kind::Graph => entry.leaves.push(self.leaf()?),
            Kind::Blob => entry.blob = Some(self.blob()?),
            Kind::Binding => {
                self.cursor.record(2)?;
                entry.leaves.push(self.leaf()?);
                entry.referent = Some(self.referent()?);
            }
            Kind::Quad | Kind::ReifierBinding | Kind::Annotation => {
                let width = if kind == Kind::ReifierBinding { 2 } else { 3 };
                self.cursor.record(width + 1)?;
                for _ in 0..width {
                    entry.leaves.push(self.leaf()?);
                }
                let error = self.cursor.error(MalformedReason::WrongLength);
                let size = self.cursor.list_len()?;
                if size == 0 {
                    return Err(error);
                }
                let tag = self.cursor.code(2)?;
                if size as u64 != tag {
                    return Err(error);
                }
                if tag == 2 {
                    entry.graph = Some(self.leaf()?);
                }
            }
        }
        Ok(entry)
    }
}

/// Whether a triple of the leaf holds no blank pair at any depth (P3, "Leaves").
fn forbidden_triple(nodes: &[Node]) -> bool {
    let mut flags: Vec<bool> = Vec::new();
    let mut invalid = false;
    for node in nodes.iter().rev() {
        if matches!(node, Node::Triple) {
            let split = flags.len() - 3;
            let has_pair = flags[split..].iter().any(|&flag| flag);
            flags.truncate(split);
            flags.push(has_pair);
            invalid |= !has_pair;
        } else {
            flags.push(matches!(node, Node::Blank { .. }));
        }
    }
    invalid
}

/// The entries of a `suppress` frame with the `content` record and the decoded payload `payload`.
///
/// # Errors
///
/// Returns the first malformed field of the content or the payload.
pub(in crate::v2) fn decode_suppression(
    content: &[u8],
    payload: &[u8],
) -> Result<Vec<Entry>, HeaderError> {
    let mut header = Decoder::new(content, 0);
    header.record(1)?;
    let expected = header.uint()?;
    header.end()?;
    let mut records = Records {
        cursor: Decoder::new(payload, 0),
        triples: Vec::new(),
    };
    let count = records.cursor.list_len()?;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        entries.push(records.entry()?);
    }
    records.cursor.end()?;
    if count as u64 != expected {
        return Err(records.cursor.error(MalformedReason::InconsistentCounts));
    }
    if records.triples.iter().any(|nodes| forbidden_triple(nodes)) {
        return Err(records.cursor.error(MalformedReason::ForbiddenCombination));
    }
    Ok(entries)
}

/// The bindings of a `bindings` frame with the `content` record and the decoded payload `payload`:
/// the term leaf and the referent of each (P3 7.1).
///
/// # Errors
///
/// Returns the first malformed field of the content or the payload.
pub(in crate::v2) fn decode_bindings(
    content: &[u8],
    payload: &[u8],
) -> Result<Vec<(Leaf, Referent)>, HeaderError> {
    let mut header = Decoder::new(content, 0);
    header.record(1)?;
    let expected = header.uint()?;
    header.end()?;
    let mut records = Records {
        cursor: Decoder::new(payload, 0),
        triples: Vec::new(),
    };
    let count = records.cursor.list_len()?;
    let mut bindings = Vec::with_capacity(count);
    for _ in 0..count {
        records.cursor.record(2)?;
        let leaf = records.leaf()?;
        bindings.push((leaf, records.referent()?));
    }
    records.cursor.end()?;
    if count as u64 != expected {
        return Err(records.cursor.error(MalformedReason::InconsistentCounts));
    }
    if records.triples.iter().any(|nodes| forbidden_triple(nodes)) {
        return Err(records.cursor.error(MalformedReason::ForbiddenCombination));
    }
    Ok(bindings)
}

/// A resolved leaf: a term of the pool, or a ground term that no pool term stands for.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Ref {
    Pool(usize),
    Ground(usize),
}

/// A blank pair, or a triple that holds one, that names nothing of the dictionary.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
enum Ground {
    Blank {
        frame: [u8; 32],
        label: Vec<u8>,
    },
    Triple {
        subject: Ref,
        predicate: usize,
        object: Ref,
    },
}

/// A suppression entry after its leaves resolve.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Resolved {
    kind: Kind,
    terms: Vec<Ref>,
    graph: Option<Ref>,
}

/// The frames of a fold: the entries of each frame with the number of ids that its segment had
/// defined when the frame stood in item order.
pub(super) struct Frame {
    pub(super) term_limit: u64,
    pub(super) entries: Vec<Entry>,
}

/// What the fold of the `suppress` frames of a segment decides for the rows of an answer.
pub(super) struct Folded {
    /// Whether any entry resolved.
    pub(super) any: bool,
    /// Whether an entry that resolved names a term by reference.
    pub(super) by_reference: bool,
    /// For each line, whether an entry hides it.
    pub(super) hidden: Vec<bool>,
}

struct Resolver<'d> {
    dictionary: &'d mut Dictionary,
    ground: Vec<Ground>,
    ground_ids: HashMap<Ground, Ref>,
}

impl Resolver<'_> {
    fn ground(&mut self, term: Ground) -> Ref {
        if let Some(&leaf) = self.ground_ids.get(&term) {
            return leaf;
        }
        let leaf = Ref::Ground(self.ground.len());
        self.ground.push(term.clone());
        self.ground_ids.insert(term, leaf);
        leaf
    }

    fn is_subject(&self, leaf: Ref) -> bool {
        match leaf {
            Ref::Ground(index) => matches!(self.ground[index], Ground::Blank { .. }),
            Ref::Pool(index) => {
                matches!(self.dictionary.term(index), Term::Iri(_) | Term::Blank(_))
            }
        }
    }

    /// The leaf resolved over the dictionary, or `None` when a term of it is unreadable.
    fn resolve(&mut self, nodes: &[Node]) -> Option<Ref> {
        let mut stack: Vec<Ref> = Vec::with_capacity(nodes.len());
        for node in nodes.iter().rev() {
            match node {
                Node::Term(id) => stack.push(Ref::Pool(self.dictionary.resolved_id(*id)?)),
                Node::Blank { frame, label } => {
                    let leaf = self.ground(Ground::Blank {
                        frame: *frame,
                        label: label.clone(),
                    });
                    stack.push(leaf);
                }
                Node::Triple => {
                    let subject = stack.pop()?;
                    let predicate = stack.pop()?;
                    let object = stack.pop()?;
                    let Ref::Pool(predicate) = predicate else {
                        return None;
                    };
                    if !self.is_subject(subject)
                        || !matches!(self.dictionary.term(predicate), Term::Iri(_))
                    {
                        return None;
                    }
                    if let (Ref::Pool(subject), Ref::Pool(object)) = (subject, object) {
                        let id = self
                            .dictionary
                            .intern(Term::Triple([subject, predicate, object]));
                        stack.push(Ref::Pool(id));
                    } else {
                        let leaf = self.ground(Ground::Triple {
                            subject,
                            predicate,
                            object,
                        });
                        stack.push(leaf);
                    }
                }
            }
        }
        stack.pop()
    }

    /// Whether the leaf names a term by reference, directly or inside a triple at any depth.
    fn by_reference(&self, leaf: Ref) -> bool {
        match leaf {
            Ref::Pool(index) => self.pool_by_reference(index),
            Ref::Ground(index) => match &self.ground[index] {
                Ground::Blank { .. } => false,
                Ground::Triple {
                    subject,
                    predicate,
                    object,
                } => {
                    self.by_reference(*subject)
                        || self.pool_by_reference(*predicate)
                        || self.by_reference(*object)
                }
            },
        }
    }

    fn pool_by_reference(&self, index: usize) -> bool {
        match self.dictionary.term(index) {
            Term::Triple(parts) => parts.iter().any(|&part| self.pool_by_reference(part)),
            Term::Typed(..) | Term::Language(..) => self.dictionary.referenced(index),
            Term::Iri(_) | Term::Blank(_) => false,
        }
    }
}

/// The entries of the slots of a line that a `term` entry matches and the entries that target the
/// line or part of it (P3, "Suppression").
fn line_targets(line: &Line) -> (Vec<usize>, Vec<Resolved>) {
    let graph = if line.kind == RowKind::EmptyGraph {
        Some(line.a)
    } else {
        line.graph
    };
    let mut options = Vec::new();
    if let Some(graph) = graph {
        options.push(Resolved {
            kind: Kind::Graph,
            terms: vec![Ref::Pool(graph)],
            graph: None,
        });
    }
    let (kind, terms): (Kind, Vec<usize>) = match line.kind {
        RowKind::Quad => (Kind::Quad, vec![line.a, line.b, line.c]),
        RowKind::ReifierBinding => (Kind::ReifierBinding, vec![line.a, line.b]),
        RowKind::Annotation => (Kind::Annotation, vec![line.a, line.b, line.c]),
        RowKind::EmptyGraph => return (graph.into_iter().collect(), options),
    };
    if matches!(line.kind, RowKind::Annotation | RowKind::ReifierBinding) {
        options.push(Resolved {
            kind: Kind::Reifier,
            terms: vec![Ref::Pool(line.a)],
            graph: None,
        });
    }
    options.push(Resolved {
        kind,
        terms: terms.iter().map(|&term| Ref::Pool(term)).collect(),
        graph: line.graph.map(Ref::Pool),
    });
    let mut slots = terms;
    slots.extend(line.graph);
    (slots, options)
}

/// Whether a term of the pool that `targets` holds is the term `root` or a part of it at any depth.
fn contains(dictionary: &Dictionary, targets: &HashSet<usize>, root: usize) -> bool {
    let mut seen = HashSet::new();
    let mut pending = vec![root];
    while let Some(current) = pending.pop() {
        if targets.contains(&current) {
            return true;
        }
        if seen.insert(current) {
            if let Term::Triple(parts) = dictionary.term(current) {
                pending.extend(parts);
            }
        }
    }
    false
}

/// Fold the entries of `frames`, in item order, over the `lines` of an answer.
///
/// An entry that names an id that its frame does not yet define, or a term that the dictionary
/// leaves unreadable, is skipped: it hides nothing and does not count as resolved.
pub(super) fn fold(dictionary: &mut Dictionary, frames: &[Frame], lines: &[Line]) -> Folded {
    let mut resolver = Resolver {
        dictionary,
        ground: Vec::new(),
        ground_ids: HashMap::new(),
    };
    let mut suppressions: HashSet<Resolved> = HashSet::new();
    let mut by_reference = false;
    let mut any = false;
    for frame in frames {
        for entry in &frame.entries {
            let named = entry.named();
            let forward = named.iter().any(|leaf| {
                leaf.iter()
                    .any(|node| matches!(node, Node::Term(id) if *id >= frame.term_limit))
            });
            if forward {
                continue;
            }
            let located: Option<Vec<Ref>> =
                named.iter().map(|leaf| resolver.resolve(leaf)).collect();
            let Some(mut leaves) = located else {
                continue;
            };
            let graph = if entry.graph.is_some() {
                leaves.pop()
            } else {
                None
            };
            any = true;
            by_reference |= leaves
                .iter()
                .chain(&graph)
                .any(|&leaf| resolver.by_reference(leaf));
            suppressions.insert(Resolved {
                kind: entry.kind,
                terms: leaves,
                graph,
            });
        }
    }
    let targets: HashSet<usize> = suppressions
        .iter()
        .filter(|entry| entry.kind == Kind::Term)
        .filter_map(|entry| match entry.terms.first() {
            Some(Ref::Pool(index)) => Some(*index),
            _ => None,
        })
        .collect();
    let hidden = lines
        .iter()
        .map(|line| {
            let (slots, options) = line_targets(line);
            let hit = options.iter().any(|option| suppressions.contains(option));
            let contained = slots
                .iter()
                .any(|&slot| contains(resolver.dictionary, &targets, slot));
            hit || contained
        })
        .collect();
    Folded {
        any,
        by_reference,
        hidden,
    }
}
