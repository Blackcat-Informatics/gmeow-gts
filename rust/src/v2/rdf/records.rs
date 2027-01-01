// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The bindings and the suppression record of a fold (P3 sections 7 and 9): the entries of the
//! folded `bindings` and `suppress` frames, resolved by value (P3 6.3, 7.1 and 9.3), their record
//! lines (P3 6.2) and the findings of the file's fold about them (P3-40, P3-41, P3-47 and P3-48).

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    sync::Arc,
};

use super::{
    terms::{Dictionary, Named},
    FoldRow, Projector, Term,
};
use crate::v2::{
    frame::COMMIT,
    read_result::head,
    reader::{LinkState, WireFrame},
    sparse::{decode_bindings, decode_suppression, Entry, Kind, Node, Referent},
    HeaderError,
};

/// The code of the frame type `bindings`.
const BINDINGS: u64 = 6;
/// The code of the finding `missing_dependency` (P2, section 6.1).
const MISSING_DEPENDENCY: u64 = 19;
/// The code of the finding `forward_reference`.
const FORWARD_REFERENCE: u64 = 22;
/// The code of the finding `opaque_term`.
const OPAQUE_TERM: u64 = 25;
/// The code of the finding `suppression_unmatched`.
const SUPPRESSION_UNMATCHED: u64 = 28;
/// The code of the finding `binding_unanchored`.
const BINDING_UNANCHORED: u64 = 29;

/// The findings of the file's fold about the entries of its record frames (P3-40, P3-41, P3-47 and
/// P3-48), and about the declarations of its blob set (P4-30).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct RecordFindings {
    /// By segment ordinal and frame position: each finding code and its reason, at most once for
    /// the frame.
    pub(crate) frames: BTreeMap<(usize, usize), FrameFindings>,
    /// By segment ordinal and frame position: the number of `conflicting_declaration` findings,
    /// one for each declaration of the frame whose length is not the smallest of its name.
    pub(crate) conflicts: BTreeMap<(usize, usize), usize>,
    /// By segment ordinal and frame position: the `state` referents that a commit of the file
    /// has. Whether the referent resolves depends on whether that commit names a state to the
    /// reader (P3 7.2), which the frame results decide.
    pub(crate) states: BTreeMap<(usize, usize), BTreeSet<[u8; 32]>>,
}

/// The findings of one frame: each code with its reason.
pub(crate) type FrameFindings = BTreeSet<(u64, Option<u64>)>;

/// A leaf of an entry with its term ids resolved in its own segment (P3 6.3). A blank pair and a
/// triple that holds one wait for the holders of the file.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
enum Slot {
    /// A term of the projection.
    Term(usize),
    /// A blank node of another segment, named by the effective identifier of a frame and a label.
    Pair { frame: [u8; 32], label: Vec<u8> },
    /// A triple of three slots of which at least one is not a term.
    Triple(Box<[Slot; 3]>),
}

/// A suppression entry, by value after resolution (P3 9.3).
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Suppression {
    kind: Kind,
    leaves: Vec<Slot>,
    graph: Option<Slot>,
    blob: Option<(u64, [u8; 32])>,
    referent: Option<Referent>,
}

/// A binding or a suppression entry whose ids are defined and readable.
#[derive(Debug)]
enum Record {
    Binding { term: Slot, referent: Referent },
    Suppression(Suppression),
}

/// A record of a folded frame, with the place of its frame.
#[derive(Debug)]
struct Pending {
    segment: usize,
    position: usize,
    record: Record,
}

/// The record frames of a fold and what the frames of its segments decide about them.
#[derive(Debug, Default)]
pub(super) struct RecordFolds {
    pending: Vec<Pending>,
    /// The ids that the leaves of the records of the current segment hold below their root.
    nested_ids: Vec<u64>,
    /// The segments that hold each frame, in file order (P3 6.3).
    holders: HashMap<[u8; 32], Vec<usize>>,
    /// The effective identifiers of the frames of the file, and of its commit frames (P3 7.1).
    frames: HashSet<[u8; 32]>,
    commits: HashSet<[u8; 32]>,
    /// The record lines of the bindings and of the suppression record: payload and term list
    /// (P3 6.2).
    pub(super) lines: Vec<(Vec<u8>, Vec<usize>)>,
    pub(super) findings: RecordFindings,
    /// What the entries of the suppression record that name terms of the projection hide from a
    /// `quad` line or a binding (P3 9.2).
    pub(super) hiding: Hiding,
    /// The bindings of the fold by value whose term is a term of the projection, each with its
    /// referent (P3 7.1).
    pub(super) bindings: Vec<(usize, Referent)>,
}

/// The entries of the suppression record whose leaves all name terms of the projection, as the
/// hiding rule of P3 9.2 compares them with a `quad` line. An entry with an unnamed leaf matches
/// nothing and has no part here.
#[derive(Debug, Default)]
pub(super) struct Hiding {
    /// The terms of `term` entries: each hides every line in which it occurs.
    pub(super) terms: BTreeSet<usize>,
    /// The fields of `quad` entries: each hides the `quad` line with those fields.
    pub(super) quads: BTreeSet<(usize, usize, usize, Option<usize>)>,
    /// The graphs of `graph` entries: each hides every line whose graph slot holds it.
    pub(super) graphs: BTreeSet<usize>,
    /// The term values and referents of `binding` entries: each hides the binding of that term
    /// value and that referent.
    pub(super) bindings: BTreeSet<(usize, Referent)>,
    /// The reifiers of `reifier` entries: each hides every `reifier_binding` and `annotation` line
    /// whose reifier it is.
    pub(super) reifiers: BTreeSet<usize>,
    /// The fields of `reifier_binding` entries: each hides the `reifier_binding` line with those
    /// fields.
    pub(super) reifier_bindings: BTreeSet<(usize, usize, Option<usize>)>,
    /// The fields of `annotation` entries: each hides the `annotation` line with those fields,
    /// whatever its count.
    pub(super) annotations: BTreeSet<(usize, usize, usize, Option<usize>)>,
}

impl Hiding {
    /// Take in the resolved entry `entry` of the suppression record.
    fn add(&mut self, entry: &Suppression) {
        let term = |slot: &Slot| match slot {
            Slot::Term(index) => Some(*index),
            Slot::Pair { .. } | Slot::Triple(_) => None,
        };
        let Some(named) = entry
            .leaves
            .iter()
            .map(term)
            .collect::<Option<Vec<usize>>>()
        else {
            return;
        };
        let graph = match &entry.graph {
            None => None,
            Some(slot) => match term(slot) {
                Some(index) => Some(index),
                None => return,
            },
        };
        match (entry.kind, named.as_slice()) {
            (Kind::Term, &[index]) => {
                self.terms.insert(index);
            }
            (Kind::Quad, &[subject, predicate, object]) => {
                self.quads.insert((subject, predicate, object, graph));
            }
            (Kind::Graph, &[index]) => {
                self.graphs.insert(index);
            }
            (Kind::Binding, &[index]) => {
                if let Some(referent) = entry.referent {
                    self.bindings.insert((index, referent));
                }
            }
            (Kind::Reifier, &[index]) => {
                self.reifiers.insert(index);
            }
            (Kind::ReifierBinding, &[reifier, triple]) => {
                self.reifier_bindings.insert((reifier, triple, graph));
            }
            (Kind::Annotation, &[reifier, predicate, object]) => {
                self.annotations.insert((reifier, predicate, object, graph));
            }
            _ => {}
        }
    }
}

impl RecordFolds {
    /// Take in a frame of the segment `segment`: a frame with an effective identifier is a frame of
    /// the file, and the segment holds it when it is ordinary and its link is linked or healed (P3
    /// 6.3 and 7.1).
    pub(super) fn frame(&mut self, segment: usize, frame: &WireFrame<'_>) {
        let Some(identifier) = frame.link.effective_identifier else {
            return;
        };
        self.frames.insert(identifier);
        if frame.frame_type == Some(COMMIT) {
            self.commits.insert(identifier);
        }
        if !frame.transparent && frame.link.state != LinkState::Broken {
            let holders = self.holders.entry(identifier).or_default();
            if holders.last() != Some(&segment) {
                holders.push(segment);
            }
        }
    }

    /// The nested candidates of the leaves of the current segment's records (P3 6.5): each id below
    /// the root of a leaf that names a triple term of the segment.
    pub(super) fn end_segment(&mut self, dictionary: &Dictionary) -> u64 {
        let nested = self
            .nested_ids
            .drain(..)
            .filter(|&id| dictionary.names_triple(id))
            .count();
        nested as u64
    }

    fn finding(&mut self, segment: usize, position: usize, code: u64, reason: Option<u64>) {
        self.findings
            .frames
            .entry((segment, position))
            .or_default()
            .insert((code, reason));
    }
}

/// The reason code that a kind of unmatched entry is reported with (P2, the reasons of
/// `suppression_unmatched`).
fn unmatched_reason(kind: Kind) -> u64 {
    match kind {
        Kind::Term => 25,
        Kind::Quad => 34,
        Kind::Reifier => 35,
        Kind::Graph => 36,
        Kind::Blob => 27,
        Kind::ReifierBinding => 37,
        Kind::Annotation => 38,
        Kind::Binding => 39,
    }
}

impl Projector {
    /// Take in a `bindings` (6) or `suppress` (7) frame of the segment `segment` with its content
    /// record and decoded payload. A frame that fails a typed check is malformed and is not folded
    /// (P3 7.1 and P3-46).
    ///
    /// # Errors
    ///
    /// Returns the first malformed field of the frame.
    pub(super) fn read_record_frame(
        &mut self,
        dictionary: &Dictionary,
        segment: usize,
        frame: &WireFrame<'_>,
        kind: u64,
        (content, payload): (&[u8], &[u8]),
    ) -> Result<(), HeaderError> {
        if let Some(failure) = frame.typed_failure() {
            return Err(failure);
        }
        if kind == BINDINGS {
            self.read_binding_records(dictionary, segment, frame.position, content, payload)
        } else {
            self.read_suppress(dictionary, segment, frame.position, content, payload)
        }
    }

    /// Take in a folded `bindings` frame of the segment `segment` at `position` (P3 7.1).
    ///
    /// # Errors
    ///
    /// Returns the first malformed field of the frame. A malformed frame is not folded.
    fn read_binding_records(
        &mut self,
        dictionary: &Dictionary,
        segment: usize,
        position: usize,
        content: &[u8],
        payload: &[u8],
    ) -> Result<(), HeaderError> {
        let bindings = decode_bindings(content, payload)?;
        for (leaf, referent) in bindings {
            let leaves = [leaf];
            let judged = self.judge(dictionary, &leaves);
            let record = judged.map(|mut slots| Record::Binding {
                term: slots.remove(0),
                referent,
            });
            self.take_record(segment, position, &leaves, record);
        }
        Ok(())
    }

    /// Take in a folded `suppress` frame of the segment `segment` at `position` (P3 9.1).
    ///
    /// # Errors
    ///
    /// Returns the first malformed field of the frame (P3-46). A malformed frame is not folded.
    fn read_suppress(
        &mut self,
        dictionary: &Dictionary,
        segment: usize,
        position: usize,
        content: &[u8],
        payload: &[u8],
    ) -> Result<(), HeaderError> {
        for entry in decode_suppression(content, payload)? {
            let Entry {
                kind,
                leaves,
                graph,
                blob,
                referent,
            } = entry;
            let width = leaves.len();
            let leaves: Vec<_> = leaves.into_iter().chain(graph).collect();
            let judged = self.judge(dictionary, &leaves);
            let record = judged.map(|mut slots| {
                let graph = (slots.len() > width).then(|| slots.remove(width));
                Record::Suppression(Suppression {
                    kind,
                    leaves: slots,
                    graph,
                    blob,
                    referent,
                })
            });
            self.take_record(segment, position, &leaves, record);
        }
        Ok(())
    }

    /// Count a record of a folded frame in the size of the fold and keep it, or report why it is
    /// dropped or held: `Err(true)` for an id not defined at the frame, `Err(false)` for an
    /// unreadable term or leaf (P3-47 and P3-73).
    fn take_record(
        &mut self,
        segment: usize,
        position: usize,
        leaves: &[Vec<Node>],
        record: Result<Record, bool>,
    ) {
        self.projection.fold_counts.record_entries += 1;
        for node in leaves.iter().flat_map(|leaf| leaf.iter().skip(1)) {
            match node {
                Node::Triple => self.projection.fold_counts.record_entries += 1,
                Node::Term(id) => self.projection.records.nested_ids.push(*id),
                Node::Blank { .. } => {}
            }
        }
        let records = &mut self.projection.records;
        match record {
            Ok(record) => records.pending.push(Pending {
                segment,
                position,
                record,
            }),
            Err(true) => records.finding(segment, position, FORWARD_REFERENCE, None),
            Err(false) => records.finding(segment, position, OPAQUE_TERM, None),
        }
    }

    /// The slots of the leaves of a record, or the first condition of P3-47 that holds:
    /// `Err(true)` when an id is not defined at the frame, `Err(false)` when an id names an
    /// unreadable term or a leaf breaks a position rule.
    fn judge(&self, dictionary: &Dictionary, leaves: &[Vec<Node>]) -> Result<Vec<Slot>, bool> {
        if leaves.iter().flatten().any(|node| {
            matches!(node, Node::Term(id) if matches!(dictionary.named(*id), Named::Undefined))
        }) {
            return Err(true);
        }
        leaves
            .iter()
            .map(|leaf| self.slot(dictionary, leaf).ok_or(false))
            .collect()
    }

    /// The slot of a leaf in preorder, or `None` when it names an unreadable term or a triple of it
    /// breaks a position rule (P3 6.3, POSITIONS IN A LEAF).
    fn slot(&self, dictionary: &Dictionary, leaf: &[Node]) -> Option<Slot> {
        let terms = &self.projection.terms;
        let mut stack: Vec<Slot> = Vec::with_capacity(leaf.len());
        for node in leaf.iter().rev() {
            match node {
                Node::Term(id) => match dictionary.named(*id) {
                    Named::Term(index) => stack.push(Slot::Term(index)),
                    Named::Undefined | Named::Unreadable => return None,
                },
                Node::Blank { frame, label } => stack.push(Slot::Pair {
                    frame: *frame,
                    label: label.clone(),
                }),
                Node::Triple => {
                    let subject = stack.pop()?;
                    let predicate = stack.pop()?;
                    let object = stack.pop()?;
                    let subject_admitted = match &subject {
                        Slot::Pair { .. } => true,
                        Slot::Term(index) => {
                            matches!(terms[*index], Term::Iri(_) | Term::Blank { .. })
                        }
                        Slot::Triple(_) => false,
                    };
                    let predicate_admitted = matches!(
                        &predicate,
                        Slot::Term(index) if matches!(terms[*index], Term::Iri(_))
                    );
                    if !subject_admitted || !predicate_admitted {
                        return None;
                    }
                    stack.push(Slot::Triple(Box::new([subject, predicate, object])));
                }
            }
        }
        stack.pop()
    }

    /// Resolve the pairs of the kept records against the holders of the file, form the record
    /// lines of the bindings and of the suppression record, and report the findings of the file's
    /// fold about them (P3 6.3, 7.1, 9.2 and 9.3). Call it once the lines of the fold are final.
    pub(super) fn resolve_records(&mut self) {
        let pending = std::mem::take(&mut self.projection.records.pending);
        let mut bindings: BTreeSet<(Slot, Referent)> = BTreeSet::new();
        let mut suppressions: BTreeMap<Suppression, BTreeSet<(usize, usize)>> = BTreeMap::new();
        let mut referents: HashSet<Referent> = HashSet::new();
        for Pending {
            segment,
            position,
            record,
        } in pending
        {
            match record {
                Record::Binding { term, referent } => {
                    let term = self.resolve(term, segment);
                    if !matches!(term, Slot::Term(_)) {
                        self.projection.records.finding(
                            segment,
                            position,
                            BINDING_UNANCHORED,
                            None,
                        );
                    }
                    if referents.insert(referent) {
                        if let Some(reason) = self.unresolved(referent, segment, position) {
                            self.projection.records.finding(
                                segment,
                                position,
                                MISSING_DEPENDENCY,
                                Some(reason),
                            );
                        }
                    }
                    bindings.insert((term, referent));
                }
                Record::Suppression(entry) => {
                    let resolved = Suppression {
                        leaves: entry
                            .leaves
                            .into_iter()
                            .map(|slot| self.resolve(slot, segment))
                            .collect(),
                        graph: entry.graph.map(|slot| self.resolve(slot, segment)),
                        ..entry
                    };
                    suppressions
                        .entry(resolved)
                        .or_default()
                        .insert((segment, position));
                }
            }
        }
        let occurring = self.occurring_terms(&bindings);
        for (term, referent) in &bindings {
            if let Slot::Term(index) = term {
                self.projection.records.bindings.push((*index, *referent));
            }
            let mut payload = vec![0x82, 0x01, 0x82];
            let mut terms = Vec::new();
            write_slot(term, &mut payload, &mut terms);
            write_referent(*referent, &mut payload);
            self.projection.records.lines.push((payload, terms));
        }
        for (entry, places) in &suppressions {
            if !self.matches(entry, &occurring, &bindings) {
                for &(segment, position) in places {
                    self.projection.records.finding(
                        segment,
                        position,
                        SUPPRESSION_UNMATCHED,
                        Some(unmatched_reason(entry.kind)),
                    );
                }
            }
            self.projection.records.hiding.add(entry);
            self.projection.records.lines.push(suppression_line(entry));
        }
    }

    /// The reason of `missing_dependency` for a referent that does not resolve in the file, or
    /// `None` when it resolves (P3-41). A `state` referent that a commit of the file has is kept
    /// for the frame results, which decide whether the commit names a state.
    fn unresolved(&mut self, referent: Referent, segment: usize, position: usize) -> Option<u64> {
        let records = &mut self.projection.records;
        match referent {
            Referent::Blob(algorithm, digest) => {
                (!self.projection.blobs.contains_key(&(algorithm, digest))).then_some(27)
            }
            Referent::Frame(identifier) => (!records.frames.contains(&identifier)).then_some(28),
            Referent::State(identifier) => {
                if records.commits.contains(&identifier) {
                    records
                        .findings
                        .states
                        .entry((segment, position))
                        .or_default()
                        .insert(identifier);
                    None
                } else {
                    Some(29)
                }
            }
        }
    }

    /// The slot of a pair or of a triple of slots once the holders of the file are known: the node
    /// that the first holder other than `segment` names, or the slot as written when none does.
    fn resolve(&mut self, slot: Slot, segment: usize) -> Slot {
        match slot {
            Slot::Term(_) => slot,
            Slot::Pair { frame, label } => {
                let holder = self
                    .projection
                    .records
                    .holders
                    .get(&frame)
                    .and_then(|holders| holders.iter().find(|&&holder| holder != segment));
                let named = holder.and_then(|&holder| {
                    self.interned
                        .get(&Term::Blank {
                            segment: holder,
                            label: Arc::from(label.as_slice()),
                        })
                        .copied()
                });
                match named {
                    Some(index) => Slot::Term(index),
                    None => Slot::Pair { frame, label },
                }
            }
            Slot::Triple(parts) => {
                let [subject, predicate, object] = *parts;
                let parts = [
                    self.resolve(subject, segment),
                    self.resolve(predicate, segment),
                    self.resolve(object, segment),
                ];
                match parts {
                    [Slot::Term(subject), Slot::Term(predicate), Slot::Term(object)] => {
                        Slot::Term(self.intern(Term::Triple((subject, predicate, object))))
                    }
                    parts => Slot::Triple(Box::new(parts)),
                }
            }
        }
    }

    /// Every term that occurs in a line of the fold or in the term of a binding: the value of a slot,
    /// the graph included, and every component of a triple at any depth (P3 9.2).
    fn occurring_terms(&self, bindings: &BTreeSet<(Slot, Referent)>) -> HashSet<usize> {
        let mut pending: Vec<usize> = self.lines().flatten().collect();
        let mut slots: Vec<&Slot> = bindings.iter().map(|(term, _)| term).collect();
        while let Some(slot) = slots.pop() {
            match slot {
                Slot::Term(index) => pending.push(*index),
                Slot::Pair { .. } => {}
                Slot::Triple(parts) => slots.extend(parts.iter()),
            }
        }
        let mut occurring = HashSet::new();
        while let Some(term) = pending.pop() {
            if occurring.insert(term) {
                if let Term::Triple((subject, predicate, object)) = self.projection.terms[term] {
                    pending.extend([subject, predicate, object]);
                }
            }
        }
        occurring
    }

    /// The slots of every line of the fold, the graph last. An `empty_graph` line whose graph
    /// another line carries is no line of the fold (P3 5.1).
    fn lines(&self) -> impl Iterator<Item = Vec<usize>> + '_ {
        self.projection
            .fold_rows
            .iter()
            .filter_map(|row| match *row {
                FoldRow::Quad {
                    subject,
                    predicate,
                    object,
                    graph,
                } => Some(
                    [subject, predicate, object]
                        .into_iter()
                        .chain(graph)
                        .collect(),
                ),
                FoldRow::ReifierBinding {
                    reifier,
                    triple,
                    graph,
                } => Some([reifier, triple].into_iter().chain(graph).collect()),
                FoldRow::Annotation {
                    reifier,
                    predicate,
                    object,
                    graph,
                    ..
                } => Some(
                    [reifier, predicate, object]
                        .into_iter()
                        .chain(graph)
                        .collect(),
                ),
                FoldRow::EmptyGraph { graph } => self
                    .projection
                    .empty_graphs
                    .contains(&graph)
                    .then(|| vec![graph]),
            })
    }

    /// Whether the entry hides anything of the fold (P3 9.2). An entry with an unnamed leaf matches
    /// nothing.
    fn matches(
        &self,
        entry: &Suppression,
        occurring: &HashSet<usize>,
        bindings: &BTreeSet<(Slot, Referent)>,
    ) -> bool {
        let term = |slot: &Slot| match slot {
            Slot::Term(index) => Some(*index),
            Slot::Pair { .. } | Slot::Triple(_) => None,
        };
        let named: Option<Vec<usize>> = entry.leaves.iter().map(term).collect();
        let graph = match &entry.graph {
            Some(slot) => term(slot).map(Some),
            None => Some(None),
        };
        let (Some(named), Some(graph)) = (named, graph) else {
            return false;
        };
        let rows = &self.projection.fold_rows;
        match (entry.kind, named.as_slice()) {
            (Kind::Term, &[term]) => occurring.contains(&term),
            (Kind::Quad, &[s, p, o]) => rows.iter().any(|row| {
                *row == FoldRow::Quad {
                    subject: s,
                    predicate: p,
                    object: o,
                    graph,
                }
            }),
            (Kind::Reifier, &[r]) => rows.iter().any(|row| match *row {
                FoldRow::ReifierBinding { reifier, .. } | FoldRow::Annotation { reifier, .. } => {
                    reifier == r
                }
                FoldRow::Quad { .. } | FoldRow::EmptyGraph { .. } => false,
            }),
            (Kind::Graph, &[g]) => {
                self.projection.empty_graphs.contains(&g)
                    || rows.iter().any(|row| match *row {
                        FoldRow::Quad { graph, .. }
                        | FoldRow::ReifierBinding { graph, .. }
                        | FoldRow::Annotation { graph, .. } => graph == Some(g),
                        FoldRow::EmptyGraph { .. } => false,
                    })
            }
            (Kind::ReifierBinding, &[r, t]) => rows.iter().any(|row| {
                *row == FoldRow::ReifierBinding {
                    reifier: r,
                    triple: t,
                    graph,
                }
            }),
            (Kind::Annotation, &[r, p, o]) => rows.iter().any(|row| {
                matches!(*row, FoldRow::Annotation { reifier, predicate, object, graph: g, .. }
                    if (reifier, predicate, object, g) == (r, p, o, graph))
            }),
            (Kind::Blob, _) => entry
                .blob
                .is_some_and(|name| self.projection.blobs.contains_key(&name)),
            (Kind::Binding, &[t]) => entry
                .referent
                .is_some_and(|referent| bindings.contains(&(Slot::Term(t), referent))),
            _ => false,
        }
    }
}

/// The record line of a suppression entry (P3 6.2): the payload `[2, suppression_body]` and the
/// terms of its slots tagged `term`, in the order of a depth-first walk of the body.
fn suppression_line(entry: &Suppression) -> (Vec<u8>, Vec<usize>) {
    let mut payload = vec![0x82, 0x02];
    let mut terms = Vec::new();
    let code = entry.kind as u64;
    let width = match entry.kind {
        Kind::Quad | Kind::ReifierBinding | Kind::Annotation => entry.leaves.len() + 2,
        Kind::Binding => 3,
        Kind::Term | Kind::Reifier | Kind::Graph | Kind::Blob => 2,
    };
    head(4, width as u64, &mut payload);
    head(0, code, &mut payload);
    for slot in &entry.leaves {
        write_slot(slot, &mut payload, &mut terms);
    }
    match entry.kind {
        Kind::Blob => {
            if let Some((algorithm, digest)) = entry.blob {
                write_name(algorithm, &digest, &mut payload);
            }
        }
        Kind::Binding => {
            if let Some(referent) = entry.referent {
                write_referent(referent, &mut payload);
            }
        }
        Kind::Quad | Kind::ReifierBinding | Kind::Annotation => match &entry.graph {
            None => payload.extend([0x81, 0x01]),
            Some(slot) => {
                payload.extend([0x82, 0x02]);
                write_slot(slot, &mut payload, &mut terms);
            }
        },
        Kind::Term | Kind::Reifier | Kind::Graph => {}
    }
    (payload, terms)
}

/// A slot of a record (P3 6.2): `[1]` for a term, `[2, frame, label]` for an unnamed pair and
/// `[3, subject, predicate, object]` for a triple that holds one.
fn write_slot(slot: &Slot, payload: &mut Vec<u8>, terms: &mut Vec<usize>) {
    match slot {
        Slot::Term(index) => {
            payload.extend([0x81, 0x01]);
            terms.push(*index);
        }
        Slot::Pair { frame, label } => {
            payload.extend([0x83, 0x02]);
            write_bytes(frame, payload);
            write_bytes(label, payload);
        }
        Slot::Triple(parts) => {
            payload.extend([0x84, 0x03]);
            for part in parts.as_ref() {
                write_slot(part, payload, terms);
            }
        }
    }
}

/// A referent as its wire record writes it (P3 7.1).
fn write_referent(referent: Referent, payload: &mut Vec<u8>) {
    payload.push(0x82);
    match referent {
        Referent::Blob(algorithm, digest) => {
            head(0, 1, payload);
            write_name(algorithm, &digest, payload);
        }
        Referent::Frame(identifier) => {
            head(0, 2, payload);
            write_bytes(&identifier, payload);
        }
        Referent::State(identifier) => {
            head(0, 3, payload);
            write_bytes(&identifier, payload);
        }
    }
}

/// A qualified name `[algorithm, digest]` (P4 1).
fn write_name(algorithm: u64, digest: &[u8; 32], payload: &mut Vec<u8>) {
    payload.push(0x82);
    head(0, algorithm, payload);
    write_bytes(digest, payload);
}

fn write_bytes(value: &[u8], payload: &mut Vec<u8>) {
    head(2, value.len() as u64, payload);
    payload.extend_from_slice(value);
}
