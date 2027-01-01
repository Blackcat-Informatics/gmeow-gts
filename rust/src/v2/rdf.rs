// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Project checked GTS v2 RDF rows and their segment dictionaries (P3 §10a).

mod nquads;
mod rebuild;
mod records;
mod rows;
mod terms;
mod values;

pub(crate) use rebuild::valid_utf8;
pub(crate) use records::RecordFindings;
pub(super) use rows::{delta_column, expand_runs, one_item, run_values};
pub(super) use terms::{
    decode_terms, reserved_ids, reserved_runs, terms_content, Gaps, LiteralShape, Located,
    TermsFault, WireTerm,
};
pub(crate) use values::value_kind;
pub(super) use values::{read_value, ValueKey};

pub use nquads::NQuadsExportError;

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    error::Error,
    fmt,
    sync::Arc,
};

use super::{
    attachments::{decode_external, CHUNK, EXTERNAL, PACK, RECIPE},
    frame::{
        unknown_ancillary, Frame, FrameError, CERTIFICATION, COMMIT, EXECUTABLE, INDEX, PARITY,
        SNAPSHOT, SOURCE_INDEX, STATE_PAGE, STRING_INDEX, STRUCTURAL_INDEX,
        STRUCTURAL_REGISTRY_VERSION, SUMMARY,
    },
    reader::{
        Dispatch, ItemKind, LinkState, Opener, PayloadDamage, PayloadRefusal, PayloadState,
        ReadStop, WireFrame, WireRead, WireSegment,
    },
    sealing::{InnerFrame, SealedOutcome, KEYS, SEALED},
    sparse::Referent,
    typed_judge::later_value,
    wire, HeaderError, DEFAULT_VALUE_TEXT_LIMIT, REGISTRY_VERSION,
};
use crate::model::{Quad, Triple3};
use ciborium::value::Value;

const RDF_REIFIES: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#reifies";

/// The direction of a GTS language literal.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Direction {
    /// Text runs from left to right.
    Ltr,
    /// Text runs from right to left.
    Rtl,
}

/// A term in an RDF projection. An index refers to the projection's term table.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum Term {
    /// An IRI term with its text.
    Iri(Arc<str>),
    /// A literal term with its datatype.
    Literal {
        /// The lexical form of the literal.
        lexical: Arc<str>,
        /// The term index of the datatype IRI.
        datatype: usize,
    },
    /// A language-tagged literal term.
    Language {
        /// The lexical form of the literal.
        lexical: Arc<str>,
        /// The language tag of the literal.
        language: Arc<str>,
        /// The text direction of the literal, if it has one.
        direction: Option<Direction>,
    },
    /// A blank node term.
    Blank {
        /// The segment that scopes the blank node label.
        segment: usize,
        /// The label of the blank node, unique within its segment.
        label: Arc<[u8]>,
    },
    /// A triple term over three term indices.
    Triple(Triple3),
}

/// The quads and empty named graphs of a GTS v2 RDF projection.
///
/// Term indices are local to this result. Quoted triples refer to their
/// components by index, so they can be inspected without recursion.
#[derive(Debug, Default)]
pub struct RdfProjection {
    terms: Vec<Term>,
    quads: BTreeSet<Quad>,
    empty_graphs: BTreeSet<usize>,
    fold_rows: Vec<FoldRow>,
    fold_counts: FoldCounts,
    value_terms: BTreeSet<usize>,
    bindings: Vec<Binding>,
    blobs: BTreeMap<BlobName, DeclaredBlob>,
    records: records::RecordFolds,
    /// Whether a row of the fold names a term that is not readable, so that the row is held (P3
    /// "Held").
    held_rows: bool,
    /// Whether a terms frame was left unfolded because its formed length passed the total of the
    /// read (P2 `total_formed`).
    formed_refused: bool,
}

/// The name of a blob, the `qualified_name` `[algorithm, digest]` of P4 1.
pub(crate) type BlobName = (u64, [u8; 32]);

/// An entry of the blob set of a fold (P4 5) as its folded declarations declare it.
#[derive(Debug)]
pub(crate) struct DeclaredBlob {
    /// Some declaration of the name carries or lists its bytes: a `blob` or `recipe` frame or
    /// member (P4-28). The presence is `external` otherwise.
    pub(crate) present: bool,
    /// The smallest length that a declaration of the name states.
    pub(crate) length: u64,
    /// The segment ordinal and frame position of each declaration, with the length it states.
    declarations: Vec<((usize, usize), u64)>,
    /// The encodings of the distinct media types of the declarations, in ascending byte order.
    pub(crate) media_types: BTreeSet<Vec<u8>>,
}

impl DeclaredBlob {
    /// The segment ordinal and frame position of each declaration of the name.
    pub(crate) fn places(&self) -> impl Iterator<Item = (usize, usize)> + '_ {
        self.declarations.iter().map(|&(place, _)| place)
    }
}

/// A binding of a term to a referent, as a `bindings` frame states it (P3 section 7).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Binding {
    /// The index of the bound term in the projection's term table.
    pub term: usize,
    /// Whether the referent is a `blob` referent rather than a frame or a state.
    pub blob: bool,
}

/// A row of a graph frame over the term indices of its projection, with the fields that the
/// labelled set of a fold keeps (P3 section 5.1): the multiplicity of an annotation.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum FoldRow {
    /// A `quad` row.
    Quad {
        subject: usize,
        predicate: usize,
        object: usize,
        graph: Option<usize>,
    },
    /// A `reifier-binding` row.
    ReifierBinding {
        reifier: usize,
        triple: usize,
        graph: Option<usize>,
    },
    /// An `annotation` row standing for `count` identical rows.
    Annotation {
        count: u64,
        reifier: usize,
        predicate: usize,
        object: usize,
        graph: Option<usize>,
    },
    /// An `empty-graph` row.
    EmptyGraph { graph: usize },
}

/// An RDF line of a fold (P3 1.3) over the term indices of its projection, an annotation without
/// its multiplicity.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum Line {
    /// A `quad` line.
    Quad {
        subject: usize,
        predicate: usize,
        object: usize,
        graph: Option<usize>,
    },
    /// A `reifier_binding` line.
    ReifierBinding {
        reifier: usize,
        triple: usize,
        graph: Option<usize>,
    },
    /// An `annotation` line.
    Annotation {
        reifier: usize,
        predicate: usize,
        object: usize,
        graph: Option<usize>,
    },
    /// An `empty_graph` line.
    EmptyGraph { graph: usize },
}

impl Line {
    /// The name that the graph slot of the line carries, `None` for the default graph.
    pub(crate) fn graph(self) -> Option<usize> {
        match self {
            Self::Quad { graph, .. }
            | Self::ReifierBinding { graph, .. }
            | Self::Annotation { graph, .. } => graph,
            Self::EmptyGraph { graph } => Some(graph),
        }
    }

    /// The terms of the slots of the line, the graph slot last.
    pub(crate) fn slots(self) -> [Option<usize>; 4] {
        match self {
            Self::Quad {
                subject,
                predicate,
                object,
                graph,
            } => [Some(subject), Some(predicate), Some(object), graph],
            Self::ReifierBinding {
                reifier,
                triple,
                graph,
            } => [Some(reifier), Some(triple), None, graph],
            Self::Annotation {
                reifier,
                predicate,
                object,
                graph,
            } => [Some(reifier), Some(predicate), Some(object), graph],
            Self::EmptyGraph { graph } => [None, None, None, Some(graph)],
        }
    }
}

/// The counts that the size rule of a labelled set charges for the folded frames (P3, the folded
/// size).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct FoldCounts {
    /// The rows of the folded row frames, each row counted once whatever its multiplicity.
    pub(crate) rows: u64,
    /// The value-backed literal references of the folded term frames.
    pub(crate) value_terms: u64,
    /// The triple terms whose object is itself a triple term of the same segment.
    pub(crate) nested_objects: u64,
    /// The folded declarations of a blob: `blob`, `recipe` and `external` frames and each `blob`
    /// or `recipe` member of a folded pack (P3, the size of the labelled set).
    pub(crate) blob_declarations: u64,
    /// The entries of the folded record frames, and the nested candidates of their leaves.
    pub(crate) record_entries: u64,
}

impl RdfProjection {
    /// Returns the terms of the projection, in index order.
    #[must_use]
    pub fn terms(&self) -> &[Term] {
        &self.terms
    }

    /// The set of (subject, predicate, object, optional graph) term indices.
    #[must_use]
    pub fn quads(&self) -> &BTreeSet<Quad> {
        &self.quads
    }

    /// Graph name indices for named graphs that carry no statements.
    #[must_use]
    pub fn empty_graphs(&self) -> &BTreeSet<usize> {
        &self.empty_graphs
    }

    /// The rows of the projected row frames, in frame order, with their multiplicities.
    pub(crate) fn fold_rows(&self) -> &[FoldRow] {
        &self.fold_rows
    }

    /// The literal terms of the projection that typed values and value references resolve to.
    pub(crate) fn value_terms(&self) -> &BTreeSet<usize> {
        &self.value_terms
    }

    /// The counts of the folded frames that the size rule charges.
    pub(crate) fn fold_counts(&self) -> FoldCounts {
        self.fold_counts
    }

    /// The blob set of the fold (P4 5), ordered by the bytes of the encoded name.
    pub(crate) fn blobs(&self) -> &BTreeMap<BlobName, DeclaredBlob> {
        &self.blobs
    }

    /// The record line of each binding and of each entry of the suppression record (P3 6.2, 7.1
    /// and 9.3): its payload and its terms.
    pub(crate) fn record_lines(&self) -> &[(Vec<u8>, Vec<usize>)] {
        &self.records.lines
    }

    /// Whether a row of this fold names a term that is not readable, so the row is held (P3 "Held").
    pub(crate) fn holds_rows(&self) -> bool {
        self.held_rows
    }

    /// Whether a terms frame of this fold passed the total formed length of the read, so that its
    /// terms are unreadable.
    pub(crate) fn refused_for_formed_length(&self) -> bool {
        self.formed_refused
    }

    /// The findings of this fold about the entries of its record frames (P3-40, P3-41, P3-47 and
    /// P3-48).
    pub(crate) fn record_findings(&self) -> &RecordFindings {
        &self.records.findings
    }

    /// The `quad` rows of the fold that belong to its visible dataset (P3 9.4): those that no
    /// `term`, `quad` or `graph` entry of the suppression record hides (P3 9.2), each once, in
    /// ascending order of their fields.
    pub(crate) fn visible_quads(&self) -> BTreeSet<(usize, usize, usize, Option<usize>)> {
        self.visible_lines()
            .into_iter()
            .filter_map(|line| match line {
                Line::Quad {
                    subject,
                    predicate,
                    object,
                    graph,
                } => Some((subject, predicate, object, graph)),
                _ => None,
            })
            .collect()
    }

    /// Every RDF line of the fold, hidden or visible (P3 5.1): its `quad`, `reifier_binding` and
    /// `annotation` lines, without the multiplicity of an annotation, and its `empty_graph` lines.
    pub(crate) fn lines(&self) -> BTreeSet<Line> {
        let rows = self.fold_rows.iter().filter_map(|row| match *row {
            FoldRow::Quad {
                subject,
                predicate,
                object,
                graph,
            } => Some(Line::Quad {
                subject,
                predicate,
                object,
                graph,
            }),
            FoldRow::ReifierBinding {
                reifier,
                triple,
                graph,
            } => Some(Line::ReifierBinding {
                reifier,
                triple,
                graph,
            }),
            FoldRow::Annotation {
                reifier,
                predicate,
                object,
                graph,
                ..
            } => Some(Line::Annotation {
                reifier,
                predicate,
                object,
                graph,
            }),
            FoldRow::EmptyGraph { .. } => None,
        });
        rows.chain(
            self.empty_graphs
                .iter()
                .map(|&graph| Line::EmptyGraph { graph }),
        )
        .collect()
    }

    /// The RDF lines of the visible dataset (P3 9.4): the lines of the fold that no entry of the
    /// suppression record hides by the rule of P3 9.2.
    pub(crate) fn visible_lines(&self) -> BTreeSet<Line> {
        let hiding = &self.records.hiding;
        let mut lines = self.lines();
        lines.retain(|line| {
            let hidden = match *line {
                Line::Quad {
                    subject,
                    predicate,
                    object,
                    graph,
                } => hiding.quads.contains(&(subject, predicate, object, graph)),
                Line::ReifierBinding {
                    reifier,
                    triple,
                    graph,
                } => {
                    hiding.reifiers.contains(&reifier)
                        || hiding.reifier_bindings.contains(&(reifier, triple, graph))
                }
                Line::Annotation {
                    reifier,
                    predicate,
                    object,
                    graph,
                } => {
                    hiding.reifiers.contains(&reifier)
                        || hiding
                            .annotations
                            .contains(&(reifier, predicate, object, graph))
                }
                Line::EmptyGraph { graph } => hiding.terms.contains(&graph),
            };
            !hidden
                && !line
                    .graph()
                    .is_some_and(|graph| hiding.graphs.contains(&graph))
                && !line
                    .slots()
                    .into_iter()
                    .flatten()
                    .any(|slot| self.occurs(slot, &hiding.terms))
        });
        lines
    }

    /// The bindings of the fold by value whose term is a term of the projection, hidden or visible
    /// (P3 7.1), each with its referent.
    pub(in crate::v2) fn bindings(&self) -> &[(usize, Referent)] {
        &self.records.bindings
    }

    /// The bindings of the visible dataset whose term is a term of the projection (P3 9.4): each
    /// binding of the fold by value that no `term` or `binding` entry of the suppression record
    /// hides (P3 9.2), with its referent.
    pub(in crate::v2) fn visible_referents(&self) -> Vec<(usize, Referent)> {
        let hiding = &self.records.hiding;
        self.records
            .bindings
            .iter()
            .filter(|&&(term, referent)| {
                !hiding.bindings.contains(&(term, referent)) && !self.occurs(term, &hiding.terms)
            })
            .copied()
            .collect()
    }

    /// The bindings of the visible dataset whose term is a term of the projection (P3 9.4), as
    /// its term and the name of its referent when that is a blob.
    pub(crate) fn visible_bindings(&self) -> Vec<(usize, Option<BlobName>)> {
        self.visible_referents()
            .into_iter()
            .map(|(term, referent)| match referent {
                Referent::Blob(algorithm, digest) => (term, Some((algorithm, digest))),
                Referent::Frame(_) | Referent::State(_) => (term, None),
            })
            .collect()
    }

    /// Whether some term of `terms` is the term `slot` or a component of it at any depth (P3 9.2,
    /// a term OCCURS in a line).
    fn occurs(&self, slot: usize, terms: &BTreeSet<usize>) -> bool {
        let mut pending = vec![slot];
        while let Some(term) = pending.pop() {
            if terms.contains(&term) {
                return true;
            }
            if let Some(Term::Triple((subject, predicate, object))) = self.terms.get(term) {
                pending.extend([*subject, *predicate, *object]);
            }
        }
        false
    }
}

/// A problem found in one frame of a projection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameIssue {
    /// The frame envelope is malformed.
    Envelope(FrameError),
    /// The frame's link to its predecessor is not intact.
    Link(LinkState),
    /// The stored check of the payload does not match.
    StoredCheck,
    /// The payload is damaged.
    DamagedPayload(PayloadDamage),
    /// The payload was not checked.
    UncheckedPayload(PayloadRefusal),
    /// The frame content is malformed.
    Content(HeaderError),
    /// The frame type is not supported by this reader.
    UnsupportedFrameType(u64),
    /// The term kind is not supported by this reader.
    UnsupportedTermKind(u64),
    /// A frame would exceed a capacity limit.
    FormedCapacity,
    /// A term value is invalid.
    Value(ValueIssue),
}

/// A value reference that the RDF projection cannot represent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ValueIssue {
    /// The value field is absent.
    MissingValue,
    /// The unit field is absent.
    MissingUnit,
    /// The unit has a length that the format does not allow.
    UnitLength,
    /// The value digest does not match the value.
    ValueDigest,
    /// The value is not valid UTF-8.
    InvalidUtf8,
    /// The rebuilt value exceeds a capacity limit.
    RebuiltCapacity,
    /// The materialized value exceeds a capacity limit.
    MaterializedCapacity,
}

impl From<ValueIssue> for FrameIssue {
    fn from(issue: ValueIssue) -> Self {
        Self::Value(issue)
    }
}

impl From<HeaderError> for FrameIssue {
    fn from(error: HeaderError) -> Self {
        Self::Content(error)
    }
}

/// The condition that prevented a complete RDF projection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProjectionError {
    /// The generation of the file cannot be read.
    Generation(Option<Dispatch>),
    /// The framing of the input failed.
    Framing(ReadStop),
    /// A segment opener is malformed.
    Opener {
        /// The index of the segment.
        segment: usize,
    },
    /// An item of a segment is malformed.
    Item {
        /// The index of the segment that holds the item.
        segment: usize,
        /// The offset of the item in the input.
        offset: usize,
        /// The kind of the item.
        kind: ItemKind,
    },
    /// A frame is malformed.
    Frame {
        /// The index of the segment that holds the frame.
        segment: usize,
        /// The position of the frame in its segment.
        position: usize,
        /// The problem found in the frame.
        issue: FrameIssue,
    },
}

impl fmt::Display for ProjectionError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Generation(dispatch) => {
                write!(out, "expected GTS generation 2, found {dispatch:?}")
            }
            Self::Framing(stop) => write!(out, "GTS v2 framing stopped at {stop:?}"),
            Self::Opener { segment } => {
                write!(out, "unreadable or unsupported opener in segment {segment}")
            }
            Self::Item {
                segment,
                offset,
                kind,
            } => write!(out, "segment {segment} item at byte {offset}: {kind:?}"),
            Self::Frame {
                segment,
                position,
                issue,
            } => write!(out, "segment {segment} frame at item {position}: {issue:?}"),
        }
    }
}

impl Error for ProjectionError {}

#[derive(Default)]
struct Projector {
    projection: RdfProjection,
    interned: HashMap<Term, usize>,
    formed_bytes: u64,
    /// The largest total formed length of the terms of the read (P2 `total_formed`).
    formed_limit: u64,
    /// Whether a term, a row or a frame that the rules of P3 leave out is left out of the fold
    /// (P3 2.8, 4.2) instead of refusing the projection.
    lenient: bool,
}

impl Projector {
    fn new(lenient: bool, formed_limit: u64) -> Self {
        Self {
            formed_limit,
            lenient,
            ..Self::default()
        }
    }

    fn intern(&mut self, term: Term) -> usize {
        *self.interned.entry(term.clone()).or_insert_with(|| {
            let id = self.projection.terms.len();
            self.projection.terms.push(term);
            id
        })
    }

    /// Read the content record and the decoded payload of the frame `observed`, whose type, content
    /// and payload are those given. A `terms` frame in doubt defines nothing (P3 2.8).
    fn read_content<'a>(
        &mut self,
        dictionary: &mut terms::Dictionary,
        rebuild: &mut rebuild::Rebuild<'a>,
        (algorithm, segment): (u64, usize),
        observed: &WireFrame<'_>,
        in_doubt: bool,
        (kind, content, payload): (u64, &[u8], &'a [u8]),
    ) -> Result<(), FrameIssue> {
        match kind {
            1 if in_doubt => {
                dictionary.reserve_unread(kind, content);
                Ok(())
            }
            1 => self.read_terms(dictionary, segment, content, payload, rebuild),
            2..=5 => self
                .read_rows(dictionary, kind, content, payload)
                .map_err(FrameIssue::from),
            CHUNK..=PACK => self.read_attachment(
                rebuild,
                (algorithm, segment),
                observed,
                (kind, content, payload),
            ),
            6 | 7 if self.lenient => self
                .read_record_frame(dictionary, segment, observed, kind, (content, payload))
                .map_err(FrameIssue::from),
            6 => self
                .read_bindings(dictionary, payload)
                .map_err(FrameIssue::from),
            // These types add nothing to the fold (P10 4.1; P11 1; P5 4.5 to 4.7; P12-4).
            COMMIT | INDEX | STRUCTURAL_INDEX | PARITY | KEYS | SEALED | SNAPSHOT
            | CERTIFICATION | SUMMARY | STATE_PAGE | EXECUTABLE | SOURCE_INDEX | STRING_INDEX => {
                Ok(())
            }
            kind => Err(FrameIssue::UnsupportedFrameType(kind)),
        }
    }

    /// Take in an attachment frame `observed` of the segment at `segment`, whose type, content and
    /// payload are those given, and each declaration of a blob that it makes in the blob set.
    fn read_attachment<'a>(
        &mut self,
        rebuild: &mut rebuild::Rebuild<'a>,
        (algorithm, segment): (u64, usize),
        observed: &WireFrame<'_>,
        (kind, content, payload): (u64, &[u8], &'a [u8]),
    ) -> Result<(), FrameIssue> {
        let at = (segment, observed.position);
        if kind == EXTERNAL {
            return self.read_external(at, content);
        }
        // A recipe or a pack whose payload fails its typed checks is malformed (P4-16, P4-21).
        if let Some(error) = observed
            .typed_failure()
            .filter(|_| matches!(kind, RECIPE | PACK))
        {
            return Err(FrameIssue::Content(error));
        }
        for record in rebuild.frame(kind, content, payload)? {
            self.declare_blob(
                (algorithm, record.reference.digest),
                at,
                (true, record.reference.length),
                record.media_type.as_deref(),
            );
        }
        Ok(())
    }

    /// Take in the declaration of a folded `external` frame at `at` (P4-18). A name of an algorithm
    /// that this reader does not hold fails the content record.
    fn read_external(&mut self, at: (usize, usize), content: &[u8]) -> Result<(), FrameIssue> {
        let external = decode_external(content)?;
        self.declare_blob(
            (1, external.digest),
            at,
            (false, external.length),
            external.media_type.as_deref(),
        );
        Ok(())
    }

    /// Add one declaration of the frame at `at` to the blob set (P4-27 to P4-31): the name is
    /// present when any declaration carries or lists its bytes, takes the smallest stated length
    /// and every distinct stated media type.
    fn declare_blob(
        &mut self,
        name: BlobName,
        at: (usize, usize),
        (present, length): (bool, u64),
        media_type: Option<&str>,
    ) {
        self.projection.fold_counts.blob_declarations += 1;
        let entry = self
            .projection
            .blobs
            .entry(name)
            .or_insert_with(|| DeclaredBlob {
                present,
                length,
                media_types: BTreeSet::new(),
                declarations: Vec::new(),
            });
        entry.present |= present;
        entry.length = entry.length.min(length);
        entry.declarations.push((at, length));
        if let Some(media_type) = media_type {
            entry
                .media_types
                .insert(wire::encode(&Value::Text(media_type.to_owned())));
        }
    }

    /// Add the counts of the dictionary of a segment, and of the leaves of its records, to the
    /// counts of the fold.
    fn end_segment(&mut self, dictionary: &terms::Dictionary) {
        let counts = &mut self.projection.fold_counts;
        counts.value_terms += dictionary.value_terms();
        counts.nested_objects += dictionary.nested_objects();
        counts.record_entries += self.projection.records.end_segment(dictionary);
    }

    fn finish(mut self) -> RdfProjection {
        for &(_, _, _, graph) in &self.projection.quads {
            if let Some(graph) = graph {
                self.projection.empty_graphs.remove(&graph);
            }
        }
        self.resolve_records();
        // One `conflicting_declaration` for each declaration whose length is not the smallest of
        // its name (P4-30).
        let conflicts = &mut self.projection.records.findings.conflicts;
        for blob in self.projection.blobs.values() {
            for &(at, length) in &blob.declarations {
                if length != blob.length {
                    *conflicts.entry(at).or_default() += 1;
                }
            }
        }
        self.projection
    }
}

impl WireRead<'_> {
    /// Compute the whole RDF projection of header-led registry version 1 to 3
    /// segments with intact wire checks.
    ///
    /// Supports inline and value-backed literals and all four RDF row types.
    /// A suppression frame or unreadable term causes refusal. The projection
    /// returns RDF only and defaults to 256 MiB of materialized reference text.
    ///
    /// # Errors
    ///
    /// Returns [`ProjectionError`] when the file is not second-generation, when
    /// framing stopped the read, or when a segment, item or frame cannot be
    /// projected.
    pub fn whole_rdf_projection(&self) -> Result<RdfProjection, ProjectionError> {
        self.whole_rdf_projection_with_value_limit(DEFAULT_VALUE_TEXT_LIMIT)
    }

    /// Project RDF with a caller-supplied aggregate limit on materialized
    /// reference text. Repeated use of cached lexical or hex text costs only
    /// once per representation. The P4 rebuild budget applies independently.
    ///
    /// # Errors
    ///
    /// Returns [`ProjectionError`] under the conditions of
    /// [`Self::whole_rdf_projection`], and when the materialized reference text
    /// would exceed `value_text_bytes`.
    pub fn whole_rdf_projection_with_value_limit(
        &self,
        value_text_bytes: u64,
    ) -> Result<RdfProjection, ProjectionError> {
        if self.dispatch != Some(Dispatch::SecondGeneration) {
            return Err(ProjectionError::Generation(self.dispatch));
        }
        if let Some(stop) = self.stop {
            return Err(ProjectionError::Framing(stop));
        }
        project_segments(
            self.segments.iter().enumerate(),
            value_text_bytes,
            false,
            self.reader_registry,
            self.formed_bytes_per_read,
        )
    }
}

/// Project the given segments, each with its ordinal in the file, into one projection.
///
/// Refuse a segment whose opener is not a readable header of a supported registry with an
/// identifier, or that holds an item other than a header, a frame, a locator or offsets. A
/// `lenient` fold supports every registry version from 1.
fn check_segment_shape(
    segment: usize,
    wire: &WireSegment<'_>,
    lenient: bool,
) -> Result<u64, ProjectionError> {
    let (identifier, registry_version, algorithm) = match wire.opener {
        Opener::Header(Ok(opener)) => (
            opener.identifier,
            opener.header.registry_version,
            opener.header.hash_algorithm,
        ),
        Opener::Resync(Ok(opener)) if lenient => (
            opener.identifier,
            opener.header.registry_version,
            opener.header.hash_algorithm,
        ),
        _ => return Err(ProjectionError::Opener { segment }),
    };
    // The fold reads a segment of a registry version above the reader's and folds what it can
    // (P7 3.6); the projection of a whole file reads registry versions 1 to 3 only.
    let newest = if lenient {
        u64::MAX
    } else {
        STRUCTURAL_REGISTRY_VERSION
    };
    if identifier.is_none() || !(REGISTRY_VERSION..=newest).contains(&registry_version) {
        return Err(ProjectionError::Opener { segment });
    }
    // A lenient fold reads a segment that a resync item opens, and one whose dictionary an opaque
    // item that is not a frame or a damaged region puts in doubt; `project_segments` applies the
    // doubt (P1 2.2, P3 2.8, THE DICTIONARY IN DOUBT).
    if let Some(item) = wire.items.iter().find(|item| match item.kind {
        ItemKind::Header
        | ItemKind::Frame
        | ItemKind::Locator
        | ItemKind::SnapshotLocator
        | ItemKind::Offsets => false,
        ItemKind::Resync => !lenient,
        kind if doubts(kind) => !lenient,
        _ => true,
    }) {
        return Err(ProjectionError::Item {
            segment,
            offset: item.offset,
            kind: item.kind,
        });
    }
    Ok(algorithm)
}

/// An item that puts the dictionary of its segment in doubt: a damaged region, or an item of the
/// class `opaque` that is not a frame (P1 2.2).
pub(crate) fn doubts(kind: ItemKind) -> bool {
    matches!(
        kind,
        ItemKind::DamagedRegion | ItemKind::Malformed(_) | ItemKind::Unknown(_)
    )
}

/// The issue of a frame whose payload holds an item too deep at the offset `refused`: the grammar
/// ran over the bytes before that item, and only a failure it decides strictly before the item
/// stands (P1 6.3a).
fn too_deep(read: Result<(), FrameIssue>, refused: usize) -> FrameIssue {
    match read {
        Err(FrameIssue::Content(error)) if error.offset < refused => FrameIssue::Content(error),
        _ => FrameIssue::UncheckedPayload(PayloadRefusal::TOO_DEEP),
    }
}

/// The bytes that a projection reads of a payload, with the offset of the first item too deep when
/// there is one.
type Readable<'f> = (&'f [u8], Option<usize>);

/// What a projection reads of a payload in the state `state`, or `None` when a lenient fold gets
/// nothing from the frame: a payload that is damaged, not checked or holds an item too deep leaves
/// its frame opaque (P7 1.3, FOLD).
///
/// # Errors
///
/// Returns the issue of a payload that a strict projection cannot read.
fn readable_payload<'f>(
    state: &'f PayloadState<'_>,
    lenient: bool,
) -> Result<Option<Readable<'f>>, FrameIssue> {
    match state {
        PayloadState::Verified(bytes) => Ok(Some((bytes.as_ref(), None))),
        PayloadState::Deep { .. } | PayloadState::Damaged(_) | PayloadState::Unchecked(_)
            if lenient =>
        {
            Ok(None)
        }
        PayloadState::Deep { payload, offset } => Ok(Some((&payload[..*offset], Some(*offset)))),
        PayloadState::Damaged(reason) => Err(FrameIssue::DamagedPayload(*reason)),
        PayloadState::Unchecked(reason) => Err(FrameIssue::UncheckedPayload(*reason)),
    }
}

/// The position of the last valid commit of a segment, when its commits can be read.
fn last_valid_commit(wire: &WireSegment<'_>) -> Option<usize> {
    wire.commits
        .as_ref()
        .ok()
        .and_then(|report| report.last_valid_position)
}

/// The type, content record and payload that the fold reads for a frame whose payload is `bytes`,
/// or `None` for a frame that gives the fold nothing. An opened sealed frame is folded as the clear
/// frame of its inner type (P8 6.7); a sealed frame that is not opened is opaque and the fold goes
/// on (P8-38). A sealed member index gives the fold nothing (P8 6.7), and an inner frame that a
/// rule of step 10 leaves unfolded is not folded.
fn folded_view<'f>(
    observed: &'f WireFrame<'_>,
    frame: &'f Frame<'_>,
    bytes: &'f [u8],
) -> Option<(u64, &'f [u8], &'f [u8])> {
    match &observed.sealed {
        Some(SealedOutcome::Opened(inner)) => match inner.frame_type {
            Some(kind) if inner.unfolded.is_none() => {
                Some((kind, inner.content.as_slice(), inner.payload.as_slice()))
            }
            _ => None,
        },
        _ => Some((frame.frame_type, frame.content, bytes)),
    }
}

/// The two rules of P3 2.8 that make the terms defined in a segment unreadable to its later
/// frames. After an ordinary frame whose link is broken, the terms defined before it are
/// unreadable to the frames after it, except to a frame below the last valid commit of the
/// segment (THE DICTIONARY AFTER A BROKEN LINK, P3-117). From the first opaque item that is not a
/// frame, or damaged region, to the next opener, the dictionary is in doubt: every term defined
/// before it is unreadable to a frame in doubt, and a `terms` frame in doubt reserves its ids and
/// defines nothing (THE DICTIONARY IN DOUBT, P3-116). Only a lenient fold applies the doubt.
struct Hiding {
    last_valid: Option<usize>,
    /// The number of terms defined before the last broken frame whose rule is not yet applied.
    pending: Option<usize>,
    doubt: Option<usize>,
    in_doubt: bool,
}

impl Hiding {
    fn new(wire: &WireSegment<'_>, lenient: bool) -> Self {
        Self {
            last_valid: last_valid_commit(wire),
            pending: None,
            doubt: wire
                .items
                .iter()
                .position(|item| doubts(item.kind))
                .filter(|_| lenient),
            in_doubt: false,
        }
    }

    /// Apply the rules to `dictionary` before the frame at `position` is read.
    fn before(&mut self, position: usize, dictionary: &mut terms::Dictionary) {
        if let Some(count) = self
            .pending
            .filter(|_| self.last_valid.is_none_or(|commit| position > commit))
        {
            dictionary.hide_defined(count);
            self.pending = None;
        }
        if !self.in_doubt && self.doubt.is_some_and(|at| position > at) {
            dictionary.hide_defined(dictionary.defined());
            self.in_doubt = true;
        }
    }

    /// Start the rule after a broken link at an ordinary frame whose link is broken.
    fn broken(&mut self, dictionary: &terms::Dictionary) {
        self.pending = Some(dictionary.defined());
    }

    /// A frame whose envelope is malformed is opaque and gives the fold nothing (P7 1.3, FOLD);
    /// when its link is broken it starts the rule after a broken link (P3 2.8). The ids of a
    /// `terms` frame stay reserved (P3 2.1 and P3-6).
    fn malformed(&mut self, frame: &WireFrame<'_>, dictionary: &mut terms::Dictionary) {
        if frame.link.state == LinkState::Broken && !frame.transparent {
            self.broken(dictionary);
        }
        dictionary.reserve_malformed(frame);
    }
}

/// The number of frames of `wire` that a lenient fold reads by their types: a frame of an unknown
/// type that gives `unsupported_critical` stops the fold of its segment, and it and every later frame
/// of the segment give the fold nothing (P7 1.3, FOLD, rule 1). A strict projection reads every frame.
fn fold_end(wire: &WireSegment<'_>, lenient: bool) -> usize {
    wire.frames
        .iter()
        .position(|frame| lenient && frame.stops_by_type())
        .unwrap_or(wire.frames.len())
}

/// The projection of a whole file and the projection of one fold read the frames with this one
/// function, so that they decode the same bytes the same way (P3 section 10a).
///
/// A projection that is `lenient` is the fold of P3 section 5: a frame of terms or rows that is
/// malformed is not folded (P3 2.8, item 6), a term that the rules of 2.8 leave unreadable keeps
/// its id, and a row that 4.2 drops or holds is no line. A frame of a type that the reader's registry
/// version `reader_registry` does not hold and whose `critical` is false gives the fold nothing
/// (P2-58). A projection that is not lenient refuses at the first of these.
///
/// # Errors
///
/// Returns [`ProjectionError`] when a segment's opener lacks an identifier or, for a projection
/// that is not lenient, is outside registry versions 1 to 3, or when a segment's item or frame
/// cannot be projected.
pub(crate) fn project_segments<'w>(
    segments: impl IntoIterator<Item = (usize, &'w WireSegment<'w>)>,
    value_text_bytes: u64,
    lenient: bool,
    reader_registry: u64,
    formed_limit: u64,
) -> Result<RdfProjection, ProjectionError> {
    let mut projector = Projector::new(lenient, formed_limit);
    let mut rebuild = rebuild::Rebuild::new(value_text_bytes);
    for (segment, wire) in segments {
        let algorithm = check_segment_shape(segment, wire, lenient)?;
        let newer = wire.opener.state().0 > reader_registry;
        let mut dictionary = terms::Dictionary::new(newer);
        rebuild.start_segment();
        let mut hiding = Hiding::new(wire, lenient);
        let mut stop = fold_end(wire, lenient);
        for (index, observed) in wire.frames.iter().enumerate() {
            projector.projection.records.frame(segment, observed);
            hiding.before(observed.position, &mut dictionary);
            let at = |issue| ProjectionError::Frame {
                segment,
                position: observed.position,
                issue,
            };
            let frame = match &observed.envelope {
                _ if index >= stop => continue,
                Ok(frame) => frame,
                Err(_) if lenient => {
                    hiding.malformed(observed, &mut dictionary);
                    continue;
                }
                Err(error) => return Err(at(FrameIssue::Envelope(*error))),
            };
            match observed.link.state {
                // A broken ordinary frame is not interpreted and gives the fold nothing; the ids of
                // a `terms` frame stay reserved (P3 2.1 and 2.8). A healed frame folds as linked.
                LinkState::Broken if lenient && !observed.transparent => {
                    hiding.broken(&dictionary);
                    dictionary.reserve_unread(frame.frame_type, frame.content);
                    continue;
                }
                state if lenient || state == LinkState::Linked => {}
                state => return Err(at(FrameIssue::Link(state))),
            }
            // The stored state changes neither the payload state nor the fold state (P1 5.3), so
            // the fold reads past it; a projection that is not lenient refuses it.
            if !lenient && observed.payload.stored_matches == Some(false) {
                return Err(at(FrameIssue::StoredCheck));
            }
            if lenient && unknown_ancillary(frame.frame_type, frame.critical, reader_registry) {
                continue;
            }
            let Some((bytes, refused_at)) =
                readable_payload(&observed.payload.state, lenient).map_err(at)?
            else {
                dictionary.reserve_unread(frame.frame_type, frame.content);
                continue;
            };
            dictionary.reserve_inner(observed);
            let Some((kind, content, payload)) = folded_view(observed, frame, bytes) else {
                // The ids of an inner `terms` frame that is not folded stay reserved (P3 2.1).
                if let Some(SealedOutcome::Opened(InnerFrame {
                    frame_type: Some(kind),
                    content,
                    ..
                })) = &observed.sealed
                {
                    dictionary.reserve_unread(*kind, content);
                }
                continue;
            };
            let read = projector.read_content(
                &mut dictionary,
                &mut rebuild,
                (algorithm, segment),
                observed,
                hiding.in_doubt,
                (kind, content, payload),
            );
            if let Some(refused) = refused_at {
                return Err(at(too_deep(read, refused)));
            }
            match read {
                // A term, row, record, unit or declaration frame that fails its checks is malformed
                // and opaque, and gives the fold nothing; the ids of a `terms` frame stay reserved
                // (P3 2.1, P4 3, P7 1.3, FOLD). A value of a later registry version makes it a frame
                // of unknown type, and a critical one stops the fold of its segment (P2-62).
                Err(issue @ (FrameIssue::Content(_) | FrameIssue::UnsupportedTermKind(_)))
                    if lenient && matches!(kind, 1..=PACK) =>
                {
                    let record = (kind == 1)
                        .then(|| terms_content(content, dictionary.next()).err())
                        .flatten();
                    dictionary.reserve_unread(kind, content);
                    let later = match issue {
                        FrameIssue::Content(error) => {
                            let error = record.or(observed.typed_failure()).unwrap_or(error);
                            later_value(kind, content, payload, error)
                        }
                        _ => true,
                    };
                    if newer && frame.critical && later {
                        stop = index;
                    }
                }
                read => read.map_err(at)?,
            }
        }
        projector.end_segment(&dictionary);
    }
    Ok(projector.finish())
}
