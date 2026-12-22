// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The canonical construction of a fold (P7 4.3 steps 2 to 6): the blob region, the canonical
//! dictionary, and the `terms` and row frames, as a function of an [`RdfProjection`].
//!
//! The canonical check forms these frames, and the `bindings` and `suppress` frames of its records,
//! from the own fold of a segment and compares them with the stored ones; compaction writes them. Both name each blank node by a [`BlankNames`] rule: the
//! check by its stored label, the writer by the encoding of its final position.

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    error::Error,
    fmt,
    num::TryFromIntError,
};

use ciborium::value::{Integer, Value};

use crate::v2::{
    attachments::{
        decode_attachment, decode_pack, unit_digest, Reference, BLOB, CHUNK, PACK, RECIPE, VALUE,
    },
    fold::blank_source,
    labelling::CanonicalNode,
    rdf::{Direction, FoldRow, RdfProjection, Term, ValueKey},
    reader::{PayloadState, WireFrame},
    writer::{AttachmentWriteError, Blob, SegmentWriter},
    BLAKE3_256,
};
use crate::wire::{self, uint};

/// The frame types of the canonical construction (P1).
pub(in crate::v2) const TERMS: u64 = 1;
const QUADS: u64 = 2;
const EMPTY_GRAPHS: u64 = 5;

/// A frame of the canonical construction: its type, `content` and decoded payload.
pub(in crate::v2) type Encoded = (u64, Vec<u8>, Vec<u8>);

/// The cuts of the canonical construction (P7 4.2): the bytes of a `terms` frame, the rows or
/// entries of a row or record frame, the restart group, and the lengths from which a literal and a
/// binary typed value are stored by reference.
const TERMS_FRAME_BYTES: u64 = 1 << 22;
pub(in crate::v2) const ROWS_PER_FRAME: usize = 1 << 20;
const RESTART_GROUP: usize = 64;
const LITERAL_REF_BYTES: usize = 1 << 20;
/// The value threshold (P7 4.2): a typed value of the kind `octets` of at least this many octets
/// is a `literal_value_ref` term.
const VALUE_REF_BYTES: usize = 1 << 19;

/// The reason `blob_length` of `damaged_frame` (P2, code 14).
const BLOB_LENGTH: u64 = 14;
/// The reason `blob_digest` of `damaged_frame` (P2, code 15).
const BLOB_DIGEST: u64 = 15;

/// A failure of the canonical construction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::v2) enum FormError {
    /// A fold or a read that the construction does not decide. The message names what is missing.
    Unsupported(&'static str),
    /// A count does not fit in 64 bits.
    OutOfRange(TryFromIntError),
    /// A present blob that no declaration of the fold has every unit of (P7 4.5, `missing_dependency`).
    MissingDependency,
    /// A present blob that every declaration of the fold with all its units fails to rebuild, for the
    /// reason given (P7 4.5, `damaged_frame`: `blob_length` or `blob_digest`).
    Damaged(u64),
    /// The only declarations of a present blob that carry its units were refused by the total
    /// rebuilt length of the read (P4 6.3, P2 `exceeds_capacity` with `total_rebuilt`).
    ExceedsRebuilt,
    /// The writer refused a value or blob region.
    Attachments(AttachmentWriteError),
}

impl fmt::Display for FormError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported(message) => formatter.write_str(message),
            Self::OutOfRange(error) => error.fmt(formatter),
            Self::MissingDependency => {
                formatter.write_str("a present blob that no declaration has every unit of")
            }
            Self::ExceedsRebuilt => formatter
                .write_str("a present blob whose declarations the total rebuilt length refused"),
            Self::Damaged(reason) => {
                write!(
                    formatter,
                    "a present blob that no declaration rebuilds (reason {reason})"
                )
            }
            Self::Attachments(error) => error.fmt(formatter),
        }
    }
}

impl Error for FormError {}

fn count(value: usize) -> Result<u64, FormError> {
    u64::try_from(value).map_err(FormError::OutOfRange)
}

/// How the canonical dictionary names a blank node of the fold.
#[derive(Clone, Copy, Debug)]
pub(in crate::v2) enum BlankNames<'n> {
    /// By the label that the fold stores: the canonical check forms the dictionary of a stored
    /// segment in the bytewise order of its stored labels.
    Stored,
    /// By `E(position)`, the encoding of the final position of the blank node in the labelling of
    /// the fold, keyed by the source identifier of the node (P3 11.1).
    Positions(&'n BTreeMap<Vec<u8>, CanonicalNode>),
}

/// Write the value region and the blob region of a fold (P7 4.3 steps 3 and 4): the values
/// `values`, and every blob of the blob set of `projection` with the bytes that `frames` carry.
///
/// # Errors
///
/// [`FormError::ExceedsRebuilt`] when a present blob has a declaration that the total rebuilt
/// length `rebuilt_limit` refused and none that rebuilds it, [`FormError::MissingDependency`] or
/// [`FormError::Damaged`] when a present blob has no declaration in `frames` that rebuilds its
/// name and length, and [`FormError::Attachments`] when the writer refuses a region.
pub(in crate::v2) fn write_regions<'f, 'w: 'f, 'v>(
    writer: &mut SegmentWriter,
    projection: &RdfProjection,
    frames: impl IntoIterator<Item = &'f WireFrame<'w>>,
    values: impl IntoIterator<Item = &'v [u8]>,
    rebuilt_limit: u64,
) -> Result<(), FormError> {
    let blobs = OwnBlobs::read(frames, rebuilt_limit)?;
    let media: Vec<Vec<String>> = projection
        .blobs()
        .values()
        .map(|blob| {
            blob.media_types
                .iter()
                .map(
                    |encoded| match ciborium::de::from_reader(encoded.as_slice()) {
                        Ok(Value::Text(text)) => Ok(text),
                        _ => Err(FormError::Unsupported("a media type that is not text")),
                    },
                )
                .collect()
        })
        .collect::<Result<_, _>>()?;
    let media: Vec<Vec<&str>> = media
        .iter()
        .map(|types| types.iter().map(String::as_str).collect())
        .collect();
    let mut present = Vec::new();
    for ((algorithm, digest), blob) in projection.blobs() {
        if *algorithm != BLAKE3_256 {
            return Err(FormError::Unsupported(
                "a blob of a hash algorithm the canonical construction does not hold",
            ));
        }
        present.push(if blob.present {
            Some(
                blobs
                    .bytes(digest, blob.length)
                    .ok_or_else(|| blobs.unrebuilt(digest, blob.length))?,
            )
        } else {
            None
        });
    }
    let region = projection.blobs().iter().zip(&present).zip(&media).map(
        |((((_, digest), blob), bytes), media_types)| Blob {
            digest: *digest,
            length: blob.length,
            bytes: bytes.as_deref(),
            media_types,
        },
    );
    writer
        .append_attachment_regions(values, region)
        .map_err(FormError::Attachments)
}

/// The units and recipes that the frames of a fold carry, by digest (P4 6). A unit is kept only
/// when its bytes have its digest.
struct OwnBlobs<'a> {
    units: HashMap<[u8; 32], &'a [u8]>,
    recipes: HashMap<[u8; 32], Vec<Vec<Reference>>>,
    /// The digests that a `recipe` declaration names and the total rebuilt length refused.
    refused: HashSet<[u8; 32]>,
}

impl<'a> OwnBlobs<'a> {
    fn read<'w: 'a>(
        frames: impl IntoIterator<Item = &'a WireFrame<'w>>,
        rebuilt_limit: u64,
    ) -> Result<Self, FormError> {
        let mut own = Self {
            units: HashMap::new(),
            recipes: HashMap::new(),
            refused: HashSet::new(),
        };
        // Each `recipe` and `value` declaration is charged, in the order of the file, to the total
        // rebuilt length of the read; once one is refused every later one is (P4 6.3).
        let mut charged = 0_u64;
        let mut over = false;
        let refused = |_error| FormError::Unsupported("a declaration that does not decode");
        for frame in frames {
            let (Ok(envelope), PayloadState::Verified(bytes)) =
                (&frame.envelope, &frame.payload.state)
            else {
                continue;
            };
            let members = match envelope.frame_type {
                CHUNK | BLOB | RECIPE | VALUE => {
                    vec![
                        decode_attachment(envelope.frame_type, envelope.content, bytes)
                            .map_err(refused)?,
                    ]
                }
                PACK => decode_pack(envelope.content, bytes).map_err(refused)?,
                _ => continue,
            };
            for member in members {
                match member.kind {
                    CHUNK | BLOB if unit_digest(member.bytes) == member.reference.digest => {
                        own.units.insert(member.reference.digest, member.bytes);
                    }
                    RECIPE | VALUE => {
                        let total = charged.checked_add(member.reference.length);
                        if over || total.is_none_or(|total| total > rebuilt_limit) {
                            over = true;
                            if member.kind == RECIPE {
                                own.refused.insert(member.reference.digest);
                            }
                            continue;
                        }
                        charged = total.unwrap_or(u64::MAX);
                        if member.kind == VALUE {
                            continue;
                        }
                        own.recipes
                            .entry(member.reference.digest)
                            .or_default()
                            .push(member.entries);
                    }
                    _ => {}
                }
            }
        }
        Ok(own)
    }

    /// The error of the blob `digest` of `length` bytes that no declaration rebuilds (P7 4.5, case
    /// 4). It is a missing dependency when no declaration has every unit of it. Otherwise it is
    /// `blob_length` when a declaration with all its units rebuilds to another length (an entry
    /// whose length differs from its unit, or units that join to another length), and `blob_digest`
    /// when every such declaration has the right length and the wrong digest.
    fn unrebuilt(&self, digest: &[u8; 32], length: u64) -> FormError {
        let mut complete = false;
        let mut another_length = false;
        if let Some(unit) = self.units.get(digest) {
            complete = true;
            another_length |= unit.len() as u64 != length;
        }
        for entries in self.recipes.get(digest).into_iter().flatten() {
            let Some(units) = entries
                .iter()
                .map(|entry| self.units.get(&entry.digest).copied())
                .collect::<Option<Vec<&[u8]>>>()
            else {
                continue;
            };
            complete = true;
            let joined: u64 = units.iter().map(|unit| unit.len() as u64).sum();
            another_length |= joined != length
                || entries
                    .iter()
                    .zip(&units)
                    .any(|(entry, unit)| entry.length != unit.len() as u64);
        }
        if self.refused.contains(digest) {
            FormError::ExceedsRebuilt
        } else if !complete {
            FormError::MissingDependency
        } else if another_length {
            FormError::Damaged(BLOB_LENGTH)
        } else {
            FormError::Damaged(BLOB_DIGEST)
        }
    }

    /// The bytes of the blob `digest` of `length` bytes: its one unit, or the units of the first
    /// recipe of the name that rebuilds it.
    fn bytes(&self, digest: &[u8; 32], length: u64) -> Option<Cow<'a, [u8]>> {
        let fits = |bytes: &[u8]| bytes.len() as u64 == length && unit_digest(bytes) == *digest;
        if let Some(bytes) = self.units.get(digest).filter(|bytes| fits(bytes)) {
            return Some(Cow::Borrowed(bytes));
        }
        self.recipes.get(digest)?.iter().find_map(|entries| {
            let mut joined = Vec::new();
            for entry in entries {
                joined.extend_from_slice(self.units.get(&entry.digest)?);
            }
            fits(&joined).then_some(Cow::Owned(joined))
        })
    }
}

/// One line of the own fold (P3 5.1) over term indices of the projection.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(in crate::v2) enum Line {
    Quad {
        graph: Option<usize>,
        predicate: usize,
        object: usize,
        subject: usize,
    },
    Reifier {
        graph: Option<usize>,
        reifier: usize,
        triple: usize,
    },
    Annotation {
        graph: Option<usize>,
        reifier: usize,
        predicate: usize,
        object: usize,
        count: u64,
    },
    Empty {
        graph: usize,
    },
}

impl Line {
    fn terms(self) -> Vec<usize> {
        match self {
            Self::Quad {
                graph,
                predicate,
                object,
                subject,
            } => [subject, predicate, object]
                .into_iter()
                .chain(graph)
                .collect(),
            Self::Reifier {
                graph,
                reifier,
                triple,
            } => [reifier, triple].into_iter().chain(graph).collect(),
            Self::Annotation {
                graph,
                reifier,
                predicate,
                object,
                ..
            } => [reifier, predicate, object]
                .into_iter()
                .chain(graph)
                .collect(),
            Self::Empty { graph } => vec![graph],
        }
    }

    /// The frame type, graph and columns of the line under the canonical ids `ids`.
    fn parts(self, ids: &HashMap<usize, u64>) -> Result<(u64, Option<u64>, Vec<u64>), FormError> {
        let id = |term: usize| {
            ids.get(&term)
                .copied()
                .ok_or(FormError::Unsupported("a line term without a canonical id"))
        };
        let graph = |graph: Option<usize>| graph.map(id).transpose();
        Ok(match self {
            Self::Quad {
                graph: g,
                predicate,
                object,
                subject,
            } => (
                QUADS,
                graph(g)?,
                vec![id(predicate)?, id(object)?, id(subject)?],
            ),
            Self::Reifier {
                graph: g,
                reifier,
                triple,
            } => (3, graph(g)?, vec![id(reifier)?, id(triple)?]),
            Self::Annotation {
                graph: g,
                reifier,
                predicate,
                object,
                count,
            } => (
                4,
                graph(g)?,
                vec![id(reifier)?, id(predicate)?, id(object)?, count],
            ),
            Self::Empty { graph } => (EMPTY_GRAPHS, None, vec![id(graph)?]),
        })
    }
}

/// The lines of the own fold: quads and reifier bindings once each, annotations with their summed
/// multiplicity, and the empty graphs that no other line names.
fn fold_lines(projection: &RdfProjection) -> BTreeSet<Line> {
    let mut lines = BTreeSet::new();
    let mut annotations: BTreeMap<(usize, usize, usize, Option<usize>), u64> = BTreeMap::new();
    let mut empty = BTreeSet::new();
    let mut named = BTreeSet::new();
    for row in projection.fold_rows() {
        match *row {
            FoldRow::Quad {
                subject,
                predicate,
                object,
                graph,
            } => {
                named.extend(graph);
                lines.insert(Line::Quad {
                    graph,
                    predicate,
                    object,
                    subject,
                });
            }
            FoldRow::ReifierBinding {
                reifier,
                triple,
                graph,
            } => {
                named.extend(graph);
                lines.insert(Line::Reifier {
                    graph,
                    reifier,
                    triple,
                });
            }
            FoldRow::Annotation {
                count,
                reifier,
                predicate,
                object,
                graph,
            } => {
                named.extend(graph);
                let total = annotations
                    .entry((reifier, predicate, object, graph))
                    .or_default();
                *total = total.saturating_add(count);
            }
            FoldRow::EmptyGraph { graph } => {
                empty.insert(graph);
            }
        }
    }
    lines.extend(
        annotations
            .into_iter()
            .map(
                |((reifier, predicate, object, graph), count)| Line::Annotation {
                    graph,
                    reifier,
                    predicate,
                    object,
                    count,
                },
            ),
    );
    lines.extend(empty.difference(&named).map(|&graph| Line::Empty { graph }));
    lines
}

/// A term of the canonical dictionary as its `terms` frame writes it (P3, "The `terms` frame").
pub(in crate::v2) enum WireTerm<'p> {
    Iri(&'p str),
    Literal {
        lexical: &'p str,
        datatype: Option<u64>,
        language: Option<&'p str>,
        direction: Option<Direction>,
    },
    /// A `literal_ref` term: the digest and length of the value that holds its lexical form.
    LiteralRef {
        digest: [u8; 32],
        length: u64,
        datatype: Option<u64>,
        language: Option<&'p str>,
        direction: Option<Direction>,
    },
    Blank(Cow<'p, [u8]>),
    Triple([u64; 3]),
    /// A `literal_value` term: the record of its typed value (P3 1.5).
    Value(Value),
    /// A `literal_value_ref` term: the digest and length of the value that holds its octets.
    ValueRef {
        digest: [u8; 32],
        length: u64,
    },
}

impl WireTerm<'_> {
    fn kind(&self) -> u64 {
        match self {
            Self::Iri(_) => 1,
            Self::Literal { .. } => 2,
            Self::Blank(_) => 3,
            Self::Triple(_) => 4,
            Self::LiteralRef { .. } => 5,
            Self::Value(_) => 6,
            Self::ValueRef { .. } => 7,
        }
    }

    fn weight(&self) -> u64 {
        8 + match self {
            Self::Iri(text) => text.len() as u64,
            Self::Literal { lexical, .. } => lexical.len() as u64,
            Self::Blank(label) => label.len() as u64,
            Self::Triple(_) | Self::LiteralRef { .. } | Self::ValueRef { .. } => 0,
            Self::Value(record) => wire::encode(record).len() as u64,
        }
    }
}

/// The key of a term other than an `iri` or a `triple` under the order of P3 11.1: the kind order
/// first, then the key of the kind.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum ScalarKey<'p> {
    /// The lexical form, the form and the datatype text or the language.
    Literal(&'p [u8], u8, &'p [u8]),
    /// The value digest, the length, the form and the datatype text or the language.
    LiteralRef([u8; 32], u64, u8, &'p [u8]),
    Value(ValueKey),
    /// The value digest and the length.
    ValueRef([u8; 32], u64),
    Blank(Cow<'p, [u8]>),
}

/// Keep the octets of a value once, by their digest, and return the digest and the length that
/// name it (P7 4.3 step 2).
fn store(
    values: &mut BTreeMap<[u8; 32], Vec<u8>>,
    octets: &[u8],
) -> Result<([u8; 32], u64), FormError> {
    let digest = unit_digest(octets);
    values.entry(digest).or_insert_with(|| octets.to_vec());
    Ok((digest, count(octets.len())?))
}

/// The record of a typed value (P3 1.5): its `value_kind` code, then its value, a `time` as its
/// seconds and nanoseconds.
fn value_record(key: &ValueKey) -> Result<Value, FormError> {
    let mut fields = vec![Value::from(key.kind())];
    match key {
        ValueKey::Boolean(value) => fields.push(Value::Bool(*value)),
        ValueKey::Uint(value) => fields.push(Value::from(*value)),
        ValueKey::Int(value) => fields.push(int(*value)?),
        ValueKey::Time(seconds, nanoseconds) => {
            fields.extend([Value::from(*seconds), Value::from(*nanoseconds)]);
        }
        ValueKey::Octets(octets) => fields.push(Value::Bytes(octets.clone())),
    }
    Ok(Value::Array(fields))
}

/// The canonical dictionary and rows of the own fold (P7 4.3 steps 2, 5 and 6).
pub(in crate::v2) struct Graph<'p> {
    /// The canonical id of each term of the projection that the dictionary holds.
    pub(in crate::v2) ids: HashMap<usize, u64>,
    pub(in crate::v2) terms: Vec<WireTerm<'p>>,
    pub(in crate::v2) lines: BTreeSet<Line>,
    /// The octets of the values that the `literal_ref` and `literal_value_ref` terms name, once
    /// each, by their digest (P7 4.3 step 2).
    pub(in crate::v2) values: BTreeMap<[u8; 32], Vec<u8>>,
}

impl<'p> Graph<'p> {
    /// Form the dictionary and the lines of `projection`, naming each blank node by `names`.
    ///
    /// # Errors
    ///
    /// [`FormError::Unsupported`] for a term that the projection does not hold, a datatype that is
    /// not an IRI, a typed value whose literal does not parse, or a blank node that `names` does
    /// not give a position.
    #[expect(
        clippy::too_many_lines,
        reason = "one classification of each kind of term, read top to bottom"
    )]
    pub(in crate::v2) fn new(
        projection: &'p RdfProjection,
        names: BlankNames<'_>,
    ) -> Result<Self, FormError> {
        let all = projection.terms();
        let term = |index: usize| {
            all.get(index)
                .ok_or(FormError::Unsupported("a term outside the projection"))
        };
        let lines = fold_lines(projection);
        let reachable = reachable(projection, &lines)?;
        let iri_text = |index: usize| match term(index)? {
            Term::Iri(text) => Ok(text.as_ref()),
            _ => Err(FormError::Unsupported("a datatype that is not an IRI")),
        };
        let values = projection.value_terms();
        let mut iris: BTreeSet<&'p str> = BTreeSet::new();
        for &index in &reachable {
            match term(index)? {
                Term::Iri(text) => {
                    iris.insert(text);
                }
                // The datatype of a typed value is generated, so it names no term (P3 11.1).
                Term::Literal { datatype, .. } if !values.contains(&index) => {
                    iris.insert(iri_text(*datatype)?);
                }
                _ => {}
            }
        }
        let iri_ids: HashMap<&str, u64> = iris.iter().copied().zip(0..).collect();
        let mut terms: Vec<WireTerm<'p>> = iris.iter().copied().map(WireTerm::Iri).collect();
        let mut ids = HashMap::new();
        let mut stored = BTreeMap::new();
        let mut scalars = Vec::new();
        let mut triples = Vec::new();
        for &index in &reachable {
            match term(index)? {
                Term::Iri(text) => {
                    ids.insert(index, iri_ids[text.as_ref()]);
                }
                Term::Literal { lexical, datatype } if values.contains(&index) => {
                    let key = ValueKey::parse(lexical, iri_text(*datatype)?).ok_or(
                        FormError::Unsupported("a typed value whose literal does not parse"),
                    )?;
                    match &key {
                        ValueKey::Octets(octets) if octets.len() >= VALUE_REF_BYTES => {
                            let (digest, length) = store(&mut stored, octets)?;
                            scalars.push((
                                ScalarKey::ValueRef(digest, length),
                                index,
                                WireTerm::ValueRef { digest, length },
                            ));
                        }
                        _ => {
                            let wire = WireTerm::Value(value_record(&key)?);
                            scalars.push((ScalarKey::Value(key), index, wire));
                        }
                    }
                }
                Term::Literal { lexical, datatype } => {
                    let lexical: &'p str = lexical;
                    let text = iri_text(*datatype)?;
                    if lexical.len() >= LITERAL_REF_BYTES {
                        let (digest, length) = store(&mut stored, lexical.as_bytes())?;
                        let key = ScalarKey::LiteralRef(digest, length, 1, text.as_bytes());
                        let wire = WireTerm::LiteralRef {
                            digest,
                            length,
                            datatype: Some(iri_ids[text]),
                            language: None,
                            direction: None,
                        };
                        scalars.push((key, index, wire));
                    } else {
                        let key = ScalarKey::Literal(lexical.as_bytes(), 1, text.as_bytes());
                        let wire = WireTerm::Literal {
                            lexical,
                            datatype: Some(iri_ids[text]),
                            language: None,
                            direction: None,
                        };
                        scalars.push((key, index, wire));
                    }
                }
                Term::Language {
                    lexical,
                    language,
                    direction,
                } => {
                    let (lexical, language): (&'p str, &'p str) = (lexical, language);
                    let form = match direction {
                        None => 2,
                        Some(Direction::Ltr) => 3,
                        Some(Direction::Rtl) => 4,
                    };
                    if lexical.len() >= LITERAL_REF_BYTES {
                        let (digest, length) = store(&mut stored, lexical.as_bytes())?;
                        let key = ScalarKey::LiteralRef(digest, length, form, language.as_bytes());
                        let wire = WireTerm::LiteralRef {
                            digest,
                            length,
                            datatype: None,
                            language: Some(language),
                            direction: *direction,
                        };
                        scalars.push((key, index, wire));
                    } else {
                        let key = ScalarKey::Literal(lexical.as_bytes(), form, language.as_bytes());
                        let wire = WireTerm::Literal {
                            lexical,
                            datatype: None,
                            language: Some(language),
                            direction: *direction,
                        };
                        scalars.push((key, index, wire));
                    }
                }
                Term::Blank { segment, label } => {
                    let label: Cow<'p, [u8]> = match names {
                        BlankNames::Stored => Cow::Borrowed(label),
                        BlankNames::Positions(nodes) => {
                            let node = nodes.get(&blank_source(*segment, label)).ok_or(
                                FormError::Unsupported("a blank node without a final position"),
                            )?;
                            Cow::Owned(wire::encode(&Value::from(node.position)))
                        }
                    };
                    scalars.push((
                        ScalarKey::Blank(label.clone()),
                        index,
                        WireTerm::Blank(label),
                    ));
                }
                Term::Triple(_) => triples.push(index),
            }
        }
        scalars.sort_by(|left, right| left.0.cmp(&right.0));
        for (_, index, wire) in scalars {
            ids.insert(index, count(terms.len())?);
            terms.push(wire);
        }
        place_triples(all, triples, &mut ids, &mut terms)?;
        Ok(Self {
            ids,
            terms,
            lines,
            values: stored,
        })
    }

    pub(in crate::v2) fn blank_nodes(&self) -> Result<u64, FormError> {
        count(
            self.terms
                .iter()
                .filter(|term| matches!(term, WireTerm::Blank(_)))
                .count(),
        )
    }

    /// The `terms` frames and then the row frames, as frame type, `content` and payload.
    pub(in crate::v2) fn frames(&self) -> Result<Vec<Encoded>, FormError> {
        let mut frames = Vec::new();
        let (mut first, mut used) = (0, 0);
        for (index, term) in self.terms.iter().enumerate() {
            let weight = term.weight();
            if index > first && used + weight > TERMS_FRAME_BYTES {
                frames.push(terms_frame(&self.terms[first..index], first));
                first = index;
                used = 0;
            }
            used += weight;
        }
        if first < self.terms.len() {
            frames.push(terms_frame(&self.terms[first..], first));
        }
        let mut rows = self
            .lines
            .iter()
            .map(|line| line.parts(&self.ids))
            .collect::<Result<Vec<_>, _>>()?;
        rows.sort_by_key(|(kind, graph, columns)| (*kind, sort_key(*kind, *graph, columns)));
        for group in rows.chunk_by(|left, right| left.0 == right.0) {
            for batch in group.chunks(ROWS_PER_FRAME) {
                frames.push(rows_frame(batch)?);
            }
        }
        Ok(frames)
    }
}

/// The terms of the canonical dictionary (P7 4.3 step 2): those that the lines and the record
/// lines of the own fold name, the literals of its pairs of VALUES, and every component of a
/// triple among them.
fn reachable(
    projection: &RdfProjection,
    lines: &BTreeSet<Line>,
) -> Result<BTreeSet<usize>, FormError> {
    let all = projection.terms();
    let term = |index: usize| {
        all.get(index)
            .ok_or(FormError::Unsupported("a term outside the projection"))
    };
    let mut pending: Vec<usize> = lines.iter().flat_map(|line| line.terms()).collect();
    for (_, terms) in projection.record_lines() {
        pending.extend(terms);
    }
    // The literal of each pair of VALUES is a member (P3 11.1, MEMBERSHIP).
    pending.extend(projection.value_terms());
    let mut reachable = BTreeSet::new();
    while let Some(index) = pending.pop() {
        if reachable.insert(index) {
            if let Term::Triple((subject, predicate, object)) = term(index)? {
                pending.extend([*subject, *predicate, *object]);
            }
        }
    }
    Ok(reachable)
}

/// Give the triple terms `triples` their ids after every other term (P7 4.3 step 5): by depth, and
/// within a depth by the ids of their components.
fn place_triples(
    all: &[Term],
    triples: Vec<usize>,
    ids: &mut HashMap<usize, u64>,
    terms: &mut Vec<WireTerm<'_>>,
) -> Result<(), FormError> {
    let mut depths: HashMap<usize, u64> = HashMap::new();
    let mut layers: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for index in triples {
        let depth = depth(all, index, &mut depths)?;
        layers.entry(depth).or_default().push(index);
    }
    for layer in layers.into_values() {
        let mut placed = Vec::new();
        for index in layer {
            let Some(Term::Triple((subject, predicate, object))) = all.get(index) else {
                return Err(FormError::Unsupported("a triple layer of another term"));
            };
            let id = |component: &usize| {
                ids.get(component)
                    .copied()
                    .ok_or(FormError::Unsupported("a component without a canonical id"))
            };
            placed.push(([id(subject)?, id(predicate)?, id(object)?], index));
        }
        placed.sort_unstable();
        for (components, index) in placed {
            ids.insert(index, count(terms.len())?);
            terms.push(WireTerm::Triple(components));
        }
    }
    Ok(())
}

/// The depth of a triple term: one more than the deepest of its components.
fn depth(terms: &[Term], index: usize, depths: &mut HashMap<usize, u64>) -> Result<u64, FormError> {
    if let Some(&depth) = depths.get(&index) {
        return Ok(depth);
    }
    let Some(Term::Triple((subject, predicate, object))) = terms.get(index) else {
        return Ok(0);
    };
    let mut deepest = 0;
    for component in [*subject, *predicate, *object] {
        deepest = deepest.max(depth(terms, component, depths)?);
    }
    depths.insert(index, deepest + 1);
    Ok(deepest + 1)
}

/// The order key of a row within its type (P3, "The canonical rows").
fn sort_key(kind: u64, graph: Option<u64>, columns: &[u64]) -> Vec<i128> {
    if kind == EMPTY_GRAPHS {
        return columns.iter().map(|&value| i128::from(value)).collect();
    }
    let compared = if kind == 4 {
        &columns[..columns.len() - 1]
    } else {
        columns
    };
    std::iter::once(graph.map_or(-1, i128::from))
        .chain(compared.iter().map(|&value| i128::from(value)))
        .collect()
}

fn int(value: i128) -> Result<Value, FormError> {
    Integer::try_from(value)
        .map(Value::Integer)
        .map_err(|_error| FormError::Unsupported("a row delta outside the CBOR integer range"))
}

/// A column as its first value and then the difference of each value from the one before it.
fn deltas(values: impl Iterator<Item = u64>) -> Result<Value, FormError> {
    let mut previous = None;
    let mut encoded = Vec::new();
    for value in values {
        let value = i128::from(value);
        encoded.push(int(previous.map_or(value, |before| value - before))?);
        previous = Some(value);
    }
    Ok(Value::Array(encoded))
}

/// Runs of equal consecutive values, each `[value, count]`.
fn runs<T: PartialEq + Copy>(values: &[T], encode: impl Fn(T) -> Value) -> Value {
    Value::Array(
        values
            .chunk_by(|left, right| left == right)
            .map(|run| Value::Array(vec![encode(run[0]), uint(run.len())]))
            .collect(),
    )
}

/// One canonical row frame of rows of one type (P3, "The canonical rows").
fn rows_frame(rows: &[(u64, Option<u64>, Vec<u64>)]) -> Result<Encoded, FormError> {
    let kind = rows[0].0;
    let column = |index: usize| rows.iter().map(move |(_, _, columns)| columns[index]);
    if kind == EMPTY_GRAPHS {
        let content = wire::encode(&Value::Array(vec![uint(rows.len())]));
        let payload = wire::encode(&Value::Array(vec![deltas(column(0))?]));
        return Ok((kind, content, payload));
    }
    let graphs: Vec<Option<u64>> = rows.iter().map(|(_, graph, _)| *graph).collect();
    let mut fields = vec![runs(&graphs, |graph| {
        Value::Array(match graph {
            None => vec![Value::from(1)],
            Some(graph) => vec![Value::from(2), Value::from(graph)],
        })
    })];
    let width = rows[0].2.len();
    let mut start = 0;
    if kind == QUADS {
        let predicates: Vec<u64> = column(0).collect();
        fields.push(runs(&predicates, Value::from));
        start = 1;
    }
    for index in start..width {
        fields.push(deltas(column(index))?);
    }
    let content = wire::encode(&Value::Array(vec![Value::from(1), uint(rows.len())]));
    Ok((kind, content, wire::encode(&Value::Array(fields))))
}

/// The front coding of texts with a restart every `RESTART_GROUP` entries: the shared prefix
/// lengths, the suffix lengths and the suffixes joined.
fn front(texts: &[&[u8]]) -> [Value; 3] {
    let mut prefixes = Vec::new();
    let mut lengths = Vec::new();
    let mut joined = Vec::new();
    let mut previous: &[u8] = &[];
    for (index, text) in texts.iter().enumerate() {
        let prefix = if index % RESTART_GROUP == 0 {
            0
        } else {
            previous
                .iter()
                .zip(text.iter())
                .take_while(|(before, after)| before == after)
                .count()
        };
        prefixes.push(uint(prefix));
        lengths.push(uint(text.len() - prefix));
        joined.extend_from_slice(&text[prefix..]);
        previous = text;
    }
    [
        Value::Array(prefixes),
        Value::Array(lengths),
        Value::Bytes(joined),
    ]
}

/// The records of the typed values of a run of `literal_value` terms (P3, "The `terms` frame").
fn values_block(run: &[WireTerm<'_>]) -> Value {
    Value::Array(
        run.iter()
            .map(|term| match term {
                WireTerm::Value(record) => record.clone(),
                _ => Value::Null,
            })
            .collect(),
    )
}

/// The `forms`, `datatypes` and `language_indexes` lists of a run of `literal` or `literal_ref`
/// terms, adding each language that the run uses to `languages` in the order of first use (P3
/// 2.5).
fn literal_forms<'p>(run: &[WireTerm<'p>], languages: &mut Vec<&'p str>) -> [Value; 3] {
    let (mut forms, mut datatypes, mut indexes) = (Vec::new(), Vec::new(), Vec::new());
    for term in run {
        let (WireTerm::Literal {
            datatype,
            language,
            direction,
            ..
        }
        | WireTerm::LiteralRef {
            datatype,
            language,
            direction,
            ..
        }) = term
        else {
            continue;
        };
        if let Some(datatype) = datatype {
            forms.push(Value::from(1));
            datatypes.push(Value::from(*datatype));
        } else if let Some(language) = language {
            forms.push(Value::from(match direction {
                None => 2,
                Some(Direction::Ltr) => 3,
                Some(Direction::Rtl) => 4,
            }));
            let position = languages
                .iter()
                .position(|known| known == language)
                .unwrap_or_else(|| {
                    languages.push(language);
                    languages.len() - 1
                });
            indexes.push(uint(position));
        }
    }
    [
        Value::Array(forms),
        Value::Array(datatypes),
        Value::Array(indexes),
    ]
}

/// One canonical `terms` frame of the terms `terms` with the first id `base` (P3, "The `terms`
/// frame").
fn terms_frame(terms: &[WireTerm<'_>], base: usize) -> Encoded {
    let mut runs = Vec::new();
    let mut blocks = Vec::new();
    let mut languages: Vec<&str> = Vec::new();
    for run in terms.chunk_by(|left, right| left.kind() == right.kind()) {
        let kind = run[0].kind();
        runs.push(Value::Array(vec![Value::from(kind), uint(run.len())]));
        let mut block = vec![Value::from(kind)];
        match kind {
            1 | 2 => {
                let texts: Vec<&[u8]> = run
                    .iter()
                    .map(|term| match term {
                        WireTerm::Iri(text) | WireTerm::Literal { lexical: text, .. } => {
                            text.as_bytes()
                        }
                        _ => &[],
                    })
                    .collect();
                block.extend(front(&texts));
            }
            3 => block.push(Value::Array(
                run.iter()
                    .map(|term| match term {
                        WireTerm::Blank(label) => Value::Bytes(label.to_vec()),
                        _ => Value::Bytes(Vec::new()),
                    })
                    .collect(),
            )),
            5 | 7 => {
                let reference = |term: &WireTerm<'_>| match term {
                    WireTerm::LiteralRef { digest, length, .. }
                    | WireTerm::ValueRef { digest, length } => (*digest, *length),
                    _ => ([0; 32], 0),
                };
                block.push(Value::Array(
                    run.iter()
                        .map(|term| Value::Bytes(reference(term).0.to_vec()))
                        .collect(),
                ));
                block.push(Value::Array(
                    run.iter()
                        .map(|term| Value::from(reference(term).1))
                        .collect(),
                ));
            }
            6 => block.push(values_block(run)),
            _ => {
                for component in 0..3 {
                    block.push(Value::Array(
                        run.iter()
                            .map(|term| match term {
                                WireTerm::Triple(components) => Value::from(components[component]),
                                _ => Value::from(0),
                            })
                            .collect(),
                    ));
                }
            }
        }
        if kind == 2 || kind == 5 {
            block.extend(literal_forms(run, &mut languages));
        }
        blocks.push(Value::Array(block));
    }
    let content = wire::encode(&Value::Array(vec![
        uint(base),
        Value::Array(runs),
        Value::from(1),
        uint(RESTART_GROUP),
    ]));
    let payload = wire::encode(&Value::Array(vec![
        Value::Array(blocks),
        Value::Array(
            languages
                .into_iter()
                .map(|text| Value::Text(text.to_owned()))
                .collect(),
        ),
    ]));
    (TERMS, content, payload)
}

/// The encoded entries of one kind of record frame, in ascending byte order without repeats.
pub(in crate::v2) type Entries = BTreeSet<Vec<u8>>;

/// The `content` and payload of a record frame.
pub(in crate::v2) type FrameBytes = (Vec<u8>, Vec<u8>);

/// The encoded entries of the `bindings` frames and of the `suppress` frames, each in ascending
/// byte order without repeats (P3 11.3 and 11.4).
pub(in crate::v2) fn record_entries(
    projection: &RdfProjection,
    graph: &Graph<'_>,
) -> Result<(Entries, Entries), FormError> {
    let malformed = || FormError::Unsupported("a record line of an unknown shape");
    let mut bindings = BTreeSet::new();
    let mut suppression = BTreeSet::new();
    for (payload, terms) in projection.record_lines() {
        let record: Value = ciborium::de::from_reader(payload.as_slice())
            .map_err(|_error| FormError::Unsupported("a record line that does not decode"))?;
        let Value::Array(fields) = record else {
            return Err(malformed());
        };
        let [Value::Integer(kind), Value::Array(body)] = fields.as_slice() else {
            return Err(malformed());
        };
        let mut ids = Leaves {
            graph,
            terms: terms.iter(),
        };
        match u64::try_from(*kind) {
            Ok(1) => {
                bindings.insert(wire::encode(&binding_entry(body, &mut ids)?));
            }
            Ok(2) => {
                suppression.insert(wire::encode(&suppression_entry(body, &mut ids)?));
            }
            _ => return Err(malformed()),
        }
    }
    Ok((bindings, suppression))
}

/// The term ids of a record, taken in the walk order of its payload (P3 6.2).
struct Leaves<'g, 'p, 't> {
    graph: &'g Graph<'p>,
    terms: std::slice::Iter<'t, usize>,
}

impl Leaves<'_, '_, '_> {
    /// The wire leaf (P3 6.3) of a slot of the payload: `[1]` takes the next term of the record and
    /// writes its canonical id, `[2, frame, label]` keeps its pair, and `[3, ...]` writes each
    /// component as a leaf.
    fn leaf(&mut self, slot: &Value) -> Result<Value, FormError> {
        let shape = FormError::Unsupported("a record slot of an unknown shape");
        let Value::Array(parts) = slot else {
            return Err(shape);
        };
        match parts.as_slice() {
            [Value::Integer(tag)] if u64::try_from(*tag) == Ok(1) => {
                let term = self.terms.next().ok_or(FormError::Unsupported(
                    "a record with fewer terms than slots",
                ))?;
                let id = self.graph.ids.get(term).ok_or(FormError::Unsupported(
                    "a record term without a canonical id",
                ))?;
                Ok(Value::Array(vec![Value::from(1), Value::from(*id)]))
            }
            [Value::Integer(tag), frame, label] if u64::try_from(*tag) == Ok(2) => {
                Ok(Value::Array(vec![
                    Value::from(2),
                    Value::Array(vec![frame.clone(), label.clone()]),
                ]))
            }
            [Value::Integer(tag), subject, predicate, object] if u64::try_from(*tag) == Ok(3) => {
                let components = vec![
                    self.leaf(subject)?,
                    self.leaf(predicate)?,
                    self.leaf(object)?,
                ];
                Ok(Value::Array(vec![Value::from(3), Value::Array(components)]))
            }
            _ => Err(shape),
        }
    }

    /// The wire form of an `option` slot: `[1]` for an absent one and `[2, leaf]` for a present
    /// one.
    fn option(&mut self, slot: &Value) -> Result<Value, FormError> {
        match slot {
            Value::Array(parts) => match parts.as_slice() {
                [Value::Integer(tag)] if u64::try_from(*tag) == Ok(1) => Ok(slot.clone()),
                [Value::Integer(tag), inner] if u64::try_from(*tag) == Ok(2) => {
                    Ok(Value::Array(vec![Value::from(2), self.leaf(inner)?]))
                }
                _ => Err(FormError::Unsupported(
                    "an optional record slot of an unknown shape",
                )),
            },
            _ => Err(FormError::Unsupported(
                "an optional record slot of an unknown shape",
            )),
        }
    }
}

/// The entry `[leaf, referent]` of a binding record `[slot, referent]` (P3 7.1).
fn binding_entry(body: &[Value], leaves: &mut Leaves<'_, '_, '_>) -> Result<Value, FormError> {
    let [slot, referent] = body else {
        return Err(FormError::Unsupported(
            "a binding record of an unknown shape",
        ));
    };
    Ok(Value::Array(vec![leaves.leaf(slot)?, referent.clone()]))
}

/// The wire entry of a suppression record `[kind, fields...]` (P3 9.1).
fn suppression_entry(body: &[Value], leaves: &mut Leaves<'_, '_, '_>) -> Result<Value, FormError> {
    let shape = || FormError::Unsupported("a suppression record of an unknown shape");
    let Some((Value::Integer(kind), fields)) = body.split_first() else {
        return Err(shape());
    };
    let kind = u64::try_from(*kind).map_err(|_error| shape())?;
    let entry = match (kind, fields) {
        (1 | 3 | 4, [slot]) => leaves.leaf(slot)?,
        (5, [name]) => name.clone(),
        (2 | 7, [subject, predicate, object, graph]) => Value::Array(vec![
            leaves.leaf(subject)?,
            leaves.leaf(predicate)?,
            leaves.leaf(object)?,
            leaves.option(graph)?,
        ]),
        (6, [reifier, triple, graph]) => Value::Array(vec![
            leaves.leaf(reifier)?,
            leaves.leaf(triple)?,
            leaves.option(graph)?,
        ]),
        (8, [slot, referent]) => Value::Array(vec![leaves.leaf(slot)?, referent.clone()]),
        _ => return Err(shape()),
    };
    Ok(Value::Array(vec![Value::from(kind), entry]))
}

/// The `content` and payload of each `bindings` or `suppress` frame over `entries`, cut into
/// frames of the row frame size (P7 4.2).
pub(in crate::v2) fn record_frames(entries: &Entries) -> Result<Vec<FrameBytes>, FormError> {
    let ordered: Vec<&Vec<u8>> = entries.iter().collect();
    ordered
        .chunks(ROWS_PER_FRAME)
        .map(|chunk| {
            let content = wire::encode(&Value::Array(vec![uint(chunk.len())]));
            let mut payload = Vec::new();
            crate::v2::read_result::head(
                4,
                u64::try_from(chunk.len()).map_err(FormError::OutOfRange)?,
                &mut payload,
            );
            for entry in chunk {
                payload.extend_from_slice(entry);
            }
            Ok((content, payload))
        })
        .collect()
}
