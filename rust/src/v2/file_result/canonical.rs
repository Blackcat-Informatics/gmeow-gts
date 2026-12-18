// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The structure, labelling and storage levels of the canonical check of a claimed segment read
//! with the access `whole`, when no capacity rule applies (P7 4.3, 4.4 and 4.6).
//!
//! The structure level writes the canonical segment of the segment's own fold by steps 1 to 12 of
//! P7 4.3 and compares it, item by item, with the segment as stored: each frame's type, `content`
//! and decoded payload, the `parity` frames that the stored lengths place, and the `offsets` item
//! and locator. The labelling level compares the stored blank labels with the canonical positions
//! of the own fold and the digest of the last closing index with the content digest of that fold.
//! This reader does not hold the reference encoder of P7 4.4, so the storage level is `unchecked`
//! with `encoder_not_held`.
//!
//! The check is decided here for a segment whose frames are all folded or not content, linked,
//! verified, rebuilt and without a finding. A segment with a frame failure that P7 4.6 counts, a
//! read under a finite labelling credit, whose replay of the labelling debits this reader does not
//! run, a fold with typed values, value references, suppression entries or unresolved binding
//! terms, and a segment that differs from its canonical segment, whose finding `canonical_violated`
//! this encoder does not write, are not decided.

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, HashMap},
};

use ciborium::value::{Integer, Value};

use super::{ResultError, Writer};
use crate::v2::{
    attachments::{decode_attachment, decode_pack, Reference, BLOB, CHUNK, PACK, RECIPE, VALUE},
    decode_header,
    fold::{fold_projection, FoldOutcome},
    frame::{decode_written_frame, COMMIT, INDEX, PARITY},
    rdf::{Direction, FoldRow, RdfProjection, Term},
    reader::{ItemKind, LinkState, PayloadState, ReadAccess, WireFrame, WireItem, WireSegment},
    writer::{Blob, IndexFold, SegmentWriter},
    Decoder, Header, BLAKE3_256, CANONICAL_FORM,
};
use crate::wire;

/// The `unchecked_reason` codes of a level (P7 4.6).
const LABELLING_REFUSED: u64 = 3;
const ENCODER_NOT_HELD: u64 = 4;

/// The `canonical_check` codes of a first difference (P7 4.6).
const HEADER: u64 = 1;
const FRAME_SEQUENCE: u64 = 2;
const TERMS_CHECK: u64 = 3;
const ROWS_CHECK: u64 = 4;
const VALUE_REGION: u64 = 5;
const BLOB_REGION: u64 = 6;
const BINDINGS_CHECK: u64 = 7;
const SUPPRESSION_CHECK: u64 = 8;
const COMMIT_CHECK: u64 = 9;
const INDEX_CHECK: u64 = 10;
const CONTENT_DIGEST: u64 = 12;

/// The frame types of the canonical construction (P1).
const TERMS: u64 = 1;
const QUADS: u64 = 2;
const EMPTY_GRAPHS: u64 = 5;
const BINDINGS: u64 = 6;
/// A frame of the canonical construction: its type, `content` and decoded payload.
type Encoded = (u64, Vec<u8>, Vec<u8>);

/// The kind that the comparison gives a `pack` of the value region; a pack of the blob region keeps
/// the type `pack`.
const VALUE_PACK: u64 = 0;

/// The cuts of the canonical construction (P7 4.2): the bytes of a `terms` frame, the rows or
/// entries of a row or record frame, the restart group, and the lengths from which a literal and a
/// binary typed value are stored by reference.
const TERMS_FRAME_BYTES: u64 = 1 << 22;
const ROWS_PER_FRAME: usize = 1 << 20;
const RESTART_GROUP: usize = 64;
const LITERAL_REF_BYTES: usize = 1 << 20;
/// The length of a parity span (P5, "Parity: one geometry").
const SPAN_LENGTH: u64 = 1 << 22;

/// The first difference of the canonical check: its `canonical_check` code and item position.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Difference {
    check: u64,
    position: usize,
}

/// The state of the labelling level: decided, with its difference if any, or `unchecked`.
enum Labelling {
    Checked(Option<Difference>),
    Unchecked(u64),
}

/// The facts of the reader that the canonical check takes.
#[derive(Clone, Copy, Debug)]
pub(super) struct Reader {
    /// The access of the read.
    pub(super) access: ReadAccess,
    /// The registry version of the reader, under which an own fold is projected.
    pub(super) registry: u64,
    /// The labelling credit of the read.
    pub(super) labelling_units: u64,
}

/// The read facts that the canonical check of one segment takes.
pub(super) struct Segment<'s, 'a> {
    pub(super) header: &'s Header<'a>,
    pub(super) wire: &'s WireSegment<'a>,
    pub(super) ordinal: usize,
    pub(super) frames: &'s [WireFrame<'a>],
    pub(super) fold: Option<&'s FoldOutcome>,
    pub(super) reader: Reader,
    /// Every frame of the segment is folded or not content, linked, verified, rebuilt and without
    /// a finding.
    pub(super) clean: bool,
}

/// Write the `canonical_result` of a claimed segment of a whole read to which no capacity rule
/// applies (P7 4.6).
pub(super) fn write(writer: &mut Writer, segment: &Segment<'_, '_>) -> Result<(), ResultError> {
    if !segment.clean
        || segment.wire.items.iter().any(|item| {
            !matches!(
                item.kind,
                ItemKind::Header | ItemKind::Frame | ItemKind::Offsets | ItemKind::Locator
            )
        })
        || !segment.wire.closing_findings.is_empty()
    {
        return Err(ResultError::Unsupported(
            "the canonical check of a segment with a counted frame failure",
        ));
    }
    if segment.reader.labelling_units != u64::MAX {
        return Err(ResultError::Unsupported(
            "the replay of the labelling debits of the canonical check under a finite credit",
        ));
    }
    let structure = structure(segment)?;
    let labelling = labelling(segment)?;
    let mut first = structure;
    if let Labelling::Checked(Some(difference)) = labelling {
        if first.is_none_or(|found| difference.position < found.position) {
            first = Some(difference);
        }
    }
    if let Some(difference) = first {
        // A difference gives the finding `canonical_violated` at its position (P7 4.6), which
        // this encoder does not write yet.
        return Err(ResultError::Unsupported(violated(difference.check)));
    }
    writer.array(5)?;
    writer.boolean(true);
    verified(writer)?;
    match labelling {
        Labelling::Checked(_) => verified(writer)?,
        Labelling::Unchecked(reason) => unchecked(writer, reason)?,
    }
    unchecked(writer, ENCODER_NOT_HELD)?;
    writer.absent();
    Ok(())
}

/// The refusal of a canonical check that finds a difference of the check `check`.
fn violated(check: u64) -> &'static str {
    match check {
        HEADER => "the finding canonical_violated with the reason header",
        TERMS_CHECK => "the finding canonical_violated with the reason terms",
        ROWS_CHECK => "the finding canonical_violated with the reason rows",
        VALUE_REGION => "the finding canonical_violated with the reason value_region",
        BLOB_REGION => "the finding canonical_violated with the reason blob_region",
        BINDINGS_CHECK => "the finding canonical_violated with the reason bindings",
        SUPPRESSION_CHECK => "the finding canonical_violated with the reason suppression",
        COMMIT_CHECK => "the finding canonical_violated with the reason commit",
        INDEX_CHECK => "the finding canonical_violated with the reason index",
        CONTENT_DIGEST => "the finding canonical_violated with the reason content_digest",
        _ => "the finding canonical_violated with the reason frame_sequence",
    }
}

fn verified(writer: &mut Writer) -> Result<(), ResultError> {
    writer.array(1)?;
    writer.uint(1);
    Ok(())
}

fn unchecked(writer: &mut Writer, reason: u64) -> Result<(), ResultError> {
    writer.array(2)?;
    writer.uint(2);
    writer.uint(reason);
    Ok(())
}

/// The labelling level (P7 4.6): `labelling_refused` when the own fold was refused, and otherwise
/// the first stored blank label that the canonical positions move, or the last closing index whose
/// content digest is not that of the own fold.
fn labelling(segment: &Segment<'_, '_>) -> Result<Labelling, ResultError> {
    let labelled = match segment.fold {
        Some(FoldOutcome::Refused(_)) => return Ok(Labelling::Unchecked(LABELLING_REFUSED)),
        Some(FoldOutcome::Labelled(labelled)) => labelled,
        Some(FoldOutcome::NotFormed(_)) | None => {
            return Err(ResultError::Unsupported(
                "the labelling level of a segment without an own fold",
            ))
        }
    };
    for (source, node) in &labelled.nodes {
        // A nested term's source is a one-element array; a blank node's is `[segment, label]`.
        if source.first() == Some(&0x81) {
            continue;
        }
        let mut cursor = Decoder::new(source, 0);
        let label = cursor
            .record(2)
            .and_then(|()| cursor.uint())
            .and_then(|_segment| cursor.byte_string(None))
            .map_err(|_error| ResultError::Unsupported("a blank node source without a label"))?;
        if label != wire::encode(&Value::from(node.position)).as_slice() {
            return Err(ResultError::Unsupported(
                "a canonical labelling that moves a stored blank label",
            ));
        }
    }
    let mut last = None;
    for frame in segment.frames {
        if frame.frame_type != Some(INDEX) || frame.link.state == LinkState::Broken {
            continue;
        }
        let (Ok(_), PayloadState::Verified(bytes)) = (&frame.envelope, &frame.payload.state) else {
            continue;
        };
        let fields = index_fields(bytes).ok_or(ResultError::Unsupported(
            "an index with unreadable fold claims",
        ))?;
        let mut cursor = Decoder::new(fields[4], 0);
        let digest = cursor
            .option(Decoder::fixed::<32>)
            .map_err(|_error| ResultError::Unsupported("an index with unreadable fold claims"))?;
        if let Some(digest) = digest {
            last = Some((frame.position, *digest));
        }
    }
    Ok(Labelling::Checked(
        last.filter(|(_, digest)| *digest != labelled.digest)
            .map(|(position, _)| Difference {
                check: CONTENT_DIGEST,
                position,
            }),
    ))
}

/// The six fields of an ordinary index payload as their encoded bytes, or `None` when it is not
/// one array of six items.
fn index_fields(payload: &[u8]) -> Option<[&[u8]; 6]> {
    let mut cursor = Decoder::new(payload, 0);
    cursor.record(6).ok()?;
    let mut fields = [&payload[..0]; 6];
    for field in &mut fields {
        let start = cursor.offset;
        cursor.closed_item().ok()?;
        *field = payload.get(start..cursor.offset)?;
    }
    (cursor.offset == payload.len()).then_some(fields)
}

/// The structure level (P7 4.6): the first item at which the segment differs from the canonical
/// segment of its own fold, or `None` when it equals it.
fn structure(segment: &Segment<'_, '_>) -> Result<Option<Difference>, ResultError> {
    let header = segment.header;
    // A header of registry version 2 differs at position zero, even for an empty fold.
    let expected = Header {
        registry_version: expected_registry(header),
        hash_algorithm: BLAKE3_256,
        profile: header.profile,
        canonical: Some(CANONICAL_FORM),
        lineage: None,
    };
    let header_difference = Some(Difference {
        check: HEADER,
        position: 0,
    });
    if *header != expected
        || segment.wire.items.first().map(|item| item.kind) != Some(ItemKind::Header)
    {
        return Ok(header_difference);
    }
    let Ok(mut writer) = SegmentWriter::new(expected) else {
        return Ok(header_difference);
    };
    let projection = fold_projection([(segment.ordinal, segment.wire)], segment.reader.registry)
        .map_err(|_error| {
            ResultError::Unsupported(
                "the canonical check of a segment whose own fold is not formed",
            )
        })?;
    let graph = Graph::new(&projection)?;
    blob_region(&mut writer, &projection, segment.frames)?;
    let unsupported = |_error| ResultError::Unsupported("a canonical segment the writer refuses");
    for (kind, content, payload) in graph.frames()? {
        writer
            .append(kind, &content, &payload)
            .map_err(unsupported)?;
    }
    let bindings = graph.bindings(&projection)?;
    for chunk in bindings.chunks(ROWS_PER_FRAME) {
        let content = wire::encode(&Value::Array(vec![uint(chunk.len())]));
        let mut payload = Vec::new();
        super::head(4, super::count(chunk.len())?, &mut payload);
        for body in chunk {
            payload.extend_from_slice(body);
        }
        writer
            .append(BINDINGS, &content, &payload)
            .map_err(unsupported)?;
    }
    writer.commit().map_err(unsupported)?;
    let labelled = matches!(segment.fold, Some(FoldOutcome::Labelled(_)));
    writer
        .append_index(IndexFold {
            lines: super::count(graph.lines.len())?,
            records: super::count(bindings.len() + projection.blobs().len())?,
            blank_nodes: graph.blank_nodes()?,
            content_digest: labelled.then_some([0; 32]),
        })
        .map_err(|_error| ResultError::Unsupported("an index the writer refuses"))?;
    let bytes = writer.into_bytes();
    let unreadable = |_error| ResultError::Unsupported("a written segment that does not decode");
    let mut offset = decode_header(&bytes, 0).map_err(unreadable)?.next_offset;
    let mut expected = Vec::new();
    while offset < bytes.len() {
        let frame = decode_written_frame(&bytes, offset, expected_registry(header))
            .map_err(|_error| ResultError::Unsupported("a written frame that does not decode"))?;
        offset = frame.next_offset;
        // The canonical dictionary holds no value stored by reference, so the value region is
        // empty and every written `pack` is one of the blob region.
        expected.push((
            frame.frame_type,
            frame.content.to_vec(),
            frame.stored_payload.to_vec(),
        ));
    }
    Comparison::new(segment)?.run(&expected, labelled)
}

/// Write the blob region of the own fold (P7 4.3 step 4): every present blob with the bytes that
/// the frames of the segment carry.
fn blob_region(
    writer: &mut SegmentWriter,
    projection: &RdfProjection,
    frames: &[WireFrame<'_>],
) -> Result<(), ResultError> {
    let blobs = OwnBlobs::read(frames)?;
    let media: Vec<Vec<String>> = projection
        .blobs()
        .values()
        .map(|blob| {
            blob.media_types
                .iter()
                .map(
                    |encoded| match ciborium::de::from_reader(encoded.as_slice()) {
                        Ok(Value::Text(text)) => Ok(text),
                        _ => Err(ResultError::Unsupported("a media type that is not text")),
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
            return Err(ResultError::Unsupported(
                "a blob of a hash algorithm the canonical check does not hold",
            ));
        }
        present.push(if blob.present {
            Some(blobs.bytes(digest).ok_or(ResultError::Unsupported(
                "a present blob whose bytes the segment does not rebuild",
            ))?)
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
        .append_attachment_regions(std::iter::empty(), region)
        .map_err(|_error| ResultError::Unsupported("a blob region the writer refuses"))
}

fn expected_registry(header: &Header<'_>) -> u64 {
    if header.registry_version >= 3 {
        3
    } else {
        1
    }
}

/// The units and recipes that the frames of the segment carry, by digest (P4 6).
struct OwnBlobs<'a> {
    units: HashMap<[u8; 32], &'a [u8]>,
    recipes: HashMap<[u8; 32], Vec<Reference>>,
}

impl<'a> OwnBlobs<'a> {
    fn read(frames: &'a [WireFrame<'_>]) -> Result<Self, ResultError> {
        let mut own = Self {
            units: HashMap::new(),
            recipes: HashMap::new(),
        };
        let refused = |_error| ResultError::Unsupported("a declaration that does not decode");
        for frame in frames {
            let (Ok(envelope), PayloadState::Verified(bytes)) =
                (&frame.envelope, &frame.payload.state)
            else {
                continue;
            };
            let members = match envelope.frame_type {
                CHUNK | BLOB | RECIPE => {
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
                    CHUNK | BLOB => {
                        own.units.insert(member.reference.digest, member.bytes);
                    }
                    RECIPE => {
                        own.recipes.insert(member.reference.digest, member.entries);
                    }
                    _ => {}
                }
            }
        }
        Ok(own)
    }

    /// The bytes of the blob `digest`: its one unit, or the units its recipe lists.
    fn bytes(&self, digest: &[u8; 32]) -> Option<Cow<'a, [u8]>> {
        if let Some(bytes) = self.units.get(digest) {
            return Some(Cow::Borrowed(bytes));
        }
        let entries = self.recipes.get(digest)?;
        let mut joined = Vec::new();
        for entry in entries {
            joined.extend_from_slice(self.units.get(&entry.digest)?);
        }
        Some(Cow::Owned(joined))
    }
}

/// One line of the own fold (P3 5.1) over term indices of the projection.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Line {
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
    fn parts(self, ids: &HashMap<usize, u64>) -> Result<(u64, Option<u64>, Vec<u64>), ResultError> {
        let id = |term: usize| {
            ids.get(&term).copied().ok_or(ResultError::Unsupported(
                "a line term without a canonical id",
            ))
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
enum WireTerm<'p> {
    Iri(&'p str),
    Literal {
        lexical: &'p str,
        datatype: Option<u64>,
        language: Option<&'p str>,
        direction: Option<Direction>,
    },
    Blank(&'p [u8]),
    Triple([u64; 3]),
}

impl WireTerm<'_> {
    fn kind(&self) -> u64 {
        match self {
            Self::Iri(_) => 1,
            Self::Literal { .. } => 2,
            Self::Blank(_) => 3,
            Self::Triple(_) => 4,
        }
    }

    fn weight(&self) -> u64 {
        8 + match self {
            Self::Iri(text) => text.len() as u64,
            Self::Literal { lexical, .. } => lexical.len() as u64,
            Self::Blank(label) => label.len() as u64,
            Self::Triple(_) => 0,
        }
    }
}

/// The canonical dictionary and rows of the own fold (P7 4.3 steps 2, 5 and 6).
struct Graph<'p> {
    ids: HashMap<usize, u64>,
    terms: Vec<WireTerm<'p>>,
    lines: BTreeSet<Line>,
}

impl<'p> Graph<'p> {
    fn new(projection: &'p RdfProjection) -> Result<Self, ResultError> {
        let all = projection.terms();
        let term = |index: usize| {
            all.get(index)
                .ok_or(ResultError::Unsupported("a term outside the projection"))
        };
        let lines = fold_lines(projection);
        let reachable = reachable(projection, &lines)?;
        let iri_text = |index: usize| match term(index)? {
            Term::Iri(text) => Ok(text.as_ref()),
            _ => Err(ResultError::Unsupported("a datatype that is not an IRI")),
        };
        let mut iris: BTreeSet<&'p str> = BTreeSet::new();
        for &index in &reachable {
            match term(index)? {
                Term::Iri(text) => {
                    iris.insert(text);
                }
                Term::Literal { datatype, .. } => {
                    iris.insert(iri_text(*datatype)?);
                }
                _ => {}
            }
        }
        let iri_ids: HashMap<&str, u64> = iris.iter().copied().zip(0..).collect();
        let mut terms: Vec<WireTerm<'p>> = iris.iter().copied().map(WireTerm::Iri).collect();
        let mut ids = HashMap::new();
        let mut scalars = Vec::new();
        let mut triples = Vec::new();
        for &index in &reachable {
            match term(index)? {
                Term::Iri(text) => {
                    ids.insert(index, iri_ids[text.as_ref()]);
                }
                Term::Literal { lexical, datatype } => {
                    let lexical: &'p str = lexical;
                    let text = iri_text(*datatype)?;
                    let key = (1, lexical.as_bytes(), 1, text.as_bytes());
                    let wire = WireTerm::Literal {
                        lexical,
                        datatype: Some(iri_ids[text]),
                        language: None,
                        direction: None,
                    };
                    scalars.push((key, index, wire));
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
                    let key = (1, lexical.as_bytes(), form, language.as_bytes());
                    let wire = WireTerm::Literal {
                        lexical,
                        datatype: None,
                        language: Some(language),
                        direction: *direction,
                    };
                    scalars.push((key, index, wire));
                }
                Term::Blank { label, .. } => {
                    let label: &'p [u8] = label;
                    scalars.push(((5, label, 0, &[][..]), index, WireTerm::Blank(label)));
                }
                Term::Triple(_) => triples.push(index),
            }
        }
        if scalars.iter().any(|(_, _, wire)| {
            matches!(wire, WireTerm::Literal { lexical, .. } if lexical.len() >= LITERAL_REF_BYTES)
        }) {
            return Err(ResultError::Unsupported(
                "a literal stored by reference in the canonical dictionary",
            ));
        }
        scalars.sort_by(|left, right| left.0.cmp(&right.0));
        for (_, index, wire) in scalars {
            ids.insert(index, super::count(terms.len())?);
            terms.push(wire);
        }
        place_triples(all, triples, &mut ids, &mut terms)?;
        Ok(Self { ids, terms, lines })
    }

    fn blank_nodes(&self) -> Result<u64, ResultError> {
        super::count(
            self.terms
                .iter()
                .filter(|term| matches!(term, WireTerm::Blank(_)))
                .count(),
        )
    }

    /// The `terms` frames and then the row frames, as frame type, `content` and payload.
    fn frames(&self) -> Result<Vec<Encoded>, ResultError> {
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

    /// The encoded entries of the canonical `bindings` frames, in ascending byte order (P3, "The
    /// canonical bindings frames"). Each binding line is `[1, [slot, referent]]` with the slot of
    /// its term `[1]`; the frame writes the slot `[1, id]`.
    fn bindings(&self, projection: &RdfProjection) -> Result<Vec<Vec<u8>>, ResultError> {
        let mut entries = BTreeSet::new();
        for (line, terms) in projection.record_lines() {
            let (Some([0x82, 0x01, 0x82, 0x81, 0x01]), [term]) = (line.get(..5), terms.as_slice())
            else {
                return Err(ResultError::Unsupported(
                    "a suppression entry or an unresolved binding term in the canonical check",
                ));
            };
            let id = self.ids.get(term).copied().ok_or(ResultError::Unsupported(
                "a bound term without a canonical id",
            ))?;
            let mut body = vec![0x82, 0x82, 0x01];
            super::head(0, id, &mut body);
            body.extend_from_slice(line.get(5..).unwrap_or_default());
            entries.insert(body);
        }
        Ok(entries.into_iter().collect())
    }
}

/// The terms of the canonical dictionary (P7 4.3 step 2): those that the lines and the record
/// lines of the own fold name, and every component of a triple among them.
fn reachable(
    projection: &RdfProjection,
    lines: &BTreeSet<Line>,
) -> Result<BTreeSet<usize>, ResultError> {
    let all = projection.terms();
    let term = |index: usize| {
        all.get(index)
            .ok_or(ResultError::Unsupported("a term outside the projection"))
    };
    let mut pending: Vec<usize> = lines.iter().flat_map(|line| line.terms()).collect();
    for (_, terms) in projection.record_lines() {
        pending.extend(terms);
    }
    let mut reachable = BTreeSet::new();
    while let Some(index) = pending.pop() {
        if reachable.insert(index) {
            if let Term::Triple((subject, predicate, object)) = term(index)? {
                pending.extend([*subject, *predicate, *object]);
            }
        }
    }
    if reachable
        .iter()
        .any(|index| projection.value_terms().contains(index))
    {
        return Err(ResultError::Unsupported(
            "a typed value or value reference in the canonical dictionary",
        ));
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
) -> Result<(), ResultError> {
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
                return Err(ResultError::Unsupported("a triple layer of another term"));
            };
            let id = |component: &usize| {
                ids.get(component).copied().ok_or(ResultError::Unsupported(
                    "a component without a canonical id",
                ))
            };
            placed.push(([id(subject)?, id(predicate)?, id(object)?], index));
        }
        placed.sort_unstable();
        for (components, index) in placed {
            ids.insert(index, super::count(terms.len())?);
            terms.push(WireTerm::Triple(components));
        }
    }
    Ok(())
}

/// The depth of a triple term: one more than the deepest of its components.
fn depth(
    terms: &[Term],
    index: usize,
    depths: &mut HashMap<usize, u64>,
) -> Result<u64, ResultError> {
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

fn uint(value: usize) -> Value {
    Value::from(value as u64)
}

fn int(value: i128) -> Result<Value, ResultError> {
    Integer::try_from(value)
        .map(Value::Integer)
        .map_err(|_error| ResultError::Unsupported("a row delta outside the CBOR integer range"))
}

/// A column as its first value and then the difference of each value from the one before it.
fn deltas(values: impl Iterator<Item = u64>) -> Result<Value, ResultError> {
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
fn rows_frame(rows: &[(u64, Option<u64>, Vec<u64>)]) -> Result<Encoded, ResultError> {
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
                        WireTerm::Blank(_) | WireTerm::Triple(_) => &[],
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
        if kind == 2 {
            let (mut forms, mut datatypes, mut indexes) = (Vec::new(), Vec::new(), Vec::new());
            for term in run {
                let WireTerm::Literal {
                    datatype,
                    language,
                    direction,
                    ..
                } = term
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
            block.extend([
                Value::Array(forms),
                Value::Array(datatypes),
                Value::Array(indexes),
            ]);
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

/// The `canonical_check` of a frame of the type `kind` that differs from its canonical frame.
fn check_of(kind: u64) -> u64 {
    match kind {
        VALUE_PACK | VALUE => VALUE_REGION,
        TERMS => TERMS_CHECK,
        2..=5 => ROWS_CHECK,
        BINDINGS => BINDINGS_CHECK,
        7 => SUPPRESSION_CHECK,
        CHUNK | BLOB | RECIPE | 12 | PACK => BLOB_REGION,
        COMMIT => COMMIT_CHECK,
        INDEX => INDEX_CHECK,
        _ => FRAME_SEQUENCE,
    }
}

/// The check of an item whose kind is not the one the canonical segment has there: a standalone
/// declaration has its region, any other kind is a matter of the frame sequence.
fn wrong_kind(kind: Option<u64>) -> u64 {
    match kind {
        Some(kind @ (CHUNK | BLOB | RECIPE | VALUE)) => check_of(kind),
        _ => FRAME_SEQUENCE,
    }
}

/// The item-by-item comparison of the stored segment with the canonical one.
struct Comparison<'s, 'a> {
    items: &'s [WireItem],
    frames: HashMap<usize, &'s WireFrame<'a>>,
    packs: HashMap<usize, u64>,
    position: usize,
    pending: u64,
}

impl<'s, 'a> Comparison<'s, 'a> {
    fn new(segment: &'s Segment<'_, 'a>) -> Result<Self, ResultError> {
        let items = segment.wire.items.as_slice();
        let frames: HashMap<usize, &WireFrame<'a>> = segment
            .frames
            .iter()
            .map(|frame| (frame.position, frame))
            .collect();
        // A pack of chunks takes the region of the next pack that holds a value, blob or recipe.
        let mut packs = HashMap::new();
        let mut region = PACK;
        for position in (1..items.len()).rev() {
            let Some(frame) = frames.get(&position) else {
                continue;
            };
            if frame.frame_type != Some(PACK) {
                continue;
            }
            if let (Ok(envelope), PayloadState::Verified(bytes)) =
                (&frame.envelope, &frame.payload.state)
            {
                let members = decode_pack(envelope.content, bytes).map_err(|_error| {
                    ResultError::Unsupported("a folded pack that does not decode")
                })?;
                if let Some(member) = members
                    .iter()
                    .find(|member| matches!(member.kind, VALUE | BLOB | RECIPE))
                {
                    region = if member.kind == VALUE {
                        VALUE_PACK
                    } else {
                        PACK
                    };
                }
            }
            packs.insert(position, region);
        }
        let pending = items
            .first()
            .map_or(0, |item| (item.end - item.offset) as u64);
        Ok(Self {
            items,
            frames,
            packs,
            position: 1,
            pending,
        })
    }

    fn kind(&self, position: usize) -> Option<u64> {
        self.packs.get(&position).copied().or_else(|| {
            self.frames
                .get(&position)
                .and_then(|frame| frame.frame_type)
        })
    }

    fn take(&mut self, kind: ItemKind, frame_kind: Option<u64>) -> Result<usize, Difference> {
        let position = self.position;
        let Some(item) = self.items.get(position) else {
            return Err(Difference {
                check: FRAME_SEQUENCE,
                position,
            });
        };
        let actual = self.kind(position);
        if item.kind != kind || actual != frame_kind {
            return Err(Difference {
                check: wrong_kind(actual),
                position,
            });
        }
        self.position += 1;
        Ok(position)
    }

    fn parity_due(&mut self, size: u64, closing: bool) -> u64 {
        let total = self.pending + size;
        let mut spans = total / SPAN_LENGTH;
        self.pending = total % SPAN_LENGTH;
        if closing && self.pending != 0 {
            spans += 1;
            self.pending = 0;
        }
        spans
    }

    fn frame(
        &mut self,
        (kind, content, payload): &Encoded,
        labelled: bool,
    ) -> Result<Result<(), Difference>, ResultError> {
        let position = match self.take(ItemKind::Frame, Some(*kind)) {
            Ok(position) => position,
            Err(difference) => return Ok(Err(difference)),
        };
        let frame = self
            .frames
            .get(&position)
            .ok_or(ResultError::Unsupported("a frame item without a frame"))?;
        let (Ok(envelope), PayloadState::Verified(decoded)) =
            (&frame.envelope, &frame.payload.state)
        else {
            return Err(ResultError::Unsupported(
                "the structure level of an unverified frame",
            ));
        };
        let matches = if *kind == INDEX {
            index_matches(decoded, payload, labelled)
        } else {
            decoded.as_ref() == payload.as_slice()
        };
        if envelope.content != content.as_slice() || !matches {
            return Ok(Err(Difference {
                check: check_of(*kind),
                position,
            }));
        }
        let item = &self.items[position];
        for _ in 0..self.parity_due((item.end - item.offset) as u64, *kind == INDEX) {
            if let Err(difference) = self.take(ItemKind::Frame, Some(PARITY)) {
                return Ok(Err(difference));
            }
        }
        Ok(Ok(()))
    }

    fn run(
        mut self,
        expected: &[Encoded],
        labelled: bool,
    ) -> Result<Option<Difference>, ResultError> {
        for frame in expected {
            if let Err(difference) = self.frame(frame, labelled)? {
                return Ok(Some(difference));
            }
        }
        for kind in [ItemKind::Offsets, ItemKind::Locator] {
            if let Err(difference) = self.take(kind, None) {
                return Ok(Some(difference));
            }
        }
        Ok((self.position < self.items.len()).then(|| Difference {
            check: wrong_kind(self.kind(self.position)),
            position: self.position,
        }))
    }
}

/// Whether a stored index payload equals the canonical one (P7 4.6): `type_runs`,
/// `graph_directory`, `range_root` and `pack_members` byte for byte, and for a labelled fold also
/// `statistics` and a present 32-byte `content_digest`, whose value the labelling level judges.
fn index_matches(actual: &[u8], expected: &[u8], labelled: bool) -> bool {
    let (Some(fields), Some(canonical)) = (index_fields(actual), index_fields(expected)) else {
        return false;
    };
    if labelled
        && (fields[2] != canonical[2]
            || fields[4].len() != 36
            || !fields[4].starts_with(&[0x82, 0x02, 0x58, 0x20]))
    {
        return false;
    }
    [0, 1, 3, 5]
        .into_iter()
        .all(|index| fields[index] == canonical[index])
}
