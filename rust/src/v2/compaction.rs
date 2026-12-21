// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Compaction: the canonical file of the fold of a whole read (P7 4.3 and 4.5).
//!
//! [`compact`] writes the one canonical segment that the construction of P7 4.3 gives for the
//! labelled fold of a file, with the stored bytes of the reference encoder of P7 4.4. It keeps
//! hidden content, writes the content of every inner frame that the read opened in clear frames,
//! and writes an empty `signatures` list on the commit.

use std::{collections::BTreeSet, error::Error, fmt};

use ciborium::value::Value;

use super::{
    canonical_form::{write_regions, BlankNames, FormError, Graph, ROWS_PER_FRAME},
    decode_header,
    fold::{fold_projection, FoldOutcome, FoldRefusal},
    frame::{decode_written_frame, FrameError},
    rdf::{ProjectionError, RdfProjection},
    reader::WireRead,
    reference_encoder::{ReferenceEncoder, NO_SIGNATURES},
    writer::{
        close_stored, AttachmentWriteError, IndexFold, IndexWriteError, SegmentFinishError,
        SegmentWriteError, SegmentWriter,
    },
    Header, HeaderError, HeaderWriteError, BLAKE3_256, CANONICAL_FORM, HEADER_CONTEXT,
};
use crate::wire::{self, uint};

/// The finding code of a labelling refused by its width (P2, `refusal_width`).
const REFUSAL_WIDTH: u64 = 32;
/// The finding code `labelling_refused` (P2, code 26) and its reasons (P2 table of reasons).
const LABELLING_REFUSED: u64 = 26;
const REFUSAL_SIZE: u64 = 85;
const REFUSAL_WEIGHT: u64 = 91;
const REFUSAL_TERM_NODE: u64 = 92;

/// The registry version of the header that a canonical file declares (P7 4.2).
const REGISTRY_VERSION: u64 = 3;
/// The frame types `bindings` and `suppress` (P1).
const BINDINGS: u64 = 6;
const SUPPRESS: u64 = 7;

/// The encoded entries of one kind of record frame, in ascending byte order without repeats.
type Entries = BTreeSet<Vec<u8>>;

/// The `content` and payload of a frame.
type FrameBytes = (Vec<u8>, Vec<u8>);

/// The outcome of compaction of a fold (P7 4.5): the canonical file, or a stop that writes none.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CompactionResult {
    /// The canonical file of the fold (outcome `written`, code 1).
    Written(Vec<u8>),
    /// A stop that writes no file (outcome `stopped`, code 2): the finding code, and the reason when
    /// the stop has one.
    Stopped {
        /// The finding code of the stop (P2 `finding_code`).
        code: u64,
        /// The reason of the stop (P2 `reason`), absent when the stop has none.
        reason: Option<u64>,
    },
}

impl CompactionResult {
    /// The encoding of the result (P7 4.5): `[1, file]` or `[2, code, option(reason)]`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let value = match self {
            Self::Written(file) => Value::Array(vec![uint(1), Value::Bytes(file.clone())]),
            Self::Stopped { code, reason } => {
                let reason = match reason {
                    Some(reason) => Value::Array(vec![uint(2), Value::Integer((*reason).into())]),
                    None => Value::Array(vec![uint(1)]),
                };
                Value::Array(vec![uint(2), Value::Integer((*code).into()), reason])
            }
        };
        wire::encode(&value)
    }
}

/// The finding code `missing_dependency` (P2, code 19) and its reason `chunk` (P2, code 24).
const MISSING_DEPENDENCY: u64 = 19;
const REASON_CHUNK: u64 = 24;
/// The finding code `exceeds_capacity` (P2, code 20).
const EXCEEDS_CAPACITY: u64 = 20;
/// The reason `total_rebuilt` (P2, code 89).
const REASON_TOTAL_REBUILT: u64 = 89;
/// The reason `total_formed` (P2, code 90).
const REASON_TOTAL_FORMED: u64 = 90;
/// The finding code `opaque_term` (P2, code 25).
const OPAQUE_TERM: u64 = 25;
/// The finding code `damaged_frame` (P2, code 13).
const DAMAGED_FRAME: u64 = 13;

/// Whether the fold holds a row, binding or entry that it cannot read (P3 "Held", P7 4.5 case 2):
/// a row that names an unreadable term, or a record entry with the finding `opaque_term`.
fn held_entries(projection: &RdfProjection) -> bool {
    projection.holds_rows()
        || projection
            .record_findings()
            .frames
            .values()
            .any(|findings| findings.iter().any(|(code, _)| *code == OPAQUE_TERM))
}

/// The reason code of a labelling refusal (P2 table of reasons).
fn refusal_reason(refusal: FoldRefusal) -> u64 {
    match refusal {
        FoldRefusal::Width => REFUSAL_WIDTH,
        FoldRefusal::Size => REFUSAL_SIZE,
        FoldRefusal::Weight => REFUSAL_WEIGHT,
        FoldRefusal::TermNode => REFUSAL_TERM_NODE,
    }
}

/// A fold that compaction does not write as a canonical file.
#[derive(Debug)]
pub enum CompactionError {
    /// The read formed no labelled fold of the file: it was not a whole read with the labelling
    /// phase of [`read_wire_with_inputs`](super::reader::read_wire_with_inputs).
    NoFold,
    /// The fold of the file could not be formed.
    NotFormed(ProjectionError),
    /// A present blob that no declaration has every unit of. [`compact`] reports it as the stop
    /// `missing_dependency`; this variant carries the same condition for a caller of the conversion.
    MissingDependency,
    /// A present blob that every declaration with all its units fails to rebuild, for the reason
    /// given. [`compact`] reports it as the stop `damaged_frame`; this variant carries the same
    /// condition for a caller of the conversion.
    DamagedBlob(u64),
    /// The fold holds a term, a record or a hash algorithm that the construction does not write.
    Unsupported(&'static str),
    /// A count does not fit in 64 bits.
    OutOfRange,
    /// The writer refused an item of the segment.
    Write(SegmentWriteError),
    /// The writer refused a value or blob region.
    Region(AttachmentWriteError),
    /// The writer could not form the index.
    Index(IndexWriteError),
    /// The header cannot be written.
    Header(HeaderWriteError),
    /// The written segment does not decode.
    Written(HeaderError),
    /// A written frame does not decode.
    WrittenFrame(FrameError),
    /// The reference encoder of P7 4.4 is not held by this build, or refused a payload.
    Encoder(&'static str),
    /// The stored segment could not be closed with parity, the `offsets` item and the locator.
    Finish(SegmentFinishError),
}

impl fmt::Display for CompactionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoFold => formatter.write_str("the read formed no labelled fold of the file"),
            Self::NotFormed(error) => write!(formatter, "the fold was not formed: {error}"),
            Self::DamagedBlob(reason) => {
                write!(
                    formatter,
                    "a present blob of the fold does not rebuild (reason {reason})"
                )
            }
            Self::MissingDependency => {
                formatter.write_str("a present blob of the fold has no declaration with every unit")
            }
            Self::Unsupported(message) | Self::Encoder(message) => formatter.write_str(message),
            Self::OutOfRange => formatter.write_str("a count does not fit in 64 bits"),
            Self::Write(error) => error.fmt(formatter),
            Self::Region(error) => error.fmt(formatter),
            Self::Index(error) => error.fmt(formatter),
            Self::Header(error) => error.fmt(formatter),
            Self::Written(error) => error.fmt(formatter),
            Self::WrittenFrame(error) => error.fmt(formatter),
            Self::Finish(error) => error.fmt(formatter),
        }
    }
}

impl Error for CompactionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Write(error) => Some(error),
            Self::Region(error) => Some(error),
            Self::Index(error) => Some(error),
            Self::Header(error) => Some(error),
            Self::Written(error) => Some(error),
            Self::WrittenFrame(error) => Some(error),
            Self::Finish(error) => Some(error),
            Self::NotFormed(error) => Some(error),
            Self::NoFold
            | Self::DamagedBlob(_)
            | Self::MissingDependency
            | Self::Unsupported(_)
            | Self::Encoder(_)
            | Self::OutOfRange => None,
        }
    }
}

impl From<FormError> for CompactionError {
    fn from(error: FormError) -> Self {
        match error {
            FormError::Unsupported(message) => Self::Unsupported(message),
            FormError::OutOfRange(_) => Self::OutOfRange,
            FormError::Damaged(reason) => Self::DamagedBlob(reason),
            FormError::MissingDependency => Self::MissingDependency,
            FormError::ExceedsRebuilt => Self::Unsupported(
                "a present blob whose declarations the total rebuilt length refused",
            ),
            FormError::Attachments(error) => Self::Region(error),
        }
    }
}

/// The outcome of a blob region that the writer cannot write: the stop of P7 4.5 that the error
/// names, or the error itself when the construction does not decide it.
fn region_stop(error: FormError) -> Result<CompactionResult, CompactionError> {
    let (code, reason) = match error {
        FormError::MissingDependency => (MISSING_DEPENDENCY, REASON_CHUNK),
        FormError::ExceedsRebuilt => (EXCEEDS_CAPACITY, REASON_TOTAL_REBUILT),
        FormError::Damaged(reason) => (DAMAGED_FRAME, reason),
        other => return Err(other.into()),
    };
    Ok(CompactionResult::Stopped {
        code,
        reason: Some(reason),
    })
}

fn count(value: usize) -> Result<u64, CompactionError> {
    u64::try_from(value).map_err(|_error| CompactionError::OutOfRange)
}

/// Write the canonical file of the fold of `read`, declaring `profile` in its header (P7 4.5).
///
/// `read` is the whole read of the file made with the labelling phase, by
/// [`read_wire_with_inputs`](super::reader::read_wire_with_inputs): its labelled set of the file is
/// the fold that is written, and its opened inner frames contribute their content. The result is
/// the items of P7 4.3 concatenated: the head claim is a function of the fold and `profile` alone,
/// and the stored bytes are those of the reference encoder of P7 4.4. The commit carries an empty
/// `signatures` list.
///
/// The caller holds the coverage of the read (`left_out` and the end of the file). A file read
/// without covering the content of its source holds no more than the fold as read, and the result
/// does not say so.
///
/// # Errors
///
/// [`CompactionError::NoFold`] when `read` formed no labelled fold of the file,
/// [`CompactionError::NotFormed`] when the fold was not formed, [`CompactionError::DamagedBlob`]
/// when a present blob does not rebuild from the units of any of its declarations,
/// [`CompactionError::Encoder`] when this build does not hold the reference encoder, and the other
/// variants when a frame of the construction cannot be written.
///
/// A labelling refused by the reader's limits is not an error: it is the stop `labelling_refused`
/// of P7 4.5, returned as [`CompactionResult::Stopped`].
///
/// # Panics
///
/// Does not panic.
pub fn compact(
    read: &WireRead<'_>,
    profile: Option<u64>,
) -> Result<CompactionResult, CompactionError> {
    let readable: Vec<_> = read
        .segments
        .iter()
        .enumerate()
        .filter(|(_, segment)| segment.opener.state().1.is_some())
        .collect();
    let projection = fold_projection(
        readable.iter().copied(),
        read.reader_registry,
        read.formed_bytes_per_read,
    )
    .map_err(CompactionError::NotFormed)?;
    if projection.refused_for_formed_length() {
        return Ok(CompactionResult::Stopped {
            code: EXCEEDS_CAPACITY,
            reason: Some(REASON_TOTAL_FORMED),
        });
    }
    if held_entries(&projection) {
        return Ok(CompactionResult::Stopped {
            code: OPAQUE_TERM,
            reason: None,
        });
    }
    let labelling = match read.file_fold.as_ref() {
        Some(FoldOutcome::Labelled(labelling)) => labelling,
        Some(FoldOutcome::Refused(refusal)) => {
            return Ok(CompactionResult::Stopped {
                code: LABELLING_REFUSED,
                reason: Some(refusal_reason(*refusal)),
            })
        }
        Some(FoldOutcome::NotFormed(error)) => return Err(CompactionError::NotFormed(*error)),
        None => return Err(CompactionError::NoFold),
    };
    let graph = Graph::new(&projection, BlankNames::Positions(&labelling.nodes))?;
    let header = Header {
        registry_version: REGISTRY_VERSION,
        hash_algorithm: BLAKE3_256,
        profile,
        canonical: Some(CANONICAL_FORM),
        lineage: None,
    };
    let mut writer = SegmentWriter::new(header).map_err(CompactionError::Header)?;
    match write_regions(
        &mut writer,
        &projection,
        readable
            .iter()
            .flat_map(|(_, segment)| segment.frames.iter()),
        graph.values.values().map(Vec::as_slice),
        read.rebuilt_bytes_per_read,
    ) {
        Ok(()) => {}
        Err(error) => return region_stop(error),
    }
    for (kind, content, payload) in graph.frames()? {
        writer
            .append(kind, &content, &payload)
            .map_err(CompactionError::Write)?;
    }
    let (bindings, suppression) = record_entries(&projection, &graph)?;
    for (kind, entries) in [(BINDINGS, &bindings), (SUPPRESS, &suppression)] {
        for (content, payload) in record_frames(entries)? {
            writer
                .append(kind, &content, &payload)
                .map_err(CompactionError::Write)?;
        }
    }
    writer.commit().map_err(CompactionError::Write)?;
    // A record is a binding, a suppression entry, a blob of the blob set or a pair of VALUES (P5).
    let records = bindings.len()
        + suppression.len()
        + projection.blobs().len()
        + projection.value_terms().len();
    writer
        .append_index(IndexFold {
            lines: count(graph.lines.len())?,
            records: count(records)?,
            blank_nodes: graph.blank_nodes()?,
            content_digest: Some(labelling.digest),
        })
        .map_err(CompactionError::Index)?;
    store(&writer).map(CompactionResult::Written)
}

/// The encoded entries of the `bindings` frames and of the `suppress` frames, each in ascending
/// byte order without repeats (P3 11.3 and 11.4).
fn record_entries(
    projection: &RdfProjection,
    graph: &Graph<'_>,
) -> Result<(Entries, Entries), CompactionError> {
    let malformed = CompactionError::Unsupported("a record line of an unknown shape");
    let mut bindings = BTreeSet::new();
    let mut suppression = BTreeSet::new();
    for (payload, terms) in projection.record_lines() {
        let record: Value = ciborium::de::from_reader(payload.as_slice())
            .map_err(|_error| CompactionError::Unsupported("a record line that does not decode"))?;
        let Value::Array(fields) = record else {
            return Err(malformed);
        };
        let [Value::Integer(kind), Value::Array(body)] = fields.as_slice() else {
            return Err(malformed);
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
            _ => return Err(malformed),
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
    fn leaf(&mut self, slot: &Value) -> Result<Value, CompactionError> {
        let shape = CompactionError::Unsupported("a record slot of an unknown shape");
        let Value::Array(parts) = slot else {
            return Err(shape);
        };
        match parts.as_slice() {
            [Value::Integer(tag)] if u64::try_from(*tag) == Ok(1) => {
                let term = self.terms.next().ok_or(CompactionError::Unsupported(
                    "a record with fewer terms than slots",
                ))?;
                let id = self
                    .graph
                    .ids
                    .get(term)
                    .ok_or(CompactionError::Unsupported(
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
    fn option(&mut self, slot: &Value) -> Result<Value, CompactionError> {
        match slot {
            Value::Array(parts) => match parts.as_slice() {
                [Value::Integer(tag)] if u64::try_from(*tag) == Ok(1) => Ok(slot.clone()),
                [Value::Integer(tag), inner] if u64::try_from(*tag) == Ok(2) => {
                    Ok(Value::Array(vec![Value::from(2), self.leaf(inner)?]))
                }
                _ => Err(CompactionError::Unsupported(
                    "an optional record slot of an unknown shape",
                )),
            },
            _ => Err(CompactionError::Unsupported(
                "an optional record slot of an unknown shape",
            )),
        }
    }
}

/// The entry `[leaf, referent]` of a binding record `[slot, referent]` (P3 7.1).
fn binding_entry(
    body: &[Value],
    leaves: &mut Leaves<'_, '_, '_>,
) -> Result<Value, CompactionError> {
    let [slot, referent] = body else {
        return Err(CompactionError::Unsupported(
            "a binding record of an unknown shape",
        ));
    };
    Ok(Value::Array(vec![leaves.leaf(slot)?, referent.clone()]))
}

/// The wire entry of a suppression record `[kind, fields...]` (P3 9.1).
fn suppression_entry(
    body: &[Value],
    leaves: &mut Leaves<'_, '_, '_>,
) -> Result<Value, CompactionError> {
    let shape = || CompactionError::Unsupported("a suppression record of an unknown shape");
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
fn record_frames(entries: &Entries) -> Result<Vec<FrameBytes>, CompactionError> {
    let ordered: Vec<&Vec<u8>> = entries.iter().collect();
    ordered
        .chunks(ROWS_PER_FRAME)
        .map(|chunk| {
            let content = wire::encode(&Value::Array(vec![uint(chunk.len())]));
            let mut payload = Vec::new();
            crate::v2::read_result::head(4, count(chunk.len())?, &mut payload);
            for entry in chunk {
                payload.extend_from_slice(entry);
            }
            Ok((content, payload))
        })
        .collect()
}

/// Store the written frames by the storage choice of P7 4.2 with the reference encoder, then place
/// the parity frames, the `offsets` item and the locator over the stored bytes (P7 4.3 steps 13
/// to 15).
fn store(writer: &SegmentWriter) -> Result<Vec<u8>, CompactionError> {
    let plain = writer.as_bytes();
    let header_len = decode_header(plain, 0)
        .map_err(CompactionError::Written)?
        .next_offset;
    let opener = blake3::derive_key(HEADER_CONTEXT, &plain[..header_len]);
    let mut encoder = ReferenceEncoder::new().map_err(|error| CompactionError::Encoder(error.0))?;
    let mut stored = plain[..header_len].to_vec();
    let mut offset = header_len;
    while offset < plain.len() {
        let frame = decode_written_frame(plain, offset, REGISTRY_VERSION)
            .map_err(CompactionError::WrittenFrame)?;
        encoder
            .append_frame(&frame, frame.stored_payload, &NO_SIGNATURES, &mut stored)
            .map_err(|error| CompactionError::Encoder(error.0))?;
        offset = frame.next_offset;
    }
    close_stored(
        &stored,
        header_len,
        REGISTRY_VERSION,
        &opener,
        writer.head(),
    )
    .map_err(CompactionError::Finish)
}
