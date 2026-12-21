// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The graph lines of `M(SF)` (P9 5.4 and 5.5) as the typed lines of the labelling (L1 3.2).
//!
//! The terms of the source map by 5.2, and each row maps by 5.4. The lines of the fold are united
//! as sets, except that equal `annotation` lines add their counts (P3 5, item 1), so this module
//! keeps one annotation line for each distinct (reifier, predicate, object, graph) and sums its
//! count. The other constructs of 5.1 are not mapped here.

use std::collections::{BTreeMap, BTreeSet};

use crate::v2::rdf::Direction;

use crate::v2::attachments::unit_digest;

use super::{
    blobs::{Digest, ExternalBlob, HeldBlob},
    legacy::{encode_value, FloatForm, Value},
    rdf::{Row, Term, TermNote, TermPool, RDF},
    suppress::Entry,
    values::Builder,
    ConvertError,
};
use crate::v2::labelling::{Line, TermId, TermPool as LabelPool};

/// The content of one source frame outside its image (P9 5.6a): the values of its `pub`, `to`,
/// extension and payload extension keys, under the vocabulary local names.
pub(crate) struct FrameFacts {
    /// The ordinal of the segment that holds the frame.
    pub(crate) segment: usize,
    /// The zero-based position of the frame among the frames of its segment.
    pub(crate) ordinal: usize,
    /// The text of the frame's `"t"`.
    pub(crate) frame_type: String,
    /// The vocabulary local name and the value of each part that the frame holds.
    pub(crate) values: Vec<(&'static str, Value)>,
    /// The term maps of the frame that hold keys the fold ignores.
    pub(crate) notes: Vec<TermNote>,
}

/// The header facts of one segment of the source, which the vocabulary states (P9 5.1 and 5.6).
pub(crate) struct SegmentFacts {
    /// The ordinal of the segment (P3 3.1).
    pub(crate) ordinal: usize,
    /// The text of `"prof"`, `"generic"` when the key is absent.
    pub(crate) profile: String,
    /// The text of `"layout"`, when the key is present.
    pub(crate) layout: Option<String>,
    /// The value of `"meta"`, when the key is present.
    pub(crate) meta: Option<Value>,
    /// The header keys that the first generation does not define, when there are some.
    pub(crate) header_extension: Option<Value>,
    /// The extension keys of the codec entries of the catalogue, when there are some.
    pub(crate) catalog_extension: Option<Value>,
    /// The shallow union of the maps of the segment's `meta` frames and `snapshot` frames, when it
    /// is not empty (P9 5.6 and 5.1, `meta` frame).
    pub(crate) segment_meta: Option<Value>,
}

/// The `record_kind` of a suppression entry (P3 6.2).
const SUPPRESSION: i128 = 2;
/// The `suppression_kind` of a `term` entry, a `quad` entry and a `reifier` entry (P3 6.2).
const SUPPRESS_TERM: i128 = 1;
const SUPPRESS_QUAD: i128 = 2;
const SUPPRESS_REIFIER: i128 = 3;
/// The `record_kind` of a nested term (P3 6.2).
const NESTED_TERM: i128 = 5;
/// The derivation context of the digest of a nested term (P3 6.2a).
const NESTED_CONTEXT: &str = "gts2 nested term";
/// The `record_kind` of a blob declaration (P3 6.2).
const BLOB_DECLARATION: i128 = 3;
/// The `blob_presence` `present` (P2).
const PRESENT: i128 = 1;
/// The `hash_algorithm` `blake3_256` (P2).
const BLAKE3_256: i128 = 1;

const LANG_STRING: &str = "langString";
const DIR_LANG_STRING: &str = "dirLangString";

/// The labelling terms and lines of the graph rows of the source fold.
///
/// # Errors
///
/// Returns [`ConvertError::Invariant`] when a row names a term that its source pool does not hold
/// or a triple term whose components the labelling pool refuses. Both are states that the earlier
/// judgement of the rows rules out.
pub(crate) fn lines(
    source: &TermPool,
    rows: &[Row],
    segments: &[SegmentFacts],
    blobs: &[HeldBlob],
    suppressions: &[Entry],
    external_blobs: &[ExternalBlob],
    frames: &[FrameFacts],
) -> Result<(LabelPool, Vec<Line>), ConvertError> {
    let mut builder = Builder::new();
    let mut memo = Memo::new(source.len());
    let mut quads = BTreeSet::new();
    let mut reifiers = BTreeSet::new();
    let mut annotations: BTreeMap<(usize, usize, usize, Option<usize>), u64> = BTreeMap::new();
    for row in rows {
        match *row {
            Row::Quad(subject, predicate, object, graph) => {
                quads.insert((subject, predicate, object, graph));
            }
            Row::Reifier(reifier, triple, graph) => {
                reifiers.insert((reifier, triple, graph));
            }
            Row::Annotation(count, reifier, predicate, object, graph) => {
                *annotations
                    .entry((reifier, predicate, object, graph))
                    .or_insert(0) += count;
            }
        }
    }
    for (subject, predicate, object, graph) in quads {
        builder.lines.push(Line::Quad {
            subject: label(source, &mut builder.pool, &mut memo, subject)?,
            predicate: label(source, &mut builder.pool, &mut memo, predicate)?,
            object: label(source, &mut builder.pool, &mut memo, object)?,
            graph: graph_term(source, &mut builder.pool, &mut memo, graph)?,
        });
    }
    for (reifier, triple, graph) in reifiers {
        builder.lines.push(Line::ReifierBinding {
            reifier: label(source, &mut builder.pool, &mut memo, reifier)?,
            triple: label(source, &mut builder.pool, &mut memo, triple)?,
            graph: graph_term(source, &mut builder.pool, &mut memo, graph)?,
        });
    }
    for ((reifier, predicate, object, graph), count) in annotations {
        builder.lines.push(Line::Annotation {
            count,
            reifier: label(source, &mut builder.pool, &mut memo, reifier)?,
            predicate: label(source, &mut builder.pool, &mut memo, predicate)?,
            object: label(source, &mut builder.pool, &mut memo, object)?,
            graph: graph_term(source, &mut builder.pool, &mut memo, graph)?,
        });
    }
    let mut declarations = BTreeSet::new();
    for blob in blobs {
        declarations.insert(blob_declaration_payload(blob)?);
    }
    for payload in declarations {
        builder.lines.push(Line::Record {
            payload,
            terms: Vec::new(),
        });
    }
    let entries: BTreeSet<Entry> = suppressions.iter().copied().collect();
    for entry in entries {
        let (payload, terms) = suppression_record(source, &mut builder, &mut memo, entry)?;
        builder.lines.push(Line::Record { payload, terms });
    }
    for blob in external_blobs {
        external_statements(&mut builder, blob)?;
    }
    for frame in frames {
        frame_statements(source, &mut builder, &mut memo, frame)?;
    }
    let dataset = builder.dataset();
    builder.type_statement(dataset, "Dataset");
    for facts in segments {
        segment_statements(&mut builder, dataset, facts)?;
    }
    let nested = encode_value(
        &Value::Array(vec![
            Value::Int(NESTED_TERM),
            Value::Array(vec![Value::Array(vec![Value::Int(1)]); 4]),
        ]),
        FloatForm::Key,
    );
    for terms in memo.records {
        builder.lines.push(Line::Record {
            payload: nested.clone(),
            terms,
        });
    }
    let values = builder.value_records();
    builder.lines.extend(values);
    Ok((builder.pool, builder.lines))
}

/// The payload and the term list of the `suppression` record of an entry (P3 6.2 item 2, P9 5.8):
/// the payload is the deterministic encoding of `[2, body]`, and the term list holds the labelled
/// terms of the term slots in the depth-first order of the body.
///
/// # Errors
///
/// Returns [`ConvertError::Invariant`] when a term of the entry is outside the source pool.
fn suppression_record(
    source: &TermPool,
    builder: &mut Builder,
    memo: &mut Memo,
    entry: Entry,
) -> Result<(Vec<u8>, Vec<TermId>), ConvertError> {
    let slot = || Value::Array(vec![Value::Int(1)]);
    let (body, terms) = match entry {
        Entry::Term(term) => (
            vec![Value::Int(SUPPRESS_TERM), slot()],
            vec![label(source, &mut builder.pool, memo, term)?],
        ),
        Entry::Reifier(term) => (
            vec![Value::Int(SUPPRESS_REIFIER), slot()],
            vec![label(source, &mut builder.pool, memo, term)?],
        ),
        Entry::Quad(subject, predicate, object, graph) => {
            let mut terms = Vec::with_capacity(4);
            for term in [subject, predicate, object] {
                terms.push(label(source, &mut builder.pool, memo, term)?);
            }
            let option = match graph {
                None => Value::Array(vec![Value::Int(1)]),
                Some(graph) => {
                    terms.push(label(source, &mut builder.pool, memo, graph)?);
                    Value::Array(vec![Value::Int(2), slot()])
                }
            };
            (
                vec![Value::Int(SUPPRESS_QUAD), slot(), slot(), slot(), option],
                terms,
            )
        }
    };
    let payload = encode_value(
        &Value::Array(vec![Value::Int(SUPPRESSION), Value::Array(body)]),
        FloatForm::Key,
    );
    Ok((payload, terms))
}

/// The payload of the `blob_declaration` record of a held blob (P3 6.2, P4 5): the deterministic
/// encoding of `[3, [1, [1, H_ctx(unit, bytes)], length, media_types]]`, with `present` as the
/// presence, `blake3_256` as the algorithm, and no term.
///
/// # Errors
///
/// Returns [`ConvertError::Invariant`] when the length does not fit in 64 bits.
fn blob_declaration_payload(blob: &HeldBlob) -> Result<Vec<u8>, ConvertError> {
    let length = u64::try_from(blob.bytes.len())
        .map_err(|_cause| ConvertError::Invariant("a blob length exceeds 64 bits"))?;
    let name = Value::Array(vec![
        Value::Int(BLAKE3_256),
        Value::Bytes(unit_digest(&blob.bytes).to_vec()),
    ]);
    let media_types = blob
        .media_type
        .iter()
        .map(|text| Value::Text(text.clone()))
        .collect();
    let body = Value::Array(vec![
        Value::Int(PRESENT),
        name,
        Value::Int(i128::from(length)),
        Value::Array(media_types),
    ]);
    Ok(encode_value(
        &Value::Array(vec![Value::Int(BLOB_DECLARATION), body]),
        FloatForm::Key,
    ))
}

/// The content of a source frame outside its image: a node `F` of type `gtsc:Frame` in the segment,
/// with its ordinal, its type text and the values of its `pub`, `to`, extension and payload
/// extension keys (P9 5.6a). The node names no frame of the result.
///
/// # Errors
///
/// Returns [`ConvertError::Invariant`] when the frame ordinal does not fit in 64 bits.
fn frame_statements(
    source: &TermPool,
    builder: &mut Builder,
    memo: &mut Memo,
    frame: &FrameFacts,
) -> Result<(), ConvertError> {
    let ordinal = u64::try_from(frame.ordinal)
        .map_err(|_cause| ConvertError::Invariant("a frame ordinal exceeds 64 bits"))?;
    let segment = u64::try_from(frame.segment)
        .map_err(|_cause| ConvertError::Invariant("a segment ordinal exceeds 64 bits"))?;
    let mut name = b"S".to_vec();
    name.extend_from_slice(&segment.to_be_bytes());
    let segment = builder.named(&name);
    let node = builder.fresh_blank();
    builder.type_statement(node, "Frame");
    builder.vocab_statement(node, "inSegment", segment);
    let number = builder.integer(ordinal);
    builder.vocab_statement(node, "frameOrdinal", number);
    let frame_type = builder.text_literal(&frame.frame_type);
    builder.vocab_statement(node, "frameType", frame_type);
    for (local, value) in &frame.values {
        let term = builder.value(value)?;
        builder.vocab_statement(node, local, term);
    }
    for note in &frame.notes {
        let index = u64::try_from(note.index)
            .map_err(|_cause| ConvertError::Invariant("a term index exceeds 64 bits"))?;
        let entry = builder.fresh_blank();
        builder.vocab_statement(node, "termNote", entry);
        builder.type_statement(entry, "TermNote");
        let number = builder.integer(index);
        builder.vocab_statement(entry, "termIndex", number);
        let term = label(source, &mut builder.pool, memo, note.term)?;
        builder.vocab_statement(entry, "termValue", term);
        let keys = builder.value(&note.keys)?;
        builder.vocab_statement(entry, "termKeys", keys);
    }
    Ok(())
}

/// The statements of an external blob: a node `X` of type `gtsc:ExternalBlob` with its digest, its
/// media type, its representation and the other keys of its `"pub"` (P9 5.7 item 4). It has no
/// blob-set record and no binding.
///
/// # Errors
///
/// Returns [`ConvertError::Invariant`] when the value of the `"pub"` keys is not encodable.
fn external_statements(builder: &mut Builder, blob: &ExternalBlob) -> Result<(), ConvertError> {
    let node = builder.fresh_blank();
    builder.type_statement(node, "ExternalBlob");
    match &blob.digest {
        Digest::Bytes(bytes) => {
            let digest = builder.octets(bytes);
            builder.vocab_statement(node, "digest", digest);
        }
        Digest::Text(text) => {
            let text = builder.text_literal(text);
            builder.vocab_statement(node, "digestText", text);
        }
    }
    if let Some(media_type) = &blob.media_type {
        let media_type = builder.text_literal(media_type);
        builder.vocab_statement(node, "mediaType", media_type);
    }
    if let Some(representation) = &blob.representation {
        let representation = builder.text_literal(representation);
        builder.vocab_statement(node, "representation", representation);
    }
    if !blob.pub_rest.is_empty() {
        let entries: Vec<(Value, Value)> = blob.pub_rest.values().cloned().collect();
        let pub_map = builder.value(&Value::Map(entries))?;
        builder.vocab_statement(node, "pub", pub_map);
    }
    Ok(())
}

/// The statements of one segment: its node `S`, its ordinal, profile, layout and header values
/// (P9 5.1 and 5.6).
///
/// # Errors
///
/// Returns [`ConvertError::Invariant`] when the ordinal does not fit in 64 bits, which the file's
/// segment count rules out.
fn segment_statements(
    builder: &mut Builder,
    dataset: TermId,
    facts: &SegmentFacts,
) -> Result<(), ConvertError> {
    let ordinal = u64::try_from(facts.ordinal)
        .map_err(|_cause| ConvertError::Invariant("a segment ordinal exceeds 64 bits"))?;
    let mut label = b"S".to_vec();
    label.extend_from_slice(&ordinal.to_be_bytes());
    let node = builder.named(&label);
    builder.vocab_statement(dataset, "segment", node);
    builder.type_statement(node, "Segment");
    let number = builder.integer(ordinal);
    builder.vocab_statement(node, "ordinal", number);
    let profile = builder.typed_literal(&facts.profile, "string");
    builder.vocab_statement(node, "profile", profile);
    if let Some(layout) = &facts.layout {
        let layout = builder.typed_literal(layout, "string");
        builder.vocab_statement(node, "layout", layout);
    }
    if let Some(meta) = &facts.meta {
        let meta = builder.value(meta)?;
        builder.vocab_statement(node, "headerMeta", meta);
    }
    if let Some(extension) = &facts.header_extension {
        let extension = builder.value(extension)?;
        builder.vocab_statement(node, "headerExtension", extension);
    }
    if let Some(meta) = &facts.segment_meta {
        let meta = builder.value(meta)?;
        builder.vocab_statement(node, "segmentMeta", meta);
    }
    if let Some(extension) = &facts.catalog_extension {
        let extension = builder.value(extension)?;
        builder.vocab_statement(node, "catalogExtension", extension);
    }
    Ok(())
}

fn graph_term(
    source: &TermPool,
    pool: &mut LabelPool,
    memo: &mut Memo,
    graph: Option<usize>,
) -> Result<Option<TermId>, ConvertError> {
    graph.map(|id| label(source, pool, memo, id)).transpose()
}

/// The labelling term of the source term `root`, with the terms it names, each made once.
///
/// The components of a triple term have smaller ids (5.2 item 3), so the walk is finite. It is
/// iterative, so a deep chain of triple terms cannot exhaust the stack.
fn label(
    source: &TermPool,
    pool: &mut LabelPool,
    memo: &mut Memo,
    root: usize,
) -> Result<TermId, ConvertError> {
    let mut stack = vec![(root, false)];
    while let Some((id, ready)) = stack.pop() {
        if memo.ids[id].is_some() {
            continue;
        }
        match source.term(id) {
            Term::Triple(subject, predicate, object) => {
                if ready {
                    let mut lowered = [None; 3];
                    for (slot, part) in [*subject, *predicate, *object].into_iter().enumerate() {
                        lowered[slot] = if matches!(source.term(part), Term::Triple(..)) {
                            Some(nest(source, pool, memo, part)?)
                        } else {
                            memo.ids[part]
                        };
                    }
                    let [Some(subject), Some(predicate), Some(object)] = lowered else {
                        return Err(ConvertError::Invariant(
                            "a triple term was labelled before its components",
                        ));
                    };
                    memo.parts[id] = Some([subject, predicate, object]);
                    memo.ids[id] = Some(pool.triple(subject, predicate, object).ok_or(
                        ConvertError::Invariant("a triple term names a term outside the pool"),
                    )?);
                } else {
                    stack.push((id, true));
                    for part in [*subject, *predicate, *object] {
                        if memo.ids[part].is_none() {
                            stack.push((part, false));
                        }
                    }
                }
            }
            leaf => memo.ids[id] = Some(leaf_term(pool, leaf)?),
        }
    }
    memo.ids[root].ok_or(ConvertError::Invariant("a source term was not labelled"))
}

/// The labelling of the source terms made so far, with the nested terms they hold (P3 6.2a).
pub(crate) struct Memo {
    /// The labelling term of each source term, in the form that stands in a slot.
    ids: Vec<Option<TermId>>,
    /// The lowered components of each labelled triple term.
    parts: Vec<Option<[TermId; 3]>>,
    /// The term node of each nested term with its source identifier.
    nodes: Vec<Option<(TermId, Vec<u8>)>>,
    /// The digests of the nested terms made, which no two distinct nested terms share.
    digests: BTreeSet<[u8; 32]>,
    /// The term lists of the nested-term records: the node, then the lowered components.
    records: BTreeSet<Vec<TermId>>,
}

impl Memo {
    fn new(length: usize) -> Self {
        Self {
            ids: vec![None; length],
            parts: vec![None; length],
            nodes: vec![None; length],
            digests: BTreeSet::new(),
            records: BTreeSet::new(),
        }
    }
}

/// The term node of the nested term `id`, made once, with its record (P3 6.2a). Its components
/// were labelled, and its triple components made nested terms, when it was labelled.
///
/// # Errors
///
/// Returns [`ConvertError::Invariant`] when the term is not a labelled triple term, or when two
/// distinct nested terms have one digest.
fn nest(
    source: &TermPool,
    pool: &mut LabelPool,
    memo: &mut Memo,
    id: usize,
) -> Result<TermId, ConvertError> {
    if let Some((node, _)) = &memo.nodes[id] {
        return Ok(*node);
    }
    let (Term::Triple(subject, predicate, object), Some(parts)) = (source.term(id), memo.parts[id])
    else {
        return Err(ConvertError::Invariant(
            "a nested term was not labelled before its holder",
        ));
    };
    let mut sources = Vec::with_capacity(3);
    for part in [*subject, *predicate, *object] {
        sources.push(Value::Bytes(component_source(source, memo, part)?));
    }
    let mut hasher = blake3::Hasher::new_derive_key(NESTED_CONTEXT);
    hasher.update(&encode_value(&Value::Array(sources), FloatForm::Key));
    let digest = *hasher.finalize().as_bytes();
    if !memo.digests.insert(digest) {
        return Err(ConvertError::Invariant(
            "two nested terms have one source identifier",
        ));
    }
    let identifier = encode_value(
        &Value::Array(vec![Value::Bytes(digest.to_vec())]),
        FloatForm::Key,
    );
    let node = pool.blank(&identifier);
    memo.nodes[id] = Some((node, identifier));
    let mut terms = vec![node];
    terms.extend(parts);
    memo.records.insert(terms);
    Ok(node)
}

/// The source `K(c)` of a component of a nested term (P3 6.2a).
fn component_source(source: &TermPool, memo: &Memo, id: usize) -> Result<Vec<u8>, ConvertError> {
    let encode = |value: Value| encode_value(&value, FloatForm::Key);
    let int = Value::Int;
    let text = |value: &str| Value::Text(value.to_owned());
    Ok(match source.term(id) {
        Term::Triple(..) => memo.nodes[id]
            .as_ref()
            .map(|(_, identifier)| identifier.clone())
            .ok_or(ConvertError::Invariant("a nested component has no node"))?,
        Term::Blank { segment, label } => {
            let identifier = encode(Value::Array(vec![
                int(i128::from(*segment)),
                Value::Bytes(label.clone()),
            ]));
            let mut hasher = blake3::Hasher::new_derive_key(NESTED_CONTEXT);
            hasher.update(&identifier);
            encode(Value::Array(vec![
                int(0),
                Value::Bytes(hasher.finalize().as_bytes().to_vec()),
            ]))
        }
        Term::Iri(value) => encode(Value::Bytes(encode(Value::Array(vec![
            int(1),
            text(value),
        ])))),
        Term::Typed { lexical, datatype } => encode(Value::Bytes(encode(Value::Array(vec![
            int(2),
            text(lexical),
            int(1),
            text(datatype),
        ])))),
        Term::Lang {
            lexical,
            language,
            direction,
        } => {
            let form = match direction {
                None => 2,
                Some(Direction::Ltr) => 3,
                Some(Direction::Rtl) => 4,
            };
            encode(Value::Bytes(encode(Value::Array(vec![
                int(2),
                text(lexical),
                int(form),
                text(language),
            ]))))
        }
    })
}

/// The labelling term of a term that has no components (5.2 items 1, 2 and 4).
///
/// # Errors
///
/// Returns [`ConvertError::Invariant`] for a triple term, which is labelled from its components.
fn leaf_term(pool: &mut LabelPool, term: &Term) -> Result<TermId, ConvertError> {
    Ok(match term {
        Term::Iri(value) => pool.iri(value.as_bytes()),
        Term::Typed { lexical, datatype } => {
            pool.literal(lexical.as_bytes(), datatype.as_bytes(), None, None)
        }
        Term::Lang {
            lexical,
            language,
            direction,
        } => {
            let local = if direction.is_some() {
                DIR_LANG_STRING
            } else {
                LANG_STRING
            };
            let datatype = format!("{RDF}{local}");
            pool.literal(
                lexical.as_bytes(),
                datatype.as_bytes(),
                Some(language.as_bytes()),
                *direction,
            )
        }
        Term::Blank { segment, label } => {
            let mut source = segment.to_be_bytes().to_vec();
            source.extend_from_slice(label);
            pool.blank(&source)
        }
        Term::Triple(..) => {
            return Err(ConvertError::Invariant(
                "a triple term is labelled from its components, not as a leaf",
            ))
        }
    })
}
