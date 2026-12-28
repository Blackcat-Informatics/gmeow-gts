// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The judgement of the items of a source in source order (P9 section 6 step 1 and 8.2): the
//! first stop by position and by rule number, over the item view of `source.rs`.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::v2::{
    budget::{LabellingStage, WorkBudget},
    labelling::{label_metered, Input, LabellingError},
};

use super::mapped::{FrameFacts, SegmentFacts, Source};

use super::{
    blobs::ConversionBlobs,
    canonical::Mapped,
    legacy::Value,
    mapped,
    rdf::{extensions, frame_values, RdfFrame, RdfSegment, Row, Term, TermPool},
    source::{boundaries, digest_text, ItemReader, SourceCapacity, SourceItem},
    suppress::{directive, hold_digests, judge_directive, Directive, FrameRecord},
    ConvertError, Reason, Stop,
};

const SOURCE_CONTEXT: &str = "gts2 source bytes";
const STREAM_DIGEST: &str = "https://w3id.org/gts/stream#digest";
const HEADER_FIELDS: [&str; 8] = ["gts", "v", "cat", "dct", "id", "prof", "layout", "meta"];
const CODEC_FIELDS: [&str; 4] = ["name", "cls", "dct", "p"];

/// Whether the map of a source frame holds the key `"sig"` (P9-31), whatever its value.
fn holds_signature(envelope: &Value) -> bool {
    matches!(envelope, Value::Map(entries)
        if entries.iter().any(|(key, _)| matches!(key, Value::Text(text) if text == "sig")))
}

fn stop_reason(rule: u8) -> Reason {
    match rule {
        0 => Reason::SourceExceedsCapacity,
        1..=6 => Reason::SourceDamaged,
        7 | 8 => Reason::SourceNotDecodable,
        9..=11 => Reason::UnrepresentableTerm,
        _ => Reason::UnrepresentableFrame,
    }
}

fn source_digest(data: &[u8]) -> [u8; 32] {
    *blake3::Hasher::new_derive_key(SOURCE_CONTEXT)
        .update(data)
        .finalize()
        .as_bytes()
}

/// Footer and unannounced-blob tracking of a segment that claims `"layout": "streamable"` (S1 3.3).
struct Layout {
    header_offset: usize,
    previous: Value,
    announced: HashSet<String>,
    first_unannounced: Option<(usize, usize)>,
    footer: Option<(u128, usize, bool)>,
    covered_unannounced: Option<usize>,
}

impl Layout {
    fn observe(
        &mut self,
        item: &SourceItem,
        ordinal: usize,
        identifier: Value,
        rows: &[Row],
        pool: &TermPool,
    ) {
        let previous = std::mem::replace(&mut self.previous, identifier);
        if !item.id_holds {
            return;
        }
        let offset = item.boundary.offset;
        for row in rows {
            if let Row::Quad(_, predicate, object, _) = row {
                if matches!(pool.term(*predicate), Term::Iri(text) if text == STREAM_DIGEST) {
                    match pool.term(*object) {
                        Term::Iri(text) => {
                            self.announced.insert(text.clone());
                        }
                        Term::Typed { lexical, .. } | Term::Lang { lexical, .. } => {
                            self.announced.insert(lexical.clone());
                        }
                        _ => {}
                    }
                }
            }
        }
        if item.kind.as_deref() == Some("blob") && self.first_unannounced.is_none() {
            if let Value::Bytes(payload) = &item.payload {
                let digest = blake3::hash(payload);
                if !self.announced.contains(&digest_text(digest.as_bytes())) {
                    self.first_unannounced = Some((ordinal + 1, offset));
                }
            }
        }
        if item.kind.as_deref() == Some("index") && matches!(item.rule, None | Some(3)) {
            let fields = item.payload.fields();
            if let (Some(Value::Int(count)), Some(Value::Bytes(head))) =
                (fields.get("count").copied(), fields.get("head").copied())
            {
                if (0..1_i128 << 64).contains(count) && head.len() == 32 {
                    let count = u128::try_from(*count).unwrap_or(0);
                    let valid = count > 0
                        && count == ordinal as u128
                        && previous == Value::Bytes(head.clone());
                    self.footer = Some((count, offset, valid));
                    if let (true, Some(unseen)) = (valid, self.first_unannounced) {
                        if unseen.0 as u128 <= count {
                            self.covered_unannounced = Some(unseen.1);
                        }
                    }
                }
            }
        }
    }

    fn failure(&self, complete: bool) -> Option<usize> {
        if !complete {
            return self.covered_unannounced;
        }
        let Some((count, offset, valid)) = self.footer else {
            return Some(self.header_offset);
        };
        if let Some(unseen) = self.first_unannounced {
            if unseen.0 as u128 <= count {
                return Some(unseen.1);
            }
        }
        (!valid).then_some(offset)
    }
}

struct Segment {
    ordinal: usize,
    rdf: RdfSegment,
    layout: Option<Layout>,
    metadata: BTreeMap<String, (Value, usize)>,
    frame_count: usize,
}

/// The codec entries of the catalogue `cat` of `header` that carry extension keys (P9 5.1).
fn catalog_extensions(header: &Value) -> Vec<(Value, Value)> {
    let fields = header.fields();
    let no_catalog = Value::Null;
    let catalog = fields.get("cat").copied().unwrap_or(&no_catalog);
    catalog
        .entries()
        .unwrap_or_default()
        .iter()
        .filter_map(|(key, codec)| {
            let extras = extensions(codec, &CODEC_FIELDS);
            (!extras.entries().unwrap_or_default().is_empty()).then(|| (key.clone(), extras))
        })
        .collect()
}

/// The header facts of the segment at `ordinal` that the vocabulary states (P9 5.1 and 5.6).
fn segment_facts(ordinal: usize, header: &Value) -> SegmentFacts {
    let fields = header.fields();
    let text = |key: &str| {
        fields.get(key).copied().and_then(|value| match value {
            Value::Text(text) => Some(text.clone()),
            _ => None,
        })
    };
    let header_extension = extensions(header, &HEADER_FIELDS);
    let catalog = Value::Map(catalog_extensions(header));
    SegmentFacts {
        ordinal,
        profile: text("prof").unwrap_or_else(|| "generic".to_owned()),
        layout: text("layout"),
        meta: fields.get("meta").copied().cloned(),
        header_extension: (!header_extension.entries().unwrap_or_default().is_empty())
            .then_some(header_extension),
        catalog_extension: (!catalog.entries().unwrap_or_default().is_empty()).then_some(catalog),
        segment_meta: None,
    }
}

fn header_rule(header: &Value) -> Option<u8> {
    let fields = header.fields();
    let text = [
        fields
            .get("prof")
            .copied()
            .cloned()
            .unwrap_or_else(|| Value::Text("generic".into())),
        fields
            .get("layout")
            .copied()
            .cloned()
            .unwrap_or_else(|| Value::Text(String::new())),
    ];
    let mut carried = vec![
        fields.get("meta").copied().cloned().unwrap_or(Value::Null),
        extensions(header, &HEADER_FIELDS),
    ];
    carried.push(Value::Map(catalog_extensions(header)));
    if text
        .iter()
        .any(|value| matches!(value, Value::InvalidText(_)))
        || carried.iter().any(Value::contains_invalid_text)
    {
        return Some(9);
    }
    text.iter()
        .any(|value| !matches!(value, Value::Text(_)))
        .then_some(14)
}

struct SourceFold {
    pool: TermPool,
    /// Every row of every folded frame, in source order (P9 5.4).
    rows: Vec<Row>,
    /// The header facts of every segment, in file order (P9 5.6).
    facts: Vec<SegmentFacts>,
    /// The judged `suppress` frames in file order (P9 5.8).
    directives: Vec<Directive>,
    /// The frames that a `frame` target can name, with their rows and blobs (P9 5.8).
    records: Vec<FrameRecord>,
    /// The content of each frame outside its image, by frame, in file order (P9 5.6a).
    frames: Vec<FrameFacts>,
    /// The invariant that a judged directive breaks when its entries are resolved, if one is.
    invariant: Option<&'static str>,
    blobs: ConversionBlobs,
    segment: Option<Segment>,
    segments: u64,
    stop: Option<(usize, u8)>,
    blob_offsets: HashMap<(usize, usize), usize>,
}

impl SourceFold {
    fn note(&mut self, offset: usize, rule: u8) {
        let candidate = (offset, rule);
        if self.stop.is_none_or(|stop| candidate < stop) {
            self.stop = Some(candidate);
        }
    }

    fn finish_segment(&mut self, complete: bool) {
        let Some(segment) = self.segment.take() else {
            return;
        };
        if !segment.metadata.is_empty() {
            let entries = segment
                .metadata
                .iter()
                .map(|(key, (value, _))| (Value::Text(key.clone()), value.clone()))
                .collect();
            if let Some(facts) = self
                .facts
                .iter_mut()
                .find(|facts| facts.ordinal == segment.ordinal)
            {
                facts.segment_meta = Some(Value::Map(entries));
            }
        }
        if let Some(layout) = &segment.layout {
            if let Some(failed) = layout.failure(complete) {
                self.note(failed, 3);
            }
        }
        if !complete {
            return;
        }
        for (value, offset) in segment.metadata.values() {
            if value.contains_invalid_text() {
                self.note(*offset, 9);
            }
        }
    }

    fn add_header(&mut self, item: &SourceItem) {
        self.finish_segment(true);
        let offset = item.boundary.offset;
        let rule = if item.rule == Some(1) {
            Some(1)
        } else {
            header_rule(&item.envelope)
        };
        if let Some(rule) = rule {
            self.note(offset, rule);
        }
        let fields = item.envelope.fields();
        let layout = (fields
            .get("layout")
            .is_some_and(|value| value.is_text_key("streamable"))
            && item.rule != Some(1))
        .then(|| Layout {
            header_offset: offset,
            previous: fields.get("id").copied().cloned().unwrap_or(Value::Null),
            announced: HashSet::new(),
            first_unannounced: None,
            footer: None,
            covered_unannounced: None,
        });
        let ordinal = usize::try_from(self.segments).unwrap_or(usize::MAX);
        self.facts.push(segment_facts(ordinal, &item.envelope));
        self.segment = Some(Segment {
            ordinal,
            rdf: RdfSegment::new(ordinal),
            layout,
            metadata: BTreeMap::new(),
            frame_count: 0,
        });
        self.segments += 1;
    }

    fn hold_only_digests(&mut self, item: &SourceItem, kind: &str) {
        match kind {
            "blob" => {
                let fields = item.envelope.fields();
                let pub_fields = fields.get("pub").map_or_default(|value| value.fields());
                self.blobs.hold_digest(pub_fields.get("digest").copied());
            }
            "snapshot" => {
                if let Some(Value::Map(entries)) = item.payload.fields().get("blobs").copied() {
                    for (key, _) in entries {
                        self.blobs.hold_digest(Some(key));
                    }
                }
            }
            "suppress" => hold_digests(&mut self.blobs, &item.payload),
            _ => {}
        }
    }

    fn add_frame(&mut self, item: &SourceItem, kind: &str) {
        let Some(mut segment) = self.segment.take() else {
            return;
        };
        let fields = item.envelope.fields();
        let identifier = fields.get("id").copied().cloned().unwrap_or(Value::Null);
        let ordinal = segment.frame_count;
        segment.frame_count += 1;
        let offset = item.boundary.offset;
        let mut rows: Vec<Row> = Vec::new();
        if !item.id_holds || matches!(item.rule, Some(7 | 12)) {
            self.hold_only_digests(item, kind);
        } else {
            if kind == "blob" || kind == "snapshot" {
                self.blob_offsets.insert((segment.ordinal, ordinal), offset);
                if kind == "blob" {
                    self.blobs
                        .add_frame(&item.envelope, &item.payload, segment.ordinal, ordinal);
                } else {
                    self.blobs
                        .add_snapshot(&item.payload, segment.ordinal, ordinal);
                }
            }
            if kind == "meta" {
                self.metadata_into(&mut segment, &item.payload, offset);
            } else if kind == "snapshot" {
                if let Some(meta) = item.payload.fields().get("meta") {
                    self.metadata_into(&mut segment, meta, offset);
                }
            }
            let outcome = if let Some(frame) = RdfFrame::of(kind) {
                segment
                    .rdf
                    .add_frame(
                        &mut self.pool,
                        frame,
                        ordinal,
                        &item.payload,
                        &item.envelope,
                    )
                    .map(|found| rows = found)
            } else if kind == "suppress" {
                hold_digests(&mut self.blobs, &item.payload);
                let judged =
                    judge_directive(&self.pool, &segment.rdf, &item.payload, &item.envelope);
                if judged.is_ok() {
                    match directive(&segment.rdf, &item.payload, segment.ordinal, ordinal) {
                        Ok(found) => self.directives.push(found),
                        Err(reason) => self.invariant = self.invariant.or(Some(reason)),
                    }
                }
                judged
            } else {
                Ok(())
            };
            if let Err(rule) = outcome {
                self.note(offset, rule);
            }
            let values = frame_values(kind, &item.envelope, &item.payload);
            let notes = segment.rdf.take_notes();
            if !values.is_empty() || !notes.is_empty() {
                self.frames.push(FrameFacts {
                    segment: segment.ordinal,
                    ordinal,
                    frame_type: kind.to_owned(),
                    values: values.clone(),
                    notes,
                });
            }
            if values
                .iter()
                .any(|(_, value)| value.contains_invalid_text())
            {
                self.note(offset, 9);
            }
        }
        if let Value::Bytes(identifier) = &identifier {
            self.blobs
                .hold_digest(Some(&Value::Bytes(identifier.clone())));
        }
        self.record_frame(item, kind, &identifier, &rows);
        self.rows.extend_from_slice(&rows);
        if let Some(layout) = segment.layout.as_mut() {
            layout.observe(item, ordinal, identifier, &rows, &self.pool);
        }
        self.segment = Some(segment);
    }

    /// Keep what a `frame` target needs of a frame that has a stored identifier (P9 5.8).
    fn record_frame(&mut self, item: &SourceItem, kind: &str, identifier: &Value, rows: &[Row]) {
        let Value::Bytes(stored) = identifier else {
            return;
        };
        let digests = match kind {
            "blob" => ConversionBlobs::frame_digest(&item.envelope, &item.payload)
                .into_iter()
                .collect(),
            "snapshot" => ConversionBlobs::snapshot_digests(&item.payload)
                .into_iter()
                .map(|digest| (digest, true))
                .collect(),
            _ => Vec::new(),
        };
        if !rows.is_empty() || !digests.is_empty() {
            self.records.push(FrameRecord {
                stored: stored.clone(),
                rows: rows.to_vec(),
                digests,
            });
        }
    }

    fn metadata_into(&mut self, segment: &mut Segment, value: &Value, offset: usize) {
        let Value::Map(entries) = value else {
            self.note(offset, 14);
            return;
        };
        for (key, child) in entries {
            match key {
                Value::Text(name) => {
                    segment
                        .metadata
                        .insert(name.clone(), (child.clone(), offset));
                }
                Value::InvalidText(_) => self.note(offset, 9),
                _ => self.note(offset, 14),
            }
        }
    }

    fn blob_failure(&mut self, error: super::blobs::BlobError) {
        if let Some(offset) = self
            .blob_offsets
            .get(&(error.segment, error.position))
            .copied()
        {
            self.note(offset, error.rule);
        }
    }

    fn stopped(&self) -> Stop {
        let (offset, rule) = self.stop.unwrap_or((0, 0));
        Stop {
            reason: stop_reason(rule),
            offset,
        }
    }
}

/// Compare the two reads of the source, and judge the items of the second in source order.
///
/// # Errors
///
/// Returns the stop of the first item that a rule of 8.2 or the capacity of 8.3 item 2(a)
/// stops, or `source_not_deterministic` when the two reads differ, or `source_exceeds_capacity`
/// when the labelling of the mapped fold is refused; or the [`ConvertError`] of a codec that this
/// converter does not implement yet or of a labelling that the read's credit or signal ends.
pub(crate) fn judge(
    read: &mut dyn FnMut() -> Vec<u8>,
    capacity: SourceCapacity,
    budget: &mut WorkBudget<'_>,
) -> Result<Result<Mapped, Stop>, ConvertError> {
    let first = read();
    let second = read();
    let digest = source_digest(&first);
    let not_deterministic = Stop {
        reason: Reason::SourceNotDeterministic,
        offset: 0,
    };
    if digest != source_digest(&second) {
        return Ok(Err(not_deterministic));
    }
    let (a, b) = (boundaries(&first), boundaries(&second));
    if a.len() != b.len()
        || a.iter()
            .zip(&b)
            .any(|(a, b)| (a.offset, a.end) != (b.offset, b.end))
    {
        return Ok(Err(not_deterministic));
    }
    drop(first);
    let mut fold = SourceFold {
        pool: TermPool::default(),
        rows: Vec::new(),
        facts: Vec::new(),
        directives: Vec::new(),
        records: Vec::new(),
        frames: Vec::new(),
        invariant: None,
        blobs: ConversionBlobs::default(),
        segment: None,
        segments: 0,
        stop: None,
        blob_offsets: HashMap::new(),
    };
    let mut complete = true;
    let mut signatures = 0_u64;
    for item in ItemReader::new(&second, capacity) {
        let item = item?;
        let offset = item.boundary.offset;
        signatures += u64::from(!item.header && holds_signature(&item.envelope));
        if item.exceeds_capacity {
            fold.note(offset, 0);
            complete = false;
            break;
        }
        if let Some(rule) = item.rule {
            fold.note(offset, rule);
        }
        if item.header {
            fold.add_header(&item);
        } else if let Some(kind) = item.kind.clone() {
            fold.add_frame(&item, &kind);
        }
    }
    fold.finish_segment(complete);
    if !complete {
        if let Some(error) = fold.blobs.item_failure() {
            fold.blob_failure(error);
        }
        return Ok(Err(fold.stopped()));
    }
    if let Err(error) = fold.blobs.project() {
        fold.blob_failure(error);
        return Ok(Err(fold.stopped()));
    }
    if fold.stop.is_some() {
        return Ok(Err(fold.stopped()));
    }
    if let Some(reason) = fold.invariant {
        return Err(ConvertError::Invariant(reason));
    }
    let (labels, lines) = mapped::lines(&Source {
        terms: &fold.pool,
        rows: &fold.rows,
        segments: &fold.facts,
        blobs: &fold.blobs,
        directives: &fold.directives,
        frames: &fold.frames,
        records: &fold.records,
    })?;
    let wire = super::emit::segment(&labels, &lines, &fold.blobs.held_blobs())?;
    let input = Input::new(labels, &lines).map_err(|_refusal| {
        ConvertError::Invariant("the mapped graph lines of the fold are not well formed")
    })?;
    match label_metered(&input, budget, LabellingStage::Converter, u64::MAX) {
        Ok(labelling) => Ok(Ok(Mapped {
            source_bytes: digest,
            content: labelling.digest,
            segments: fold.segments,
            signatures,
            input,
            wire,
        })),
        Err(LabellingError::Refused(_refusal)) => Ok(Err(Stop {
            reason: Reason::SourceExceedsCapacity,
            offset: 0,
        })),
        Err(LabellingError::Stopped(stopped)) => Err(ConvertError::Stopped(stopped)),
        Err(LabellingError::Invariant(message)) => Err(ConvertError::Invariant(message)),
    }
}
