// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The limits of one read's labelled folds and the labelling of one fold (P3, the labelled set and
//! its refusals, in the order of the reference engine's `label_fold`).

use ciborium::value::Value;

use crate::v2::{
    budget::{LabellingStage, WorkBudget},
    labelling::{Input, Line},
    rdf::{value_kind, RdfProjection, Term},
    read_result::head,
};

use super::{
    label_input,
    lines::LineSet,
    terms::{LowerFailure, Measure},
    FoldFailure, FoldOutcome, FoldRefusal,
};

/// The size and weight limits that the folds of one read share (P3 section 6.4). The weight of
/// every labelled fold of a read counts against one total, and a refused weight refuses every later
/// fold of the read.
#[derive(Debug)]
pub(super) struct FoldBudget {
    labelled_lines: u64,
    labelled_bytes_per_read: u64,
    used_weight: u128,
    weight_refused: bool,
}

impl FoldBudget {
    /// The limits of a read: its labelled lines per fold and its labelled bytes for all folds.
    pub(super) fn new(labelled_lines: u64, labelled_bytes_per_read: u64) -> Self {
        Self {
            labelled_lines,
            labelled_bytes_per_read,
            used_weight: 0,
            weight_refused: false,
        }
    }

    /// The weight of the labelled lines of every fold that the read has labelled, in bytes.
    pub(super) fn used(&self) -> u64 {
        u64::try_from(self.used_weight).unwrap_or(u64::MAX)
    }

    /// Refuse or label one fold, in the order that the reference engine tests its refusals: the
    /// folded size, the total weight, the term node collision and the width. A refused fold debits
    /// nothing. A labelled fold debits its labelling at `stage`.
    ///
    /// The folded size counts the rows of the folded frames, the value-backed references of the
    /// terms, the nested triple terms of the segments, the blob declarations and the entries of the
    /// record frames with the nested candidates of their leaves. The record lines of the labelled
    /// set are those of its suppression record, its values, its blob set and its nested terms.
    ///
    /// # Errors
    ///
    /// Returns the [`FoldFailure::Stopped`] of the first labelling debit that the credit cannot
    /// cover, or of the caller's signal when it is observed at one, and [`FoldFailure::Invariant`]
    /// when the fold reaches a state its construction rules out.
    pub(super) fn label(
        &mut self,
        projection: &RdfProjection,
        work: &mut WorkBudget<'_>,
        stage: LabellingStage,
    ) -> Result<FoldOutcome, FoldFailure> {
        let counts = projection.fold_counts();
        let size = u128::from(counts.rows)
            + u128::from(counts.blob_declarations)
            + u128::from(counts.record_entries)
            + u128::from(counts.value_terms)
            + u128::from(counts.nested_objects);
        if size > u128::from(self.labelled_lines) {
            return Ok(FoldOutcome::Refused(FoldRefusal::Size));
        }
        if self.weight_refused {
            return Ok(FoldOutcome::Refused(FoldRefusal::Weight));
        }
        let terms = projection.terms();
        let lines = LineSet::new(projection.fold_rows());
        let parts = lines.parts();
        let values = value_pairs(projection)?;
        let mut measure = Measure::default();
        for (_, references) in &parts {
            for &reference in references {
                measure.reach(terms, reference)?;
            }
        }
        for &(term, _) in &values {
            measure.reach(terms, term)?;
        }
        let records = projection.record_lines();
        for (_, references) in records {
            for &reference in references {
                measure.reach(terms, reference)?;
            }
        }
        let blobs = blob_payloads(projection);
        let weight = line_weight(&measure, &parts, &values, &blobs, records)?;
        if self.used_weight.saturating_add(weight) > u128::from(self.labelled_bytes_per_read) {
            self.weight_refused = true;
            return Ok(FoldOutcome::Refused(FoldRefusal::Weight));
        }
        self.used_weight = self.used_weight.saturating_add(weight);

        let mut pool = crate::v2::labelling::TermPool::new();
        let lowered = match measure.lower(terms, &mut pool) {
            Ok(lowered) => lowered,
            Err(LowerFailure::TermNode) => return Ok(FoldOutcome::Refused(FoldRefusal::TermNode)),
            Err(LowerFailure::Invariant(message)) => return Err(FoldFailure::Invariant(message)),
        };
        if lines.width_refused {
            return Ok(FoldOutcome::Refused(FoldRefusal::Width));
        }
        let input_lines = input_lines(&lines, &values, &blobs, records, &lowered)?;
        let input = Input::new(pool, &input_lines);
        Ok(match label_input(input, work, stage)? {
            Ok(labelling) => FoldOutcome::Labelled(Box::new(labelling)),
            Err(refusal) => FoldOutcome::Refused(refusal),
        })
    }
}

/// A step of the fold's own construction that fails is an invariant violation of the fold.
impl From<LowerFailure> for FoldFailure {
    fn from(failure: LowerFailure) -> Self {
        match failure {
            LowerFailure::Invariant(message) => Self::Invariant(message),
            LowerFailure::TermNode => Self::Invariant("a term node collides only while lowering"),
        }
    }
}

/// The weight of a fold's lines (P3 6.4): each line's header and the weight of each of its terms,
/// the header and literal of each value record, with the fixed term-node weight of each nested
/// triple term.
fn line_weight(
    measure: &Measure,
    parts: &[(u128, Vec<usize>)],
    values: &[(usize, u8)],
    blobs: &[Vec<u8>],
    records: &[(Vec<u8>, Vec<usize>)],
) -> Result<u128, LowerFailure> {
    let mut weight = 0_u128;
    for (header, references) in parts {
        weight = weight.saturating_add(*header);
        for &reference in references {
            weight = weight.saturating_add(measure.weight(reference)?);
        }
    }
    for &(term, _) in values {
        // The record line's tag, payload length and term count, its payload, and the term.
        let header = 17 + VALUE_PAYLOAD_LENGTH;
        weight = weight
            .saturating_add(header)
            .saturating_add(measure.weight(term)?);
    }
    for payload in blobs {
        // The record line's tag, payload length and term count, and its payload; it has no term.
        weight = weight.saturating_add(17 + payload.len() as u128);
    }
    for (payload, references) in records {
        // The record line's tag, payload length and term count, its payload, and its terms.
        weight = weight.saturating_add(17 + payload.len() as u128);
        for &reference in references {
            weight = weight.saturating_add(measure.weight(reference)?);
        }
    }
    Ok(weight.saturating_add(measure.nested_weight()?))
}

/// The length of the payload of every value record: `[4, [kind, [1]]]` in deterministic CBOR.
const VALUE_PAYLOAD_LENGTH: u128 = 6;

/// The pairs of values of a fold (P3 5.1): each literal that a typed value or a value reference
/// resolves to, with the `value_kind` that its datatype fixes (P3 1.5).
fn value_pairs(projection: &RdfProjection) -> Result<Vec<(usize, u8)>, LowerFailure> {
    let terms = projection.terms();
    projection
        .value_terms()
        .iter()
        .map(|&term| {
            let Some(Term::Literal { datatype, .. }) = terms.get(term) else {
                return Err(LowerFailure::Invariant("a value's term is a typed literal"));
            };
            let Some(Term::Iri(datatype)) = terms.get(*datatype) else {
                return Err(LowerFailure::Invariant(
                    "a literal's datatype is an IRI term",
                ));
            };
            value_kind(datatype)
                .map(|kind| (term, kind))
                .ok_or(LowerFailure::Invariant(
                    "a value's datatype is a value kind",
                ))
        })
        .collect()
}

/// The payload of the record line of each entry of the blob set (P3 6.2, P4 5): the encoding of
/// `[3, [presence, name, length, media_types]]`, in the order of the encoded names. The presence is
/// `present` (1) when a declaration of the name carries or lists its bytes and `external` (2)
/// otherwise (P4-28).
fn blob_payloads(projection: &RdfProjection) -> Vec<Vec<u8>> {
    projection
        .blobs()
        .iter()
        .map(|(&(algorithm, digest), blob)| {
            let mut media_types = Vec::new();
            head(4, blob.media_types.len() as u64, &mut media_types);
            for media_type in &blob.media_types {
                media_types.extend_from_slice(media_type);
            }
            let mut payload = vec![0x82, 0x03, 0x84, if blob.present { 0x01 } else { 0x02 }];
            payload.extend(crate::wire::encode(&Value::Array(vec![
                Value::from(algorithm),
                Value::Bytes(digest.to_vec()),
            ])));
            payload.extend(crate::wire::encode(&Value::from(blob.length)));
            payload.extend(media_types);
            payload
        })
        .collect()
}

/// The L1 lines of a fold: its rows, then its annotations and empty graphs, then the record line of
/// each binding and each entry of the suppression record, of each value, of each blob-set entry and of each nested
/// triple term (P3 6.4).
fn input_lines(
    lines: &LineSet,
    values: &[(usize, u8)],
    blobs: &[Vec<u8>],
    records: &[(Vec<u8>, Vec<usize>)],
    lowered: &super::terms::Lowered,
) -> Result<Vec<Line>, LowerFailure> {
    let mut out = Vec::new();
    for row in &lines.rows {
        out.push(match *row {
            crate::v2::rdf::FoldRow::Quad {
                subject,
                predicate,
                object,
                graph,
            } => Line::Quad {
                subject: lowered.id(subject)?,
                predicate: lowered.id(predicate)?,
                object: lowered.id(object)?,
                graph: graph.map(|graph| lowered.id(graph)).transpose()?,
            },
            crate::v2::rdf::FoldRow::ReifierBinding {
                reifier,
                triple,
                graph,
            } => Line::ReifierBinding {
                reifier: lowered.id(reifier)?,
                triple: lowered.id(triple)?,
                graph: graph.map(|graph| lowered.id(graph)).transpose()?,
            },
            crate::v2::rdf::FoldRow::Annotation { .. }
            | crate::v2::rdf::FoldRow::EmptyGraph { .. } => {
                return Err(LowerFailure::Invariant(
                    "a row set holds quads and reifier bindings",
                ))
            }
        });
    }
    for (&(reifier, predicate, object, graph), &count) in &lines.annotations {
        out.push(Line::Annotation {
            count,
            reifier: lowered.id(reifier)?,
            predicate: lowered.id(predicate)?,
            object: lowered.id(object)?,
            graph: graph.map(|graph| lowered.id(graph)).transpose()?,
        });
    }
    for &graph in &lines.empty {
        out.push(Line::EmptyGraph {
            graph: lowered.id(graph)?,
        });
    }
    for (payload, references) in records {
        out.push(Line::Record {
            payload: payload.clone(),
            terms: references
                .iter()
                .map(|&reference| lowered.id(reference))
                .collect::<Result<_, _>>()?,
        });
    }
    for &(term, kind) in values {
        out.push(Line::Record {
            payload: vec![0x82, 0x04, 0x82, kind, 0x81, 0x01],
            terms: vec![lowered.id(term)?],
        });
    }
    for payload in blobs {
        out.push(Line::Record {
            payload: payload.clone(),
            terms: Vec::new(),
        });
    }
    for (payload, terms) in lowered.records() {
        out.push(Line::Record { payload, terms });
    }
    Ok(out)
}
