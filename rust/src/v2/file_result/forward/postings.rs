// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The admission of a `source_index` at `R11` and the comparison of its postings with the source
//! records of the frames that it covers at `R19` (P5-23g and P5-23h).
//!
//! A source record is one occurrence in a clear frame, before duplicate reduction, suppression or
//! projection. Each family derives the keys of its occurrences from the terms that the dictionary
//! held when the frame arrived (P5 4.7, "Revision 1 keys"); the postings are equal to the derived
//! set, or they are not.

use std::collections::BTreeSet;

use ciborium::value::Value;
use sha2::{Digest, Sha256};

use super::{
    summary::{rows_of, verified_bytes, Arrival},
    Context, FoldState, Records, ResultError, SealedFinding, WireFrame, WireItem, WireSegment,
    SEALED,
};
use crate::v2::{
    attachments::{decode_attachment, decode_external, decode_pack, BLOB, EXTERNAL, PACK, RECIPE},
    frame::last_frame_type,
    index_claims::digest as digest_value,
    rdf::{ValueKey, WireTerm},
    reader::PayloadState,
    source_index::{check_content, check_payload, Postings, SourceIndexClaim, TYPED_VALUE},
    sparse::{
        decode_bindings, decode_suppression, iri_digest, Entry, Kind, Node, Referent, SourceRow,
    },
    summary::ClaimVerdict,
    wire,
};

/// The code of the finding `index_claim_failed`, its reason `source_index` and the step `R19`.
const CLAIM_FAILED: u64 = 18;
const SOURCE_INDEX_REASON: u64 = 105;
const CLAIM_STEP: u8 = 19;
const TERMS: u64 = 1;
const QUADS: u64 = 2;
const REIFIER_BINDINGS: u64 = 3;
const ANNOTATIONS: u64 = 4;
const EMPTY_GRAPHS: u64 = 5;
const BINDINGS: u64 = 6;
const SUPPRESS: u64 = 7;
/// The families of `source_index` (P2 9b).
const BINDING: u64 = 1;
const STATEMENT: u64 = 2;
const SUPPRESSION: u64 = 3;
const ADJACENCY: u64 = 4;
const DICTIONARY: u64 = 5;
/// The text of `rdf:reifies`, the predicate that a reifier binding projects to (P3 10a.1).
const REIFIES: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#reifies";
/// The residual key of a typed-value index: 17 zero bytes (P5 4.7).
const TYPED_RESIDUAL: [u8; 17] = [0; 17];

type Place = (usize, u64, u64);
type Keys = BTreeSet<(Vec<u8>, u64)>;

/// What the dictionary says of the terms that one occurrence needs.
enum Terms {
    /// The digests `D` of the terms, in the order asked.
    Digests(Vec<[u8; 32]>),
    /// A term depends on a definition of tag 5 or 7, or on a foreign leaf: the occurrence has the
    /// residual key alone.
    Residual,
    /// A term is undefined or unreadable: the keys cannot be determined.
    Unknown,
}

/// What one frame gives the comparison: the keys of its source records, each with the ordinal of the
/// record that it names, and the ordinals of the records whose keys cannot be determined.
#[derive(Default)]
struct Derived {
    keys: Keys,
    undetermined: BTreeSet<u64>,
}

impl Derived {
    /// Whether `posted`, the postings at the frame, holds a posting that the records do not give or
    /// lacks one that they give. No posting at an undetermined record is proved wrong (P5-23h).
    fn contradicts(&self, posted: &Keys) -> bool {
        !self.keys.is_subset(posted)
            || posted.iter().any(|posting| {
                !self.keys.contains(posting) && !self.undetermined.contains(&posting.1)
            })
    }
}

fn name_value(algorithm: u64, digest: &[u8]) -> Value {
    Value::Array(vec![Value::from(algorithm), Value::Bytes(digest.to_vec())])
}

/// The key `SHA-256(E(tuple))` of a displayed tuple (P5 4.7).
fn key(tuple: Vec<Value>) -> Vec<u8> {
    Sha256::digest(wire::encode(&Value::Array(tuple))).to_vec()
}

fn text(word: &str) -> Value {
    Value::Text(word.to_owned())
}

fn referent_value(referent: &Referent) -> Value {
    match referent {
        Referent::Blob(algorithm, digest) => {
            Value::Array(vec![Value::from(1), name_value(*algorithm, digest)])
        }
        Referent::Frame(digest) => {
            Value::Array(vec![Value::from(2), Value::Bytes(digest.to_vec())])
        }
        Referent::State(digest) => {
            Value::Array(vec![Value::from(3), Value::Bytes(digest.to_vec())])
        }
    }
}

/// The graph slot `G` of a key: the empty byte string for the default graph, else `D(graph)`.
fn graph_value(digest: Option<[u8; 32]>) -> Value {
    Value::Bytes(digest.map_or_else(Vec::new, |digest| digest.to_vec()))
}

/// The ordered key of a typed value (P5 4.7, "An ordered key").
fn ordered_key(value: &ValueKey) -> Vec<u8> {
    let wide = |value: u128| value.to_be_bytes().to_vec();
    let offset = 1_i128 << 64;
    let mut key = vec![value.kind()];
    key.extend(match value {
        ValueKey::Boolean(flag) => wide(u128::from(*flag)),
        ValueKey::Uint(number) => wide(u128::from(*number)),
        ValueKey::Int(number) => wide(u128::try_from(number + offset).unwrap_or(0)),
        ValueKey::Time(seconds, nanoseconds) => {
            let shifted = u128::try_from(i128::from(*seconds) + offset).unwrap_or(0);
            let mut body = shifted.to_be_bytes()[4..].to_vec();
            body.extend(nanoseconds.to_be_bytes());
            body
        }
        ValueKey::Octets(octets) => Sha256::digest(octets)[..16].to_vec(),
    });
    key
}

/// Whether a frame of type `kind` holds source records of `family`.
const fn holds(family: u64, kind: u64) -> bool {
    match family {
        BINDING => matches!(kind, BINDINGS | BLOB | RECIPE | EXTERNAL | PACK),
        STATEMENT => matches!(kind, REIFIER_BINDINGS | ANNOTATIONS),
        SUPPRESSION => kind == SUPPRESS,
        ADJACENCY => matches!(kind, QUADS..=EMPTY_GRAPHS),
        DICTIONARY | TYPED_VALUE => kind == TERMS,
        _ => false,
    }
}

impl Context {
    /// The digests of the terms `ids` for an occurrence of a frame at `place` (P5 4.7).
    fn terms(&mut self, ids: &[u64], place: Place) -> Terms {
        let mut found = Vec::with_capacity(ids.len());
        let (mut residual, mut unknown) = (false, false);
        for &id in ids {
            if id >= place.1 {
                unknown = true;
            } else if self.dictionary.by_reference(id) {
                residual = true;
            } else if let (true, Some(index)) =
                (self.readable_at(id, place), self.dictionary.resolved_id(id))
            {
                found.push(
                    self.dictionary
                        .occurrence_digest(index, &mut self.summaries.digests),
                );
            } else {
                unknown = true;
            }
        }
        match (unknown, residual) {
            (true, _) => Terms::Unknown,
            (false, true) => Terms::Residual,
            (false, false) => Terms::Digests(found),
        }
    }

    /// The digests of the three components of the triple term with id `id`, for an occurrence at
    /// `place`; `None` when `id` is not a readable triple.
    fn parts(&mut self, id: u64) -> Option<[[u8; 32]; 3]> {
        let parts = self
            .dictionary
            .resolved_id(id)
            .and_then(|index| self.dictionary.triple_parts(index))?;
        Some(parts.map(|part| {
            self.dictionary
                .occurrence_digest(part, &mut self.summaries.digests)
        }))
    }

    /// The digest of a leaf of a binding or an entry: the digest of the term for a leaf of tag 1,
    /// and the residual for a foreign leaf or a triple leaf, which holds one (P3 6.3).
    fn leaf(&mut self, leaf: &[Node], place: Place) -> Terms {
        match leaf {
            [Node::Term(id)] => self.terms(&[*id], place),
            _ => Terms::Residual,
        }
    }

    /// The keys of the frame of `arrival` for `family`, each with the ordinal of its source record
    /// (P5 4.7), or `None` when the frame cannot be compared: a sealed frame, a frame of a type that
    /// the reader does not hold, and a frame of the family that the fold did not read or that
    /// stands where the dictionary is in doubt. A frame that holds none of the family gives no key.
    fn derive(
        &mut self,
        segment: &WireSegment<'_>,
        arrival: &Arrival,
        family: u64,
    ) -> Result<Option<Derived>, ResultError> {
        let last = last_frame_type(self.reader_registry);
        let Some(kind) = arrival.kind.filter(|&kind| kind != SEALED && kind <= last) else {
            return Ok(None);
        };
        if !holds(family, kind) {
            return Ok(Some(Derived::default()));
        }
        if !arrival.folded || self.doubt.is_some_and(|at| arrival.position > at) {
            return Ok(None);
        }
        let place = (arrival.position, arrival.next, arrival.hidden_before);
        let mut derived = Derived::default();
        let Derived { keys, undetermined } = &mut derived;
        let residual = || key(Vec::new());
        match kind {
            TERMS => self.definitions(arrival, family, place, &mut derived),
            BINDINGS if family == BINDING => {
                let (content, bytes) = verified_bytes(segment, arrival.position)?;
                let bindings = decode_bindings(content, bytes).map_err(|_error| {
                    ResultError::Unsupported("a folded bindings frame whose records do not decode")
                })?;
                for (ordinal, (leaf, referent)) in (0..).zip(&bindings) {
                    match self.leaf(leaf, place) {
                        Terms::Digests(digests) => {
                            let term = digests[0];
                            keys.insert((key(vec![text("term"), digest_value(term)]), ordinal));
                            keys.insert((
                                key(vec![text("ref"), referent_value(referent)]),
                                ordinal,
                            ));
                        }
                        Terms::Residual => {
                            keys.insert((residual(), ordinal));
                        }
                        Terms::Unknown => {
                            undetermined.insert(ordinal);
                        }
                    }
                }
            }
            BLOB | RECIPE | EXTERNAL | PACK => {
                let (content, bytes) = verified_bytes(segment, arrival.position)?;
                let names = if kind == EXTERNAL {
                    let external = decode_external(content).map_err(|_error| {
                        ResultError::Unsupported("a folded external frame that does not decode")
                    })?;
                    vec![(1, external.digest.to_vec())]
                } else {
                    let members = if kind == PACK {
                        decode_pack(content, bytes)
                    } else {
                        decode_attachment(kind, content, bytes).map(|member| vec![member])
                    }
                    .map_err(|_error| {
                        ResultError::Unsupported("a folded attachment that does not decode")
                    })?;
                    members
                        .iter()
                        .filter(|member| matches!(member.kind, BLOB | RECIPE))
                        .map(|member| (1, member.reference.digest.to_vec()))
                        .collect()
                };
                for (ordinal, (algorithm, digest)) in (0..).zip(&names) {
                    keys.insert((
                        key(vec![text("decl"), name_value(*algorithm, digest)]),
                        ordinal,
                    ));
                }
            }
            SUPPRESS => {
                let (content, bytes) = verified_bytes(segment, arrival.position)?;
                let entries = decode_suppression(content, bytes).map_err(|_error| {
                    ResultError::Unsupported("a folded suppress frame whose entries do not decode")
                })?;
                for (ordinal, entry) in (0..).zip(&entries) {
                    match self.entry(entry, place) {
                        Terms::Digests(digests) => {
                            let hidden = entry_value(entry, &digests);
                            keys.insert((key(vec![text("hide"), hidden]), ordinal));
                        }
                        Terms::Residual => {
                            keys.insert((residual(), ordinal));
                        }
                        Terms::Unknown => {
                            undetermined.insert(ordinal);
                        }
                    }
                }
            }
            _ => {
                let rows = rows_of(segment, kind, arrival)?;
                self.rows(kind, family, &rows, place, &mut derived);
            }
        }
        Ok(Some(derived))
    }

    /// The digests of the leaves of `entry`, the graph last, in the order that `entry_value`
    /// reads them.
    fn entry(&mut self, entry: &Entry, place: Place) -> Terms {
        let mut found = Vec::new();
        let (mut residual, mut unknown) = (false, false);
        for leaf in entry.leaves.iter().chain(&entry.graph) {
            match self.leaf(leaf, place) {
                Terms::Digests(digests) => found.extend(digests),
                Terms::Residual => residual = true,
                Terms::Unknown => unknown = true,
            }
        }
        match (unknown, residual) {
            (true, _) => Terms::Unknown,
            (false, true) => Terms::Residual,
            (false, false) => Terms::Digests(found),
        }
    }

    /// The keys of the definitions of a `terms` frame for the families `dictionary` and
    /// `typed_value`.
    fn definitions(
        &mut self,
        arrival: &Arrival,
        family: u64,
        place: Place,
        Derived { keys, undetermined }: &mut Derived,
    ) {
        for (ordinal, id) in (0..).zip(arrival.before..arrival.next) {
            if family == TYPED_VALUE {
                match self.dictionary.wire(id) {
                    Some(WireTerm::Inline(_, _, value)) => {
                        keys.insert((ordered_key(value), ordinal));
                    }
                    Some(WireTerm::ValueRef(..)) => {
                        keys.insert((TYPED_RESIDUAL.to_vec(), ordinal));
                    }
                    _ => {}
                }
                continue;
            }
            match self.terms(&[id], place) {
                Terms::Digests(digests) => {
                    keys.insert((key(vec![text("def"), digest_value(digests[0])]), ordinal));
                    if let Some(parts) = self.parts(id) {
                        for (at, part) in (0..).zip(parts) {
                            keys.insert((
                                key(vec![text("part"), Value::from(at), digest_value(part)]),
                                ordinal,
                            ));
                        }
                    }
                }
                Terms::Residual => {
                    keys.insert((key(Vec::new()), ordinal));
                }
                Terms::Unknown => {
                    undetermined.insert(ordinal);
                }
            }
        }
    }

    /// The keys of the rows of a row frame of type `kind` for the families `statement` and
    /// `adjacency`.
    fn rows(
        &mut self,
        kind: u64,
        family: u64,
        rows: &[SourceRow],
        place: Place,
        Derived { keys, undetermined }: &mut Derived,
    ) {
        for (ordinal, row) in (0..).zip(rows) {
            let (first, second, third) = row.terms();
            let mut ids = vec![first];
            match kind {
                QUADS | ANNOTATIONS => ids.extend([second, third]),
                REIFIER_BINDINGS => ids.push(second),
                _ => {}
            }
            let graph_at = ids.len();
            ids.extend(row.graph());
            let digests = match self.terms(&ids, place) {
                Terms::Digests(digests) => digests,
                Terms::Residual => {
                    keys.insert((key(Vec::new()), ordinal));
                    continue;
                }
                Terms::Unknown => {
                    undetermined.insert(ordinal);
                    continue;
                }
            };
            let graph = row.graph().map(|_| digests[graph_at]);
            let graph_key = graph_value(graph);
            let named = |tag: &str, parts: &[Value]| {
                let mut tuple = vec![text(tag)];
                tuple.extend_from_slice(parts);
                key(tuple)
            };
            let reifies = iri_digest(REIFIES);
            let (subject, predicate, object) = match kind {
                QUADS | ANNOTATIONS => (digests[0], digests[1], digests[2]),
                REIFIER_BINDINGS => (digests[0], reifies, digests[1]),
                _ => (digests[0], reifies, digests[0]),
            };
            let mut found = Vec::new();
            if family == STATEMENT {
                found.push(named("r", &[graph_key, digest_value(subject)]));
                if kind == REIFIER_BINDINGS {
                    found.push(named("target", &[digest_value(object)]));
                    let Some(parts) = self.parts(second) else {
                        undetermined.insert(ordinal);
                        continue;
                    };
                    for (at, part) in (0..).zip(parts) {
                        found.push(named("part", &[Value::from(at), digest_value(part)]));
                    }
                } else {
                    found.push(named("ap", &[digest_value(predicate)]));
                    found.push(named("ao", &[digest_value(object)]));
                }
            } else if kind == EMPTY_GRAPHS {
                found.push(named("empty", &[digest_value(digests[0])]));
            } else {
                let predicate_key = digest_value(predicate);
                found.push(named(
                    "out",
                    &[
                        graph_key.clone(),
                        predicate_key.clone(),
                        digest_value(subject),
                    ],
                ));
                found.push(named(
                    "in",
                    &[
                        graph_key.clone(),
                        predicate_key.clone(),
                        digest_value(object),
                    ],
                ));
                found.push(named("pred", &[graph_key, predicate_key]));
            }
            keys.extend(found.into_iter().map(|found| (found, ordinal)));
        }
    }

    /// The admission at `R11` of a `source_index` whose payload has verified, and the comparison
    /// of its postings at `R19` (P5-23g and P5-23h). A content record or payload that fails a
    /// check gives `malformed_value` and the frame is `opaque` with `malformed`, and the interval
    /// stays open; an admitted index keeps the fold state `not_content`, and a posting that a
    /// derivation of the covered records proves wrong gives `index_claim_failed` once.
    pub(super) fn source_index(
        &mut self,
        segment: &WireSegment<'_>,
        frame: &WireFrame<'_>,
        item: &WireItem,
        records: &mut Records,
    ) -> Result<FoldState, ResultError> {
        let (Ok(envelope), PayloadState::Verified(payload)) =
            (&frame.envelope, &frame.payload.state)
        else {
            return Err(ResultError::Unsupported(
                "a source index whose payload has not verified",
            ));
        };
        let admitted =
            check_content(envelope.content, self.summaries.ordinary).and_then(|content| {
                let end = self.summaries.source_ends[usize::try_from(content.family).unwrap_or(0)];
                if content.first < end {
                    return Err(crate::v2::HeaderError {
                        reason: crate::v2::MalformedReason::UnorderedOrRepeated,
                        offset: 0,
                    });
                }
                check_payload(payload, content.family, content.first, content.count)
                    .map(|postings| (content, postings))
            });
        let (content, postings) = match admitted {
            Ok(admitted) => admitted,
            Err(error) => return self.refuse(error, frame, item, records),
        };
        self.summaries.source_ends[usize::try_from(content.family).unwrap_or(0)] =
            content.first + content.count;
        let verdict = self.compare_postings(
            (segment, self.in_doubt(frame)),
            content.family,
            content.first..content.first + content.count,
            &postings,
        )?;
        if verdict == ClaimVerdict::Contradicted {
            let finding =
                SealedFinding::with_reason(frame.position, CLAIM_FAILED, SOURCE_INDEX_REASON);
            records
                .findings
                .push((CLAIM_STEP, super::positioned_finding(&finding, item)?));
        }
        self.totals.source_claims.push(SourceIndexClaim {
            segment: self.totals.ordinal,
            position: frame.position,
            family: content.family,
            verdict,
        });
        Ok(FoldState::NotContent)
    }

    /// Compare the postings with the keys that the covered frames give. A missing or an extra
    /// posting proves the claim false whatever else cannot be compared; only a complete equality
    /// verifies it, and none is complete beside a sealed or unknown ordinary frame or a lost item,
    /// which `lost` states, before the index (P5-23h).
    fn compare_postings(
        &mut self,
        (segment, lost): (&WireSegment<'_>, bool),
        family: u64,
        covered: std::ops::Range<u64>,
        postings: &Postings,
    ) -> Result<ClaimVerdict, ResultError> {
        let mut unknown = self.summaries.blocked || lost;
        let none = Keys::new();
        for ordinary in covered {
            let arrival = usize::try_from(ordinary)
                .ok()
                .and_then(|at| self.summaries.arrivals.get(at))
                .copied()
                .ok_or(ResultError::Unsupported(
                    "a source index whose interval holds no ordinary frame",
                ))?;
            let Some(derived) = self.derive(segment, &arrival, family)? else {
                unknown = true;
                continue;
            };
            if derived.contradicts(postings.get(&ordinary).unwrap_or(&none)) {
                return Ok(ClaimVerdict::Contradicted);
            }
            unknown |= !derived.undetermined.is_empty();
        }
        Ok(if unknown {
            ClaimVerdict::Unverified
        } else {
            ClaimVerdict::Verified
        })
    }
}

/// The record `S` of a suppression entry, with each leaf of tag 1 replaced by its digest `D`
/// (P5 4.7, family `suppression`); `digests` holds the digest of each leaf, the graph last.
fn entry_value(entry: &Entry, digests: &[[u8; 32]]) -> Value {
    let leaves = entry.leaves.len();
    let terms: Vec<Value> = digests[..leaves]
        .iter()
        .copied()
        .map(digest_value)
        .collect();
    let graph = match digests.get(leaves) {
        Some(&digest) => Value::Array(vec![Value::from(2), digest_value(digest)]),
        None => Value::Array(vec![Value::from(1)]),
    };
    let tag = Value::from(entry.kind as u64);
    let body = match entry.kind {
        Kind::Term | Kind::Reifier | Kind::Graph => terms[0].clone(),
        Kind::Quad | Kind::Annotation | Kind::ReifierBinding => {
            let mut body = terms;
            body.push(graph);
            Value::Array(body)
        }
        Kind::Blob => entry.blob.map_or(Value::Null, |(algorithm, digest)| {
            name_value(algorithm, &digest)
        }),
        Kind::Binding => Value::Array(vec![
            terms[0].clone(),
            entry.referent.as_ref().map_or(Value::Null, referent_value),
        ]),
    };
    Value::Array(vec![tag, body])
}
