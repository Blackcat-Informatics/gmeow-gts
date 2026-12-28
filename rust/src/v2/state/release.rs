// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Admission of an immutable release prefix and resolution of its named assets (P12 section 10,
//! step 2).

use std::collections::{HashMap, HashSet};

use ciborium::value::Value;

use super::{
    error::{require, Result, StateError},
    handoff::{Charge, FileAdmission, Trust, Verdict, View, Work},
    image::{fields, list, number, octets, record, Pin},
    slots::Resource,
};
use crate::v2::{
    attachments::{decode_pack, unit_digest, BLOB},
    payload::PayloadState,
    rdf::{decode_terms, WireTerm},
    reader::Authenticity,
    reader::{read_wire_with_inputs, Dispatch, LinkState, ReadCapacity},
    sealing::{InnerFrame, SealedOutcome, SealingInput, KEYS, SEALED},
    signature::{KeyInputs, SignatureStatus},
};

/// The frame type `commit`.
const COMMIT: u64 = 14;
/// The closing index frame types, `index` and `structural_index`.
const CLOSING: [u64; 2] = [15, 21];
/// The frame types of the inner records that a release carries.
const TERMS: u64 = 1;
const BINDINGS: u64 = 6;
const PACK: u64 = 13;
/// The registry version that the verifier declares for a release read.
const REGISTRY: u64 = 3;

/// What the layout of a release needs from its read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReleaseRead {
    tail_indexes_only: bool,
}

impl ReleaseRead {
    pub(super) const fn tail_indexes_only(self) -> bool {
        self.tail_indexes_only
    }
}

/// An admitted release: its read, the assets that its names resolve to, and whether every
/// required asset was available.
#[derive(Clone, Debug)]
pub struct Release {
    /// The facts of the read that the layout of the release needs.
    pub read: ReleaseRead,
    /// Each resolved asset body by its pin.
    pub assets: HashMap<Pin, Vec<u8>>,
    /// `Verified`, or the first cause of an unavailable asset: `Opaque`, `Unavailable` or
    /// `Incomplete`.
    pub completeness: Verdict,
}

/// A binding of a term to a blob: the term id and the digest of an algorithm `1` blob.
type Binding = (Option<u64>, Option<[u8; 32]>);

fn bindings(payload: &[u8]) -> Result<Vec<Binding>> {
    let entries = record(payload)?;
    let mut bound = Vec::new();
    for entry in list(&entries)? {
        let [leaf, referent] = fields::<2>(entry)?;
        let term = match leaf {
            Value::Array(items) => match items.as_slice() {
                [tag, id] if number(tag, u64::MAX)? == 1 => Some(number(id, u64::MAX)?),
                _ => None,
            },
            _ => return Err(StateError::Invalid("binding leaf")),
        };
        let blob = match referent {
            Value::Array(items) => match items.as_slice() {
                [tag, reference] if number(tag, u64::MAX)? == 1 => {
                    let [algorithm, digest] = fields::<2>(reference)?;
                    (number(algorithm, u64::MAX)? == 1)
                        .then(|| octets(digest))
                        .transpose()?
                }
                _ => None,
            },
            _ => return Err(StateError::Invalid("binding referent")),
        };
        bound.push((term, blob));
    }
    Ok(bound)
}

/// The first failure, if any, of the clear frames and the opened frames of the segment.
fn check_wire(read: &crate::v2::reader::WireRead<'_>, length: usize) -> Result<()> {
    require(
        read.stop.is_none() && read.prefix_failure.is_none() && read.sealing_refused.is_none(),
    )?;
    require(read.dispatch == Some(Dispatch::SecondGeneration) && read.segments.len() == 1)?;
    let segment = &read.segments[0];
    require(segment.end_offset == length && segment.framing_failure.is_none())?;
    require(segment.resync_refusal.is_none() && segment.resumptions.is_empty())?;
    require(segment.closing_findings.is_empty() && segment.closing_grammar.is_empty())?;
    require(segment.parity_findings.is_empty() && segment.sealed_findings.is_empty())?;
    require(segment.commits.is_ok())
}

/// Require a valid, trusted, authenticated signature on the commit.
fn check_authentication(
    segment: &crate::v2::reader::WireSegment<'_>,
    commit: &crate::v2::reader::WireFrame<'_>,
    position: usize,
    trust: &Trust,
) -> Result<()> {
    require(
        segment.authenticity == Authenticity::Authenticated
            && segment.authenticated_positions.contains(&position),
    )?;
    require(commit.signatures.iter().any(|signature| {
        signature.status == SignatureStatus::Valid
            && trust.trusted.contains(&signature.key_id)
            && signature.authenticated
    }))
}

/// Read the immutable prefix and resolve every required asset by its IRI.
///
/// The read declares registry version 3. It requires a valid, trusted, authenticated signature
/// on the last commit, a complete sealed view and no finding. An asset that the `view` hides,
/// omits or denies is reported by its cause in the verdict, in the order `Opaque`,
/// `Unavailable`, `Incomplete`.
///
/// # Errors
///
/// Returns [`StateError::Invalid`] when the release or a required asset is not as the
/// admission states, and [`StateError::Capacity`] when a charge or the read capacity refuses.
pub fn admit_release(
    raw: &[u8],
    admission: &FileAdmission,
    trust: &Trust,
    view: &View,
    capacity: ReadCapacity,
    work: &mut Work,
) -> Result<Release> {
    let prefix = raw
        .get(..admission.immutable_length)
        .ok_or(StateError::Invalid("invalid state record"))?;
    work.debit(Charge::InputBytes, prefix.len() as u64)?;
    let capacity = ReadCapacity {
        registry_version: REGISTRY,
        ..capacity
    };
    let inputs = KeyInputs {
        trusted_keys: &trust.trusted,
        held_keys: std::slice::from_ref(&trust.key),
        sealing: SealingInput {
            segment_keys: std::slice::from_ref(&admission.segment_key),
            recipient_keys: &[],
        },
    };
    let read =
        read_wire_with_inputs(prefix, capacity, &inputs, u64::MAX, None).map_err(|_cause| {
            StateError::Capacity {
                resource: "release capacity",
                requested: 0,
            }
        })?;
    check_wire(&read, prefix.len())?;
    let segment = &read.segments[0];
    let mut folded = Vec::new();
    let mut tail_indexes_only = true;
    let commit_position = segment
        .commits
        .as_ref()
        .ok()
        .and_then(|report| report.last_valid_position);
    for frame in &segment.frames {
        let envelope = frame
            .envelope
            .as_ref()
            .map_err(|_cause| StateError::Invalid("frame envelope"))?;
        require(frame.link.state == LinkState::Linked)?;
        require(
            matches!(frame.payload.state, PayloadState::Verified(_))
                && frame.payload.typed_failure.is_none(),
        )?;
        if commit_position.is_some_and(|position| frame.position > position)
            && !CLOSING.contains(&envelope.frame_type)
        {
            tail_indexes_only = false;
        }
        match (envelope.frame_type, &frame.sealed) {
            (
                KEYS,
                Some(SealedOutcome::KeysApplied {
                    recipient_findings: false,
                }),
            ) => {}
            (SEALED, Some(SealedOutcome::Opened(inner))) if inner.unfolded.is_none() => {
                folded.push((frame.position, inner));
            }
            (KEYS | SEALED, _) => return Err(StateError::Invalid("incomplete sealed view")),
            (other, _) if other == COMMIT || CLOSING.contains(&other) => {}
            _ => return Err(StateError::Invalid("unsupported release content")),
        }
    }
    let position = commit_position.ok_or(StateError::Invalid("missing commit"))?;
    let commit = segment
        .frames
        .iter()
        .find(|frame| frame.position == position)
        .ok_or(StateError::Invalid("missing commit"))?;
    require(commit.link.effective_identifier == Some(admission.release))?;
    check_authentication(segment, commit, position, trust)?;
    let (names, members) = resolve(&folded, position)?;
    let (assets, completeness) = bind_assets(admission, view, work, &names, &members)?;
    Ok(Release {
        read: ReleaseRead { tail_indexes_only },
        assets,
        completeness,
    })
}

type Names = HashMap<String, HashSet<[u8; 32]>>;
type Members = HashMap<[u8; 32], Vec<u8>>;

/// Binds each asset of `admission` to its blob member and judges the completeness of the set.
fn bind_assets(
    admission: &FileAdmission,
    view: &View,
    work: &mut Work,
    names: &Names,
    members: &Members,
) -> Result<(HashMap<Pin, Vec<u8>>, Verdict)> {
    let mut assets = HashMap::new();
    let mut blocked = Vec::new();
    for (suffix, pin) in &admission.assets {
        work.debit(Charge::References, 1)?;
        let bound = names.get(&format!("{}{suffix}", admission.namespace));
        if view.hidden.contains(&pin.digest) {
            blocked.push(Verdict::Opaque);
        } else if view.denied.contains(&pin.digest) {
            blocked.push(Verdict::Unavailable);
        } else if view.omitted.contains(&pin.digest) || bound.is_none_or(HashSet::is_empty) {
            blocked.push(Verdict::Incomplete);
        } else if bound != Some(&HashSet::from([pin.digest])) || !members.contains_key(&pin.digest)
        {
            return Err(StateError::Invalid("asset"));
        } else if let Some(body) = members.get(&pin.digest) {
            work.debit(Charge::DecodedBytes, body.len() as u64)?;
            work.meter
                .debit(&[(Resource::Hashed, body.len() as u64), (Resource::Crypto, 1)])?;
            require(body.len() as u64 == pin.size && unit_digest(body) == pin.digest)?;
            assets.insert(*pin, body.clone());
        }
    }
    let completeness = [Verdict::Opaque, Verdict::Unavailable, Verdict::Incomplete]
        .into_iter()
        .find(|cause| blocked.contains(cause))
        .unwrap_or(Verdict::Verified);
    Ok((assets, completeness))
}

/// The IRIs bound to blobs, and the blob members declared before the commit at `commit`.
fn resolve(folded: &[(usize, &InnerFrame)], commit: usize) -> Result<(Names, Members)> {
    let mut iris: HashMap<u64, String> = HashMap::new();
    let mut next = 0_u64;
    let mut formed = 0_u64;
    let mut names: Names = HashMap::new();
    let mut members: Members = HashMap::new();
    for (position, inner) in folded {
        match inner.frame_type {
            Some(TERMS) => {
                let terms =
                    decode_terms(&inner.content, &inner.payload, next, &mut formed, u64::MAX)
                        .map_err(|_cause| StateError::Invalid("terms frame"))?;
                for term in terms {
                    if let WireTerm::Iri(text) = term {
                        let text = String::from_utf8(text)
                            .map_err(|_cause| StateError::Invalid("iri text"))?;
                        iris.insert(next, text);
                    }
                    next += 1;
                }
            }
            Some(BINDINGS) => {
                for (term, blob) in bindings(&inner.payload)? {
                    if let (Some(id), Some(digest)) = (term, blob) {
                        if let Some(text) = iris.get(&id) {
                            names.entry(text.clone()).or_default().insert(digest);
                        }
                    }
                }
            }
            Some(PACK) => {
                let units = decode_pack(&inner.content, &inner.payload)
                    .map_err(|_cause| StateError::Invalid("pack frame"))?;
                if *position < commit {
                    for unit in units.into_iter().filter(|unit| unit.kind == BLOB) {
                        members.insert(unit.reference.digest, unit.bytes.to_vec());
                    }
                }
            }
            None => {}
            Some(_) => return Err(StateError::Invalid("unsupported release content")),
        }
    }
    Ok((names, members))
}
