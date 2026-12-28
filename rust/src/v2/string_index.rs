// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The unit substring indexes of P5 4.6 and the substring probe of P7 3.9b over their filters.
//!
//! A `string_index` frame binds a `binary_fuse16_w11` filter to one unit: a blob or chunk frame,
//! or a member of a pack. [`WireSegment::string_indexes`] admits the indexes of a segment in
//! order and compares each with the retained occurrence it names (P5-23f). [`select_string_index`]
//! decides one literal against a verified index without reading the target body.

use std::collections::BTreeSet;

use super::{
    attachments::{decode_attachment, decode_pack, unit_digest, BLOB, CHUNK, PACK},
    frame::{holds_string_index, Frame, STRING_INDEX},
    reader::{ItemKind, LinkState, PayloadState, WireFrame, WireRead, WireSegment},
    Decoder, HeaderError, MalformedReason,
};

const BLAKE3_256: u64 = 1;
const BINARY_FUSE16_W11: u64 = 1;
/// The `summary_law` code `exclusion_attested` (P2 section 9b).
const EXCLUSION_ATTESTED: u64 = 2;
const MIN_SEGMENT: u64 = 4;
const MAX_SEGMENT: u64 = 262_144;
const WINDOW: usize = 16;
const WINDOW_GRAMS: usize = 11;
/// The last frame type that a comparison knows: a target of a later type cannot be compared.
const LAST_COMPARABLE_FRAME_TYPE: u64 = 26;

fn mix(value: u64, shifts: [u32; 3], multipliers: [u64; 2]) -> u64 {
    let value = (value ^ (value >> shifts[0])).wrapping_mul(multipliers[0]);
    let value = (value ^ (value >> shifts[1])).wrapping_mul(multipliers[1]);
    value ^ (value >> shifts[2])
}

fn rank(key: u64) -> u64 {
    mix(
        key,
        [30, 27, 31],
        [0xBF58_476D_1CE4_E5B9, 0x94D0_49BB_1331_11EB],
    )
}

/// The key of the gram of `size` bytes that begins at `start`: its size in the top 16 bits and its
/// bytes, most significant first, below. The caller keeps `start + size` within `data`.
fn gram(data: &[u8], start: usize, size: usize) -> u64 {
    let bytes = data[start..start + size]
        .iter()
        .fold(0_u64, |bytes, byte| (bytes << 8) | u64::from(*byte));
    ((size as u64) << 48) | bytes
}

/// The distinct unit keys of `data` in ascending order (P5-23e): the overlapping three-byte grams
/// and, for each complete 16-byte window, the least of its eleven six-byte grams by `(rank, key)`.
#[must_use]
pub fn unit_keys(data: &[u8]) -> Vec<u64> {
    let mut keys: BTreeSet<u64> = (0..data.len().saturating_sub(2))
        .map(|start| gram(data, start, 3))
        .collect();
    if data.len() >= WINDOW {
        let ranked: Vec<(u64, u64)> = (0..data.len() - 5)
            .map(|start| {
                let key = gram(data, start, 6);
                (rank(key), key)
            })
            .collect();
        keys.extend(
            ranked
                .windows(WINDOW_GRAMS)
                .filter_map(|window| window.iter().min())
                .map(|&(_, key)| key),
        );
    }
    keys.into_iter().collect()
}

/// The number of filter tests that a literal of `length` bytes needs (P7 3.9b).
#[must_use]
pub fn probe_count(length: u64) -> u64 {
    length.saturating_sub(2) + length.saturating_sub(15)
}

/// A `binary_fuse16_w11` filter over the keys of one unit (P5-23d).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UnitFilter<'a> {
    seed: u64,
    segment_length: u64,
    segment_count: u64,
    fingerprints: &'a [u8],
}

impl UnitFilter<'_> {
    /// Test one key with the P5-23d lookup.
    #[must_use]
    pub fn contains(&self, key: u64) -> bool {
        let length = self.segment_length;
        let hash = mix(
            key.wrapping_add(self.seed),
            [33, 33, 33],
            [0xFF51_AFD7_ED55_8CCD, 0xC4CE_B9FE_1A85_EC53],
        );
        // INVARIANT: `check_payload` bounds `segment_count * segment_length` by 2^32 and the
        // fingerprints hold `(segment_count + 2) * segment_length` slots, so each of the three
        // slots below lies inside the fingerprints.
        let first =
            u64::try_from((u128::from(hash) * u128::from(self.segment_count * length)) >> 64)
                .unwrap_or(0);
        let second = (first + length) ^ ((hash >> 18) & (length - 1));
        let third = (first + 2 * length) ^ (hash & (length - 1));
        let slot = |index: u64| {
            let at = usize::try_from(index)
                .unwrap_or(usize::MAX)
                .saturating_mul(2);
            self.fingerprints.get(at..at + 2).map_or(0, |bytes| {
                u64::from(u16::from_le_bytes([bytes[0], bytes[1]]))
            })
        };
        (slot(first) ^ slot(second) ^ slot(third)) == ((hash ^ (hash >> 32)) & 0xFFFF)
    }
}

/// Check the P5-23d grammar of a decoded `string_index` payload.
///
/// No count is trusted for an allocation: the fingerprints are a view of the payload.
///
/// # Errors
///
/// Returns the first malformed field: `out_of_range` for a segment length that is not a power of
/// two from 4 to 262144 or a count that the length cannot hold, and `wrong_length` for a
/// fingerprint string of another size or for trailing bytes.
pub fn check_payload(payload: &[u8]) -> Result<UnitFilter<'_>, HeaderError> {
    let mut cursor = Decoder::new(payload, 0);
    cursor.record(4)?;
    let seed = cursor.uint()?;
    let start = cursor.offset;
    let length = cursor.uint()?;
    if !(MIN_SEGMENT..=MAX_SEGMENT).contains(&length) || length & (length - 1) != 0 {
        return Err(HeaderError {
            reason: MalformedReason::OutOfRange,
            offset: start,
        });
    }
    let start = cursor.offset;
    let count = cursor.positive()?;
    if count > u64::from(u32::MAX) / length - 2 {
        return Err(HeaderError {
            reason: MalformedReason::OutOfRange,
            offset: start,
        });
    }
    let start = cursor.offset;
    let fingerprints = cursor.byte_string(None)?;
    if fingerprints.len() as u64 != 2 * (count + 2) * length {
        return Err(HeaderError {
            reason: MalformedReason::WrongLength,
            offset: start,
        });
    }
    cursor.end()?;
    Ok(UnitFilter {
        seed,
        segment_length: length,
        segment_count: count,
        fingerprints,
    })
}

/// The binding of a `string_index` to its target occurrence (P1 3.2 and P5 4.6).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StringIndexContent {
    /// The ordinal of the target among the ordinary frames of the segment.
    pub target_position: u64,
    /// The index of the target in a pack, or `None` for a blob or chunk frame.
    pub member: Option<u64>,
    /// The algorithm code and digest that name the unit.
    pub name: (u64, Vec<u8>),
    /// The length of the unit in bytes.
    pub length: u64,
    /// The `string_index_scheme` code.
    pub scheme: u64,
    /// The `summary_law` code.
    pub law: u64,
}

impl StringIndexContent {
    /// The order of the binding (P5-23d): absent members precede present ones.
    fn order(&self) -> (u64, Option<u64>) {
        (self.target_position, self.member)
    }
}

/// Check the content values of a `string_index` in field order.
///
/// # Errors
///
/// Returns `unregistered_value` for an algorithm, scheme or law code that is not registered.
pub fn check_content(content: &[u8]) -> Result<StringIndexContent, HeaderError> {
    let mut cursor = Decoder::new(content, 0);
    cursor.record(6)?;
    let target_position = cursor.uint()?;
    let member = cursor.option(Decoder::uint)?;
    cursor.record(2)?;
    let algorithm = cursor.code(BLAKE3_256)?;
    let digest = cursor.fixed::<32>()?.to_vec();
    let length = cursor.uint()?;
    let scheme = cursor.code(BINARY_FUSE16_W11)?;
    let law = cursor.code(EXCLUSION_ATTESTED)?;
    Ok(StringIndexContent {
        target_position,
        member,
        name: (algorithm, digest),
        length,
        scheme,
        law,
    })
}

/// The verdict of the comparison of an index with its target (P5-23f).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verdict {
    /// The target is retained, its digest holds and every key of its body is in the filter.
    Verified,
    /// The target cannot be compared: it is not retained or the read is in doubt.
    Unverified,
    /// The binding or the filter does not agree with the target.
    Contradicted,
}

/// One admitted index with the verdict of its comparison.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StringIndex<'a> {
    /// The position of the index frame in its segment.
    pub position: usize,
    /// The number of ordinary frames before the index.
    pub ordinary: u64,
    /// The effective identifier of the index frame.
    pub identifier: [u8; 32],
    /// The binding of the index.
    pub content: StringIndexContent,
    /// The filter of the index.
    pub filter: UnitFilter<'a>,
    /// The verdict of the comparison.
    pub status: Verdict,
}

/// A `string_index` frame that was read but not admitted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StringIndexFault {
    /// The position of the frame in its segment.
    pub position: usize,
    /// The malformed value and its offset in the content or the payload.
    pub error: HeaderError,
}

/// The string indexes of one segment (P5 4.6).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct StringIndexRead<'a> {
    /// The admitted indexes in frame order.
    pub indexes: Vec<StringIndex<'a>>,
    /// The frames whose content or payload is malformed, and the frames whose bindings are
    /// unordered or repeated, in frame order.
    pub faults: Vec<StringIndexFault>,
}

/// A decoded unit that a string index can name.
struct Member<'a> {
    kind: u64,
    digest: [u8; 32],
    body: &'a [u8],
}

/// The units of an ordinary frame, retained for later comparison: one for a blob or chunk and the
/// members of a pack.
fn units<'a>(frame: &'a WireFrame<'_>) -> Option<(bool, Vec<Member<'a>>)> {
    let (Ok(envelope), PayloadState::Verified(bytes)) = (&frame.envelope, &frame.payload.state)
    else {
        return None;
    };
    if frame.link.state == LinkState::Broken {
        return None;
    }
    let attachment =
        |kind, content: &[u8], bytes: &'a [u8]| decode_attachment(kind, content, bytes).ok();
    let members = |frame: &Frame<'_>, bytes: &'a [u8]| match frame.frame_type {
        CHUNK | BLOB => {
            attachment(frame.frame_type, frame.content, bytes).map(|unit| (false, vec![unit]))
        }
        PACK => decode_pack(frame.content, bytes)
            .ok()
            .map(|members| (true, members)),
        _ => None,
    };
    let (pack, attached) = members(envelope, bytes)?;
    Some((
        pack,
        attached
            .into_iter()
            .map(|unit| Member {
                kind: unit.kind,
                digest: unit.reference.digest,
                body: unit.bytes,
            })
            .collect(),
    ))
}

impl WireSegment<'_> {
    /// Admit the `string_index` frames of the segment in order and compare each with the occurrence
    /// it names (P5 4.6 and P5-23f), for a reader of registry version `reader`.
    ///
    /// A segment or reader below registry version 3 holds no `string_index` frame type, so the
    /// result is empty. Every comparison needs no read beyond the retained frames of the segment.
    #[must_use]
    pub fn string_indexes(&self, reader: u64) -> StringIndexRead<'_> {
        let mut result = StringIndexRead::default();
        let (registry, _) = self.opener.state();
        if !holds_string_index(registry, reader) {
            return result;
        }
        // The ordinary positions are unknown from the first lost item on.
        let gap = self
            .items
            .iter()
            .position(|item| {
                matches!(
                    item.kind,
                    ItemKind::Malformed(_)
                        | ItemKind::Unknown(_)
                        | ItemKind::Unchecked
                        | ItemKind::DamagedRegion
                )
            })
            .unwrap_or(self.items.len());
        let mut last: Option<(u64, Option<u64>)> = None;
        // The ordinary frames so far, as indexes into `frames`.
        let mut ordinary: Vec<&WireFrame<'_>> = Vec::new();
        for frame in &self.frames {
            if frame.transparent {
                continue;
            }
            let Some(identifier) = frame.link.effective_identifier else {
                continue;
            };
            if frame.frame_type == Some(STRING_INDEX) {
                Self::admit(frame, identifier, &ordinary, gap, &mut last, &mut result);
            }
            ordinary.push(frame);
        }
        result
    }

    fn admit<'f>(
        frame: &'f WireFrame<'_>,
        identifier: [u8; 32],
        ordinary: &[&'f WireFrame<'_>],
        gap: usize,
        last: &mut Option<(u64, Option<u64>)>,
        result: &mut StringIndexRead<'f>,
    ) {
        let (Ok(envelope), PayloadState::Verified(payload)) =
            (&frame.envelope, &frame.payload.state)
        else {
            return;
        };
        if frame.link.state == LinkState::Broken {
            return;
        }
        let fault = |error| StringIndexFault {
            position: frame.position,
            error,
        };
        let content = match check_content(envelope.content) {
            Ok(content) => content,
            Err(error) => {
                result.faults.push(fault(error));
                return;
            }
        };
        let filter = match check_payload(payload) {
            Ok(filter) => filter,
            Err(error) => {
                result.faults.push(fault(error));
                return;
            }
        };
        let order = content.order();
        if last.is_some_and(|last| order <= last) {
            result.faults.push(fault(HeaderError {
                reason: MalformedReason::UnorderedOrRepeated,
                offset: 0,
            }));
            return;
        }
        *last = Some(order);
        let status = compare(&content, &filter, ordinary, (gap, frame.position));
        result.indexes.push(StringIndex {
            position: frame.position,
            ordinary: ordinary.len() as u64,
            identifier,
            content,
            filter,
            status,
        });
    }
}

/// Compare the index at the position `index` with its retained target occurrence (P5-23f). A target
/// that a lost item at the position `gap` may have moved or held cannot be compared, and neither
/// can one of a type that the reader does not know.
fn compare(
    binding: &StringIndexContent,
    filter: &UnitFilter<'_>,
    ordinary: &[&WireFrame<'_>],
    (gap, index): (usize, usize),
) -> Verdict {
    let Some(target) = usize::try_from(binding.target_position)
        .ok()
        .and_then(|at| ordinary.get(at))
    else {
        return if gap < index {
            Verdict::Unverified
        } else {
            Verdict::Contradicted
        };
    };
    let known = |kind: &u64| *kind <= LAST_COMPARABLE_FRAME_TYPE;
    let Some(kind) = target
        .frame_type
        .filter(known)
        .filter(|_| target.position < gap)
    else {
        return Verdict::Unverified;
    };
    match (kind, binding.member) {
        (CHUNK | BLOB, None) | (PACK, Some(_)) => {}
        _ => return Verdict::Contradicted,
    }
    let Some((pack, members)) = units(target) else {
        return Verdict::Unverified;
    };
    let member = match (pack, binding.member) {
        (true, Some(index)) => match usize::try_from(index).ok().and_then(|at| members.get(at)) {
            Some(member) => member,
            None => return Verdict::Contradicted,
        },
        (false, None) => match members.first() {
            Some(member) => member,
            None => return Verdict::Unverified,
        },
        _ => return Verdict::Unverified,
    };
    if !matches!(member.kind, CHUNK | BLOB) {
        return Verdict::Contradicted;
    }
    if unit_digest(member.body) != member.digest {
        return Verdict::Unverified;
    }
    if binding.name != (BLAKE3_256, member.digest.to_vec())
        || binding.length != member.body.len() as u64
    {
        return Verdict::Contradicted;
    }
    if unit_keys(member.body)
        .iter()
        .all(|&key| filter.contains(key))
    {
        Verdict::Verified
    } else {
        Verdict::Contradicted
    }
}

/// The decision of a substring probe (P7 3.9b).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    /// The unit holds no occurrence of the literal, on the attested filter of a signer.
    Exclude,
    /// Every key of the literal is in the filter.
    Possible,
    /// The index decides nothing about the literal.
    Unknown,
}

/// Decide one literal against a verified index (P7 3.9b rules 1 to 4): `signer` is whether a
/// qualifying signature authenticates the index. Return the decision and whether the identifier of
/// the index is reported.
#[must_use]
pub fn probe(
    index: &StringIndex<'_>,
    literal: &[u8],
    probe_limit: u64,
    literal_limit: u64,
    signer: bool,
) -> (Decision, bool) {
    let count = literal.len() as u64;
    if index.status != Verdict::Verified
        || count < 3
        || count > literal_limit
        || probe_limit < probe_count(count)
    {
        return (Decision::Unknown, false);
    }
    if unit_keys(literal)
        .iter()
        .all(|&key| index.filter.contains(key))
    {
        return (Decision::Possible, true);
    }
    if index.content.law == EXCLUSION_ATTESTED && signer {
        return (Decision::Exclude, true);
    }
    (Decision::Unknown, true)
}

/// The occurrence that a probe names (P7 3.9b): a position among the ordinary frames, an optional
/// member of a pack, and the name and length of the unit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StringTarget {
    /// The ordinal of the target among the ordinary frames of the segment.
    pub position: u64,
    /// The index of the target in a pack, or `None` for a blob or chunk frame.
    pub member: Option<u64>,
    /// The algorithm code and digest that name the unit.
    pub name: (u64, Vec<u8>),
    /// The length of the unit in bytes.
    pub length: u64,
}

/// The plan that a probe selects (P7 3.9b).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StringPlan {
    /// The decision.
    pub decision: Decision,
    /// The identifier of the index that decided, when the plan reports one.
    pub index: Option<[u8; 32]>,
    /// The key identifier of the signer of an `exclude` decision.
    pub signer: Option<[u8; 32]>,
}

/// Probe one occurrence with the retained evidence of a read (P7 3.9b).
///
/// `data` must be the bytes that `read` is of; any other bytes decide nothing. `literal_limit` is
/// the decoded-bytes-per-frame limit of the read. No target body is read, no signature is checked
/// and no key outside the evidence is used.
#[must_use]
pub fn select_string_index(
    data: &[u8],
    read: &WireRead<'_>,
    segment: usize,
    target: &StringTarget,
    literal: &[u8],
    probe_limit: u64,
    literal_limit: u64,
) -> StringPlan {
    let unknown = StringPlan {
        decision: Decision::Unknown,
        index: None,
        signer: None,
    };
    let Some(wire) = read.segments.get(segment) else {
        return unknown;
    };
    if data != read.input {
        return unknown;
    }
    let found = wire.string_indexes(read.reader_registry);
    for index in &found.indexes {
        if index.content.target_position != target.position || index.content.member != target.member
        {
            continue;
        }
        if index.content.name != target.name || index.content.length != target.length {
            return unknown;
        }
        let signer = wire
            .frames
            .iter()
            .flat_map(|frame| &frame.signatures)
            .find(|signature| {
                signature.authenticated
                    && signature.coverage_first == 0
                    && signature.coverage_end > index.ordinary
            })
            .map(|signature| signature.key_id);
        let (decision, reported) =
            probe(index, literal, probe_limit, literal_limit, signer.is_some());
        return StringPlan {
            decision,
            index: reported.then_some(index.identifier),
            signer: signer.filter(|_| decision == Decision::Exclude),
        };
    }
    unknown
}
