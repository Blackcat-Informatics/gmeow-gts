// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Index grammar and the claims the wire reader can check (P5 §§4.1, 4.1a, 4.3).

use super::{
    frame::{is_closing_index, INDEX, PARITY, STRUCTURAL_INDEX, STRUCTURAL_REGISTRY_VERSION},
    payload::PayloadState,
    range::{decode_claim, Digest, Range},
    reader::{LinkState, WireFrame},
    Decoder, HeaderError, MalformedReason, REGISTRY_VERSION,
};

/// The outcome of checking one index frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IndexCheck {
    /// The position of the index frame.
    pub position: usize,
    /// The result of the check.
    pub outcome: IndexOutcome,
}

/// Wire-level index results. Fold-dependent claims require a content reader.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IndexOutcome {
    /// The index was read and its claims were checked.
    Checked(IndexWireClaims),
    /// The error offset is relative to the decoded payload.
    MalformedPayload(HeaderError),
    /// A later registry value in the payload at the given decoded offset.
    UnknownEnumeration {
        /// The offset of the unrecognised value.
        offset: usize,
    },
}

/// The claims that an index frame makes about the frames it covers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IndexWireClaims {
    /// Both the frame count and the claimed head match the prefix.
    pub head_matches: bool,
    /// Whether the root of the index matches the frames it covers.
    pub root_matches: bool,
    /// Whether the type runs of the index match the frames they cover.
    pub type_runs_match: bool,
}

enum PayloadError {
    Malformed(HeaderError),
    Unknown { offset: usize },
}

impl From<HeaderError> for PayloadError {
    fn from(error: HeaderError) -> Self {
        Self::Malformed(error)
    }
}

struct Registry {
    newer: bool,
    stopped: bool,
}

impl Registry {
    fn code(&self, cursor: &mut Decoder<'_>, last: u64) -> Result<u64, PayloadError> {
        let error = cursor.error(MalformedReason::UnregisteredValue);
        let code = cursor.uint()?;
        if code == 0 || (code > last && !self.newer) {
            return Err(error.into());
        }
        if code > last && !self.stopped {
            return Err(PayloadError::Unknown {
                offset: error.offset,
            });
        }
        Ok(code)
    }

    fn graph_name(&self, cursor: &mut Decoder<'_>) -> Result<(), PayloadError> {
        let error = cursor.error(MalformedReason::WrongLength);
        let fields = cursor.head(4)?;
        if fields == 0 {
            return Err(error.into());
        }
        match self.code(cursor, 2)? {
            tag @ 1..=2 if tag != fields => return Err(error.into()),
            1 => {}
            2 => {
                cursor.uint()?;
            }
            _ => {
                for _ in 1..fields {
                    cursor.closed_item()?;
                }
            }
        }
        Ok(())
    }
}

/// Read the payload of an index, or of a structural index, which has no `statistics` and no
/// `content_digest` field (P5 4.1a), and give the outcome of its type runs and its range root.
fn payload_claims<'a>(
    payload: &'a [u8],
    registry: &Registry,
    runs: &[(Option<u64>, u64)],
    structural: bool,
    top_type: u64,
) -> Result<(bool, &'a Digest), PayloadError> {
    let mut cursor = Decoder::new(payload, 0);
    cursor.record(if structural { 4 } else { 6 })?;
    let count = cursor.head(4)?;
    let mut runs_match = count == runs.len() as u64;
    for index in 0..count {
        cursor.record(2)?;
        let frame_type = registry.code(&mut cursor, top_type)?;
        let run = cursor.uint()?;
        runs_match &= usize::try_from(index)
            .ok()
            .and_then(|index| runs.get(index))
            == Some(&(Some(frame_type), run));
    }
    for _ in 0..cursor.head(4)? {
        cursor.record(2)?;
        registry.graph_name(&mut cursor)?;
        for _ in 0..cursor.head(4)? {
            cursor.record(4)?;
            registry.code(&mut cursor, PARITY)?;
            for _ in 0..3 {
                cursor.uint()?;
            }
        }
    }
    if !structural {
        cursor.record(4)?;
        for _ in 0..3 {
            cursor.uint()?;
        }
        for _ in 0..cursor.head(4)? {
            cursor.record(2)?;
            cursor.uint()?;
            cursor.uint()?;
        }
    }
    let root = cursor.fixed::<32>()?;
    if !structural {
        cursor.option(Decoder::fixed::<32>)?;
    }
    for _ in 0..cursor.head(4)? {
        cursor.record(3)?;
        cursor.fixed::<32>()?;
        cursor.uint()?;
        cursor.uint()?;
    }
    if cursor.offset != payload.len() {
        return Err(cursor.error(MalformedReason::WrongLength).into());
    }
    Ok((runs_match, root))
}

/// The payload of an index frame that the grammar can read: the decoded bytes and, for a payload
/// with an item deeper than the nesting bound, the offset of that item.
pub(super) struct IndexBytes<'a, 'b> {
    pub(super) content: &'a [u8],
    pub(super) payload: &'b [u8],
    pub(super) refused_at: Option<usize>,
    /// Whether the frame is a `structural_index`, whose payload has four fields.
    structural: bool,
}

/// The payload of `frame` when it is an index frame at the registry version `known` that the
/// reader holds for its segment, with a link that is not broken.
pub(super) fn index_bytes<'a, 'b>(
    frame: &'b WireFrame<'a>,
    known: u64,
) -> Option<IndexBytes<'a, 'b>> {
    let envelope = frame.envelope.as_ref().ok()?;
    if !is_closing_index(Some(envelope.frame_type), known) || frame.link.state == LinkState::Broken
    {
        return None;
    }
    let (payload, refused_at) = match &frame.payload.state {
        PayloadState::Verified(payload) => (payload.as_ref(), None),
        PayloadState::Deep { payload, offset } => (payload.as_ref(), Some(*offset)),
        PayloadState::Damaged(_) | PayloadState::Unchecked(_) => return None,
    };
    Some(IndexBytes {
        content: envelope.content,
        payload,
        refused_at,
        structural: envelope.frame_type != INDEX,
    })
}

pub(super) struct IndexPrefix {
    registry: Registry,
    /// The highest frame type that the reader holds for the segment; a type run may name it.
    top_type: u64,
    head: Digest,
    runs: Vec<(Option<u64>, u64)>,
}

impl IndexPrefix {
    /// Build the prefix of a segment declared at `registry_version` and read at `known`, the
    /// registry version the reader holds for it (P1 2.7).
    pub(super) fn new(registry_version: u64, known: u64, opener: Digest) -> Self {
        Self {
            registry: Registry {
                newer: registry_version > REGISTRY_VERSION,
                stopped: false,
            },
            top_type: if known >= STRUCTURAL_REGISTRY_VERSION {
                STRUCTURAL_INDEX
            } else {
                PARITY
            },
            head: opener,
            runs: Vec::new(),
        }
    }

    /// Check an index frame. A payload with an item deeper than the nesting bound gives its
    /// outcome only when the grammar fails strictly before that item, over the bytes before it
    /// (P1 6.3a, "Shallow findings"); otherwise the frame is refused and `None` is returned.
    pub(super) fn check(
        &self,
        position: usize,
        index: &IndexBytes<'_, '_>,
        range: &Range,
    ) -> Result<Option<IndexCheck>, HeaderError> {
        let (count, head) = decode_claim(index.content)?;
        let readable = &index.payload[..index.refused_at.unwrap_or(index.payload.len())];
        let claims = payload_claims(
            readable,
            &self.registry,
            &self.runs,
            index.structural,
            self.top_type,
        );
        let outcome = match (claims, index.refused_at) {
            (Ok((type_runs_match, root)), None) => IndexOutcome::Checked(IndexWireClaims {
                head_matches: count == range.ordinary_count() && *head == self.head,
                root_matches: *root == range.root(),
                type_runs_match,
            }),
            (Err(PayloadError::Malformed(error)), refused)
                if refused.is_none_or(|refused| error.offset < refused) =>
            {
                IndexOutcome::MalformedPayload(error)
            }
            (Err(PayloadError::Unknown { offset }), refused)
                if refused.is_none_or(|refused| offset < refused) =>
            {
                IndexOutcome::UnknownEnumeration { offset }
            }
            _ => return Ok(None),
        };
        Ok(Some(IndexCheck { position, outcome }))
    }

    pub(super) fn observe(&mut self, frame: &WireFrame<'_>) {
        self.registry.stopped |= frame.unknown_type_stops_fold;
        if let Some(identifier) = frame.link.effective_identifier {
            self.head = identifier;
            match self.runs.last_mut() {
                Some((kind, length)) if *kind == frame.frame_type => *length += 1,
                _ => self.runs.push((frame.frame_type, 1)),
            }
        }
    }
}
