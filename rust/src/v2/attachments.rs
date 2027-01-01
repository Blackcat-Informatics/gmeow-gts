// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

use std::collections::HashSet;

use super::{
    index::before_stop,
    payload::PayloadState,
    reader::{LinkState, WireFrame},
    Decoder, HeaderError,
    MalformedReason::{InconsistentCounts, OutOfRange, UnregisteredValue, WrongLength},
};

pub(super) const UNIT_CONTEXT: &str = "gts2 unit";
pub(super) const CHUNK: u64 = 8;
pub(super) const BLOB: u64 = 9;
pub(super) const RECIPE: u64 = 10;
pub(super) const VALUE: u64 = 11;
pub(super) const EXTERNAL: u64 = 12;
pub(super) const PACK: u64 = 13;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct Reference {
    pub digest: [u8; 32],
    pub length: u64,
}

pub(super) fn unit_digest(bytes: &[u8]) -> [u8; 32] {
    blake3::derive_key(UNIT_CONTEXT, bytes)
}

pub(super) struct Attachment<'a> {
    pub kind: u64,
    pub reference: Reference,
    pub bytes: &'a [u8],
    /// The offset of `bytes` in the decoded payload of the frame: `0` for a frame, the start of
    /// the body of a member of a pack.
    pub offset: usize,
    pub entries: Vec<Reference>,
    /// The media type that a `blob` or `recipe` declaration states.
    pub media_type: Option<String>,
}

struct Fields {
    kind: u64,
    digest: [u8; 32],
    length: u64,
    entries: u64,
    media_type: Option<String>,
}

impl Fields {
    fn read(cursor: &mut Decoder<'_>, kind: u64) -> Result<Self, HeaderError> {
        let arity = match kind {
            CHUNK => 1,
            BLOB => 2,
            RECIPE => 4,
            VALUE => 3,
            _ => return Err(cursor.error(UnregisteredValue)),
        };
        cursor.record(arity)?;
        let digest = *cursor.fixed::<32>()?;
        let length = if kind >= RECIPE { cursor.uint()? } else { 0 };
        let media_type = if matches!(kind, BLOB | RECIPE) {
            cursor.option(Decoder::text)?.map(str::to_owned)
        } else {
            None
        };
        let entries = if kind >= RECIPE { cursor.uint()? } else { 0 };
        Ok(Self {
            kind,
            digest,
            length,
            entries,
            media_type,
        })
    }

    fn attach(self, bytes: &[u8], offset: usize) -> Result<Attachment<'_>, HeaderError> {
        let Self {
            kind,
            digest,
            length,
            entries,
            media_type,
        } = self;
        if kind == CHUNK && bytes.is_empty() {
            return Err(HeaderError {
                reason: OutOfRange,
                offset,
            });
        }
        let (length, entries) = if kind <= BLOB {
            (bytes.len() as u64, Vec::new())
        } else {
            let minimum = if kind == RECIPE { 2 } else { 1 };
            let entries =
                read_entries(bytes, entries, length, minimum).map_err(|error| HeaderError {
                    offset: offset + error.offset,
                    ..error
                })?;
            (length, entries)
        };
        Ok(Attachment {
            kind,
            reference: Reference { digest, length },
            bytes,
            offset,
            entries,
            media_type,
        })
    }
}

fn read_entries(
    bytes: &[u8],
    expected: u64,
    length: u64,
    minimum: u64,
) -> Result<Vec<Reference>, HeaderError> {
    let mut cursor = Decoder::new(bytes, 0);
    if expected < minimum {
        return Err(cursor.error(OutOfRange));
    }
    let count = cursor.head(4)?;
    let entries = (0..count)
        .map(|_| {
            cursor.record(2)?;
            Ok(Reference {
                digest: *cursor.fixed::<32>()?,
                length: cursor.uint()?,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    cursor.end()?;
    if count != expected {
        return Err(cursor.error(InconsistentCounts));
    }
    let sum = entries
        .iter()
        .try_fold(0_u64, |total, entry| {
            total
                .checked_add(entry.length)
                .filter(|_| entry.length != 0)
        })
        .ok_or_else(|| cursor.error(OutOfRange))?;
    if sum != length {
        return Err(cursor.error(InconsistentCounts));
    }
    Ok(entries)
}

/// The unit digests that the folded clear frames of a segment name (P4-41): the unit of each `blob` frame
/// and `blob` member of a pack, and each entry of a `recipe` or `value` frame or member. A frame
/// whose link is broken, a transparent frame and a frame whose payload is not verified or fails
/// its typed checks name nothing, and neither does the frame that stops the fold or a later one.
/// `newer` is whether the segment is of a later registry version than the reader's.
pub(super) fn named_units(frames: &[WireFrame<'_>], newer: bool) -> HashSet<[u8; 32]> {
    let mut digests = HashSet::new();
    for frame in before_stop(frames, newer) {
        let (Ok(envelope), PayloadState::Verified(bytes)) = (&frame.envelope, &frame.payload.state)
        else {
            continue;
        };
        if frame.link.state == LinkState::Broken
            || frame.transparent
            || frame.payload.typed_failure.is_some()
        {
            continue;
        }
        let members = match envelope.frame_type {
            BLOB | RECIPE | VALUE => {
                decode_attachment(envelope.frame_type, envelope.content, bytes)
                    .map(|member| vec![member])
            }
            PACK => decode_pack(envelope.content, bytes),
            _ => continue,
        };
        for member in members.into_iter().flatten() {
            if member.kind == BLOB {
                digests.insert(member.reference.digest);
            }
            digests.extend(member.entries.iter().map(|entry| entry.digest));
        }
    }
    digests
}

pub(super) fn decode_attachment<'a>(
    kind: u64,
    content: &[u8],
    bytes: &'a [u8],
) -> Result<Attachment<'a>, HeaderError> {
    let mut fields = Decoder::new(content, 0);
    let attachment = Fields::read(&mut fields, kind)?;
    fields.end()?;
    attachment.attach(bytes, 0)
}

/// Check the content record of a chunk, blob, recipe or value frame alone, without its payload.
pub(super) fn check_content(kind: u64, content: &[u8]) -> Result<(), HeaderError> {
    let mut fields = Decoder::new(content, 0);
    Fields::read(&mut fields, kind)?;
    fields.end()
}

/// The declaration of an `external` frame (P4 3): the blob it names, without bytes.
pub(super) struct External {
    /// The digest of the name of the blob, under the algorithm `blake3_256`.
    pub digest: [u8; 32],
    /// The length that the frame states for the blob.
    pub length: u64,
    pub media_type: Option<String>,
}

/// Decode the content record `[name, length, media_type]` of an `external` frame (P1, P4 3).
///
/// # Errors
///
/// Returns `unregistered_value` for a name algorithm that the reader does not hold, whatever the
/// length of its digest, and the first violation of the grammar otherwise.
pub(super) fn decode_external(content: &[u8]) -> Result<External, HeaderError> {
    let mut fields = Decoder::new(content, 0);
    fields.record(3)?;
    fields.record(2)?;
    fields.code(1)?;
    let digest = *fields.fixed::<32>()?;
    let length = fields.uint()?;
    let media_type = fields.option(Decoder::text)?.map(str::to_owned);
    fields.end()?;
    Ok(External {
        digest,
        length,
        media_type,
    })
}

#[expect(
    clippy::map_err_ignore,
    reason = "the conversion error carries no detail, so the typed error replaces it"
)]
pub(super) fn decode_pack<'a>(
    content: &[u8],
    bytes: &'a [u8],
) -> Result<Vec<Attachment<'a>>, HeaderError> {
    let mut fields = Decoder::new(content, 0);
    fields.record(2)?;
    let expected = fields.positive()?;
    let unit_length = fields.uint()?;
    fields.end()?;

    let mut cursor = Decoder::new(bytes, 0);
    cursor.record(2)?;
    let count = cursor.head(4)?;
    let directory = (0..count)
        .map(|_| {
            let error = cursor.error(WrongLength);
            let arity = cursor.head(4)?;
            if arity == 0 {
                return Err(error);
            }
            let kind = cursor.code(4)? + CHUNK - 1;
            if arity != 3 {
                return Err(error);
            }
            Ok((Fields::read(&mut cursor, kind)?, cursor.uint()?))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let bodies = cursor.byte_string(None)?;
    cursor.end()?;
    let error = cursor.error(InconsistentCounts);
    if count != expected {
        return Err(error);
    }
    let mut all = 0_u64;
    let mut units = 0_u64;
    for (member, length) in &directory {
        all = all.checked_add(*length).ok_or(error)?;
        if member.kind <= BLOB {
            units = units.checked_add(*length).ok_or(error)?;
        }
    }
    if all != bodies.len() as u64 || units != unit_length {
        return Err(error);
    }
    let mut remaining = bodies;
    directory
        .into_iter()
        .map(|(member, length)| {
            let offset = bytes.len() - remaining.len();
            let length = usize::try_from(length).map_err(|_| error)?;
            let (body, rest) = remaining.split_at_checked(length).ok_or(error)?;
            remaining = rest;
            member.attach(body, offset)
        })
        .collect()
}
