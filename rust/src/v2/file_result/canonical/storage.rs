// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The storage level of the canonical check (P7 4.3 steps 13 to 15 and 4.4): the stored bytes of a
//! claimed segment against the canonical bytes that the reference encoder gives.
//!
//! The reference encoder is libzstd 1.5.7 at the compression level 12 and the window log 26,
//! called through `ZSTD_compress2` with no worker thread, on every target but wasm32. It runs here and nowhere else:
//! the codecs of the reading and writing paths keep their own encoder.

use std::collections::HashMap;

use super::{ResultError, Segment};
use crate::v2::{
    frame::{stored_check_of, Frame, COMMIT, INDEX, PARITY},
    payload::{zstd_header, PayloadState},
    read_result::head,
    reader::{ItemKind, WireFrame},
    writer::close_stored,
};
use crate::wire;
use ciborium::value::Value;

/// The registry code of the `zstd` codec (P1).
const ZSTD_CODEC: u64 = 1;
/// The head of the envelope of a frame: an array of eleven elements and the registry marker.
const FRAME_HEAD: [u8; 2] = [0x8b, 0x02];
/// The storage record `stored_plain`.
const PLAIN_STORAGE: [u8; 2] = [0x81, 0x01];
/// The empty `signatures` list.
const NO_SIGNATURES: u8 = 0x80;
/// The least decoded length that is stored compressed (P7 4.2).
const COMPRESSION_FLOOR: usize = 64;
/// What a compressed form must save over the decoded length (P7 4.2).
const SAVING: usize = 16;

/// The reference encoder of P7 4.4, the libzstd 1.5.7 of the target (not wasm32).
#[cfg(not(target_arch = "wasm32"))]
struct Reference(zstd_safe::CCtx<'static>);

#[cfg(not(target_arch = "wasm32"))]
impl Reference {
    /// `ZSTD_versionNumber` of libzstd 1.5.7.
    const LIBRARY: u32 = 10_507;
    const LEVEL: i32 = 12;
    const WINDOW_LOG: u32 = 26;

    fn new() -> Result<Self, ResultError> {
        if zstd_safe::version_number() != Self::LIBRARY {
            return Err(ResultError::Unsupported(
                "a reference encoder that is not libzstd 1.5.7",
            ));
        }
        let failure = |code| ResultError::Unsupported(zstd_safe::get_error_name(code));
        let mut context = zstd_safe::CCtx::create();
        context
            .set_parameter(zstd_safe::CParameter::CompressionLevel(Self::LEVEL))
            .map_err(failure)?;
        context
            .set_parameter(zstd_safe::CParameter::WindowLog(Self::WINDOW_LOG))
            .map_err(failure)?;
        Ok(Self(context))
    }

    fn compress(&mut self, payload: &[u8]) -> Result<Vec<u8>, ResultError> {
        let mut encoded = Vec::with_capacity(zstd_safe::compress_bound(payload.len()));
        self.0
            .compress2(&mut encoded, payload)
            .map_err(|code| ResultError::Unsupported(zstd_safe::get_error_name(code)))?;
        Ok(encoded)
    }
}

/// The reference encoder is not held on wasm32.
#[cfg(target_arch = "wasm32")]
struct Reference(std::convert::Infallible);

#[cfg(target_arch = "wasm32")]
impl Reference {
    fn new() -> Result<Self, ResultError> {
        Err(ResultError::Unsupported(
            "a reference encoder on wasm32, which has no C toolchain",
        ))
    }

    fn compress(&mut self, _payload: &[u8]) -> Result<Vec<u8>, ResultError> {
        match self.0 {}
    }
}

/// Whether every stored form of the segment equals its canonical bytes (P7-19, P7-20): each frame
/// other than `parity` by the storage choice of P7 4.2 with its identity fields and identifier as
/// stored and the `signatures` list of the last `commit` frame as stored, the `parity` frames of
/// P5, the `offsets` item and the locator. A frame whose payload is not `verified` has no decoded
/// payload to encode, so the level `differs`.
///
/// # Errors
///
/// [`ResultError::Unsupported`] when this build does not link the reference encoder.
pub(super) fn verified(segment: &Segment<'_, '_>) -> Result<bool, ResultError> {
    let mut encoder = Reference::new()?;
    let items = &segment.wire.items;
    let Some(opener) = segment.wire.opener.state().1 else {
        return Ok(false);
    };
    let Some(first) = items.first().filter(|item| item.kind == ItemKind::Header) else {
        return Ok(false);
    };
    let frames: HashMap<usize, &WireFrame<'_>> = segment
        .frames
        .iter()
        .map(|frame| (frame.position, frame))
        .collect();
    let last_commit = segment
        .frames
        .iter()
        .filter(|frame| {
            frame
                .envelope
                .as_ref()
                .is_ok_and(|e| e.frame_type == COMMIT)
        })
        .map(|frame| frame.position)
        .max();
    let mut rebuilt = segment.input[first.offset..first.end].to_vec();
    let header_len = rebuilt.len();
    let mut head_identifier = None;
    let mut closing_type = None;
    for (position, item) in items.iter().enumerate().skip(1) {
        match item.kind {
            ItemKind::Offsets | ItemKind::Locator => continue,
            ItemKind::Frame => {}
            _ => return Ok(false),
        }
        let Some(Ok(envelope)) = frames.get(&position).map(|frame| &frame.envelope) else {
            return Ok(false);
        };
        if envelope.frame_type == PARITY {
            continue;
        }
        let PayloadState::Verified(decoded) = &frames[&position].payload.state else {
            return Ok(false);
        };
        let signatures = if Some(position) == last_commit {
            &segment.input[item.end - envelope.encoded_signatures_size..item.end]
        } else {
            &[NO_SIGNATURES][..]
        };
        canonical_frame(&mut encoder, envelope, decoded, signatures, &mut rebuilt)?;
        head_identifier = Some(*envelope.identifier);
        closing_type = Some(envelope.frame_type);
    }
    let (Some(head_identifier), Some(INDEX)) = (head_identifier, closing_type) else {
        return Ok(false);
    };
    let Ok(canonical) = close_stored(
        &rebuilt,
        header_len,
        segment.header.registry_version,
        &opener,
        &head_identifier,
    ) else {
        return Ok(false);
    };
    Ok(items
        .last()
        .is_some_and(|last| segment.input[first.offset..last.end] == canonical[..]))
}

/// Append the canonical bytes of one frame with the decoded payload `decoded` (P7 4.2).
fn canonical_frame(
    encoder: &mut Reference,
    envelope: &Frame<'_>,
    decoded: &[u8],
    signatures: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), ResultError> {
    out.extend(FRAME_HEAD);
    out.extend(envelope.identity_fields);
    let compressed = compressed_payload(encoder, decoded)?;
    let stored = compressed.as_deref().unwrap_or(decoded);
    match &compressed {
        None => out.extend(PLAIN_STORAGE),
        Some(bytes) => out.extend(wire::encode(&Value::Array(vec![
            Value::from(2),
            Value::from(ZSTD_CODEC),
            Value::Bytes(stored_check_of(ZSTD_CODEC, [bytes.as_slice()]).to_vec()),
        ]))),
    }
    byte_string(stored, out)?;
    byte_string(envelope.identifier, out)?;
    out.extend(signatures);
    Ok(())
}

/// The compressed storage of `decoded` when the prescribed header and the saving hold (P7 4.2).
fn compressed_payload(
    encoder: &mut Reference,
    decoded: &[u8],
) -> Result<Option<Vec<u8>>, ResultError> {
    if decoded.len() < COMPRESSION_FLOOR {
        return Ok(None);
    }
    let output = encoder.compress(decoded)?;
    let length = u64::try_from(decoded.len()).map_err(ResultError::OutOfRange)?;
    Ok(
        (output.len() + SAVING < decoded.len() && output.starts_with(&zstd_header(length)))
            .then_some(output),
    )
}

fn byte_string(bytes: &[u8], out: &mut Vec<u8>) -> Result<(), ResultError> {
    head(
        2,
        u64::try_from(bytes.len()).map_err(ResultError::OutOfRange)?,
        out,
    );
    out.extend(bytes);
    Ok(())
}

#[cfg(test)]
mod tests {
    /// The reference encoder is libzstd 1.5.7: its output for a payload of `D` bytes is one frame
    /// that begins with `H(D)`, and the storage choice keeps a payload that saves 16 bytes or more
    /// compressed and a short one plain (P7 4.2 and 4.4). The encoder is not held on wasm32.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn reference_encoder_gives_the_generated_header_and_the_storage_choice() {
        use super::*;

        let mut encoder = Reference::new().expect("libzstd 1.5.7 is linked");
        assert_eq!(zstd_safe::version_number(), 10_507);
        let payload = vec![b'a'; 4096];
        let output = encoder.compress(&payload).expect("the payload compresses");
        assert!(output.starts_with(&zstd_header(4096)));
        assert_eq!(
            compressed_payload(&mut encoder, &payload).expect("chosen"),
            Some(output)
        );
        assert_eq!(
            compressed_payload(&mut encoder, &payload[..63]).expect("chosen"),
            None
        );
    }
}
