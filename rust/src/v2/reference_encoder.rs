// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The reference encoder of P7 4.4 and the canonical stored form of a frame (P7 4.2 and 4.3 step
//! 13).
//!
//! The reference encoder is libzstd 1.5.7 at the compression level 12 and the window log 26,
//! called through `ZSTD_compress2` with no worker thread, on every target but `wasm32`. It runs here
//! and nowhere else: the codecs of the reading and writing paths keep their own encoder.

use std::{error::Error, fmt};

use ciborium::value::Value;

use super::{
    frame::{stored_check_of, Frame},
    payload::zstd_header,
    read_result::head,
};
use crate::wire;

/// The registry code of the `zstd` codec (P1).
const ZSTD_CODEC: u64 = 1;
/// The head of the envelope of a frame: an array of eleven elements and the registry marker.
const FRAME_HEAD: [u8; 2] = [0x8b, 0x02];
/// The storage record `stored_plain`.
const PLAIN_STORAGE: [u8; 2] = [0x81, 0x01];
/// The empty `signatures` list.
pub(in crate::v2) const NO_SIGNATURES: [u8; 1] = [0x80];
/// The least decoded length that is stored compressed (P7 4.2).
const COMPRESSION_FLOOR: usize = 64;
/// What a compressed form must save over the decoded length (P7 4.2).
const SAVING: usize = 16;

/// The reference encoder is not held by this build, or the library refused a payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::v2) struct EncoderError(pub(in crate::v2) &'static str);

impl fmt::Display for EncoderError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0)
    }
}

impl Error for EncoderError {}

/// The reference encoder of P7 4.4, the libzstd 1.5.7 of the target (not `wasm32`).
#[cfg(not(target_arch = "wasm32"))]
pub(in crate::v2) struct ReferenceEncoder(zstd_safe::CCtx<'static>);

#[cfg(not(target_arch = "wasm32"))]
impl ReferenceEncoder {
    /// `ZSTD_versionNumber` of libzstd 1.5.7.
    const LIBRARY: u32 = 10_507;
    const LEVEL: i32 = 12;
    const WINDOW_LOG: u32 = 26;

    /// Create the encoder.
    ///
    /// # Errors
    ///
    /// [`EncoderError`] when the linked library is not libzstd 1.5.7 or refuses a parameter.
    pub(in crate::v2) fn new() -> Result<Self, EncoderError> {
        if zstd_safe::version_number() != Self::LIBRARY {
            return Err(EncoderError(
                "a reference encoder that is not libzstd 1.5.7",
            ));
        }
        let failure = |code| EncoderError(zstd_safe::get_error_name(code));
        let mut context = zstd_safe::CCtx::create();
        context
            .set_parameter(zstd_safe::CParameter::CompressionLevel(Self::LEVEL))
            .map_err(failure)?;
        context
            .set_parameter(zstd_safe::CParameter::WindowLog(Self::WINDOW_LOG))
            .map_err(failure)?;
        Ok(Self(context))
    }

    fn compress(&mut self, payload: &[u8]) -> Result<Vec<u8>, EncoderError> {
        let mut encoded = Vec::with_capacity(zstd_safe::compress_bound(payload.len()));
        self.0
            .compress2(&mut encoded, payload)
            .map_err(|code| EncoderError(zstd_safe::get_error_name(code)))?;
        Ok(encoded)
    }
}

/// The reference encoder is not held on `wasm32`.
#[cfg(target_arch = "wasm32")]
pub(in crate::v2) struct ReferenceEncoder(std::convert::Infallible);

#[cfg(target_arch = "wasm32")]
impl ReferenceEncoder {
    pub(in crate::v2) fn new() -> Result<Self, EncoderError> {
        Err(EncoderError(
            "a reference encoder on wasm32, which has no C toolchain",
        ))
    }

    fn compress(&mut self, _payload: &[u8]) -> Result<Vec<u8>, EncoderError> {
        match self.0 {}
    }
}

impl ReferenceEncoder {
    /// Append the canonical bytes of the frame `envelope` with the decoded payload `decoded` to
    /// `out`: its identity fields and identifier as they stand, the storage choice of P7 4.2, and
    /// the encoded `signatures` list `signatures`.
    ///
    /// # Errors
    ///
    /// [`EncoderError`] when the library refuses the payload.
    pub(in crate::v2) fn append_frame(
        &mut self,
        envelope: &Frame<'_>,
        decoded: &[u8],
        signatures: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), EncoderError> {
        out.extend(FRAME_HEAD);
        out.extend(envelope.identity_fields);
        let compressed = self.compressed_payload(decoded)?;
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

    /// The compressed storage of `decoded` when the prescribed header and the saving hold (P7
    /// 4.2).
    fn compressed_payload(&mut self, decoded: &[u8]) -> Result<Option<Vec<u8>>, EncoderError> {
        if decoded.len() < COMPRESSION_FLOOR {
            return Ok(None);
        }
        let output = self.compress(decoded)?;
        let length = u64::try_from(decoded.len())
            .map_err(|_error| EncoderError("a payload longer than 64 bits"))?;
        Ok(
            (output.len() + SAVING < decoded.len() && output.starts_with(&zstd_header(length)))
                .then_some(output),
        )
    }
}

fn byte_string(bytes: &[u8], out: &mut Vec<u8>) -> Result<(), EncoderError> {
    head(
        2,
        u64::try_from(bytes.len()).map_err(|_error| EncoderError("a field longer than 64 bits"))?,
        out,
    );
    out.extend(bytes);
    Ok(())
}

#[cfg(test)]
mod tests {
    /// The reference encoder is libzstd 1.5.7: its output for a payload of `D` bytes is one frame
    /// that begins with `H(D)`, and the storage choice keeps a payload that saves 16 bytes or more
    /// compressed and a short one plain (P7 4.2 and 4.4). The encoder is not held on `wasm32`.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn reference_encoder_gives_the_generated_header_and_the_storage_choice() {
        use super::{zstd_header, ReferenceEncoder};

        let mut encoder = ReferenceEncoder::new().expect("libzstd 1.5.7 is linked");
        assert_eq!(zstd_safe::version_number(), 10_507);
        let payload = vec![b'a'; 4096];
        let output = encoder.compress(&payload).expect("the payload compresses");
        assert!(output.starts_with(&zstd_header(4096)));
        assert_eq!(
            encoder.compressed_payload(&payload).expect("chosen"),
            Some(output)
        );
        assert_eq!(
            encoder.compressed_payload(&payload[..63]).expect("chosen"),
            None
        );
    }
}
