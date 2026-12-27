// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Close a buffered indexed segment with parity and storage claims.

use std::{error::Error, fmt};

use ciborium::value::Value;

use super::{parity, Digest, SegmentWriter, WRITER_REGISTRY};
use crate::{
    v2::frame::{decode_written_frame, is_closing_index, FrameError},
    wire,
};

/// A buffered segment that cannot be closed with generated parity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SegmentFinishError {
    /// The segment has no closing index frame.
    MissingClosingIndex,
    /// The segment already holds a parity frame.
    ExistingParity {
        /// The offset of the existing parity frame.
        offset: usize,
    },
    /// The closing frame could not be written.
    Frame(FrameError),
}

impl fmt::Display for SegmentFinishError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingClosingIndex => {
                formatter.write_str("the segment must end with an index or structural index frame")
            }
            Self::ExistingParity { offset } => {
                write!(
                    formatter,
                    "the segment already contains a parity frame at byte {offset}"
                )
            }
            Self::Frame(error) => error.fmt(formatter),
        }
    }
}

impl Error for SegmentFinishError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Frame(error) => Some(error),
            Self::MissingClosingIndex | Self::ExistingParity { .. } => None,
        }
    }
}

impl From<FrameError> for SegmentFinishError {
    fn from(error: FrameError) -> Self {
        Self::Frame(error)
    }
}

impl SegmentWriter {
    /// Close a segment whose final frame is the caller's index or structural index.
    ///
    /// Add parity after each frame that reaches the end of a span, including
    /// the final span at the closing index. Append the offsets item and the
    /// locator over the resulting stored bytes. The opener and ordinary
    /// frames retain their bytes and identifiers.
    ///
    /// The caller supplies the index's content and payload when appending it, or appends it
    /// with [`SegmentWriter::append_index`] or [`SegmentWriter::append_structural_index`].
    /// This method consumes the buffered segment and requires that it holds
    /// no previously emitted parity.
    ///
    /// # Errors
    ///
    /// Returns [`SegmentFinishError`] when the segment has no closing index,
    /// when it already holds a parity frame, or when the closing frame cannot
    /// be written.
    pub fn finish_indexed(self) -> Result<Vec<u8>, SegmentFinishError> {
        close_stored(
            &self.bytes,
            self.header_len,
            WRITER_REGISTRY,
            &self.opener,
            &self.head,
        )
    }
}

/// Close the stored items `bytes`, a header of `header_len` bytes followed by whole frames of a
/// segment of `registry_version` whose last frame is its closing index, as
/// [`SegmentWriter::finish_indexed`] does. `opener` is the identifier of the header and `head` the
/// identifier of the last frame. The frames keep the storage they have.
pub(in crate::v2) fn close_stored(
    bytes: &[u8],
    header_len: usize,
    registry_version: u64,
    opener: &Digest,
    head: &Digest,
) -> Result<Vec<u8>, SegmentFinishError> {
    let mut output = ClosingItems {
        bytes: Vec::with_capacity(bytes.len()),
        lengths: Vec::new(),
    };
    output.push(&bytes[..header_len]);

    let mut span_start = 0;
    let mut offset = header_len;
    let mut index = None;
    while offset < bytes.len() {
        let frame = decode_written_frame(bytes, offset, registry_version)?;
        if frame.transparent {
            return Err(SegmentFinishError::ExistingParity { offset });
        }

        let end = frame.next_offset;
        index = is_closing_index(Some(frame.frame_type), registry_version)
            .then_some(output.bytes.len());
        output.push(&bytes[offset..end]);
        while end - span_start >= parity::SPAN_BYTES {
            let span_end = span_start + parity::SPAN_BYTES;
            output.push_span(
                &bytes[span_start..span_end],
                span_start,
                opener,
                frame.identifier,
            )?;
            span_start = span_end;
        }
        offset = end;
    }

    let index = index.ok_or(SegmentFinishError::MissingClosingIndex)?;
    if span_start < offset {
        output.push_span(&bytes[span_start..offset], span_start, opener, head)?;
    }
    Ok(output.with_accelerators(index))
}

struct ClosingItems {
    bytes: Vec<u8>,
    lengths: Vec<Value>,
}

impl ClosingItems {
    fn push(&mut self, item: &[u8]) {
        self.bytes.extend_from_slice(item);
        self.lengths.push(Value::from(item.len() as u64));
    }

    fn push_span(
        &mut self,
        bytes: &[u8],
        first: usize,
        opener: &Digest,
        anchor: &Digest,
    ) -> Result<(), FrameError> {
        self.push(&parity::encode_span(bytes, first, opener, anchor)?);
        Ok(())
    }

    fn with_accelerators(mut self, index: usize) -> Vec<u8> {
        self.bytes.extend(wire::encode(&Value::Array(vec![
            Value::from(4),
            Value::Array(self.lengths),
        ])));
        let distance = (self.bytes.len() - index) as u64;
        self.bytes.extend_from_slice(&[0x82, 0x03, 0x1b]);
        self.bytes.extend_from_slice(&distance.to_be_bytes());
        self.bytes
    }
}
