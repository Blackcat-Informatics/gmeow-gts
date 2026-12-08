// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Form the P5 index from the written frames and the labelled fold.

use std::{error::Error, fmt};

use ciborium::value::Value;

use super::{Digest, SegmentWriteError, SegmentWriter};
use crate::{
    v2::{
        decode_header,
        frame::{decode_written_frame, Frame, FrameError, Storage, STRUCTURAL_INDEX},
        index_claims::{digest, integers, record, CoveredClaims},
        HeaderError,
    },
    wire,
};

const INDEX: u64 = 15;

/// The labelled fold's counts and content digest, used by the closing index.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IndexFold {
    /// The number of lines folded into the index.
    pub lines: u64,
    /// The number of records folded into the index.
    pub records: u64,
    /// The number of blank nodes folded into the index.
    pub blank_nodes: u64,
    /// The digest of the content, if one is recorded.
    pub content_digest: Option<Digest>,
}

/// An index that could not be derived from the encoded prefix or appended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IndexWriteError {
    /// The header of the index could not be opened.
    Opener(HeaderError),
    /// The index envelope could not be written.
    Envelope(FrameError),
    /// The fields of a frame are malformed.
    FrameFields {
        /// The position of the frame.
        position: u64,
        /// The malformation of the frame fields.
        error: HeaderError,
    },
    /// A frame is stored compressed, which the index cannot read.
    CompressedFrame {
        /// The position of the compressed frame.
        position: u64,
    },
    /// The index frame could not be appended to the segment.
    Append(SegmentWriteError),
}

impl fmt::Display for IndexWriteError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Opener(error) => write!(formatter, "decode segment opener: {error}"),
            Self::Envelope(error) => write!(formatter, "decode frame envelope: {error}"),
            Self::FrameFields { position, error } => {
                write!(
                    formatter,
                    "index fields of ordinary frame {position}: {error}"
                )
            }
            Self::CompressedFrame { position } => {
                write!(
                    formatter,
                    "index writer requires decoded bytes for ordinary frame {position}"
                )
            }
            Self::Append(error) => error.fmt(formatter),
        }
    }
}

impl Error for IndexWriteError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Opener(error) | Self::FrameFields { error, .. } => Some(error),
            Self::Envelope(error) => Some(error),
            Self::Append(error) => Some(error),
            Self::CompressedFrame { .. } => None,
        }
    }
}

impl SegmentWriter {
    /// Append the index of the segment's existing ordinary frames.
    ///
    /// The caller supplies valid preceding frame content and the labelled
    /// fold's counts and digest. The writer derives the head, root, type runs, graph ranges, per-predicate
    /// row counts, and unit locations from the encoded segment. This method
    /// leaves the segment unchanged if it cannot construct the index.
    ///
    /// # Errors
    ///
    /// Returns [`IndexWriteError`] when the header or an ordinary frame of the
    /// segment cannot be decoded, when a frame's fields are malformed, when a
    /// frame is stored compressed, or when the index envelope cannot be written.
    pub fn append_index(&mut self, fold: IndexFold) -> Result<Digest, IndexWriteError> {
        let prefix = self.indexed_prefix()?;
        let content = record([Value::from(prefix.0.count), digest(self.head)]);
        let payload = prefix.payload(fold, self.range.root());
        self.append_frame(INDEX, &wire::encode(&content), &wire::encode(&payload))
            .map_err(IndexWriteError::Append)
    }

    /// Append the structural index of the segment's existing ordinary frames (P5 4.1a).
    ///
    /// A structural index states the claims `type_runs`, `graph_directory`, `range_root` and
    /// `pack_members` that the encoded segment gives, and no `statistics` and no
    /// `content_digest`, so the writer needs no fold. The segment must declare registry
    /// version 3. This method leaves the segment unchanged if it cannot construct the index.
    ///
    /// # Errors
    ///
    /// Returns [`IndexWriteError`] when the segment's header declares an earlier registry
    /// version, when the header or an ordinary frame of the segment cannot be decoded, when a
    /// frame's fields are malformed, when a frame is stored compressed, or when the index
    /// envelope cannot be written.
    pub fn append_structural_index(&mut self) -> Result<Digest, IndexWriteError> {
        let prefix = self.indexed_prefix()?;
        let content = record([Value::from(prefix.0.count), digest(self.head)]);
        let payload = prefix.structural_payload(self.range.root());
        self.append_frame(
            STRUCTURAL_INDEX,
            &wire::encode(&content),
            &wire::encode(&payload),
        )
        .map_err(IndexWriteError::Append)
    }

    /// The claims of the ordinary frames written so far.
    fn indexed_prefix(&self) -> Result<IndexPrefix, IndexWriteError> {
        let mut prefix = IndexPrefix::default();
        let mut offset = decode_header(&self.bytes, 0)
            .map_err(IndexWriteError::Opener)?
            .next_offset;
        while offset < self.bytes.len() {
            let frame = decode_written_frame(&self.bytes, offset, self.registry_version)
                .map_err(IndexWriteError::Envelope)?;
            offset = frame.next_offset;
            if frame.transparent {
                continue;
            }
            if !matches!(frame.storage, Storage::Plain) {
                return Err(IndexWriteError::CompressedFrame {
                    position: prefix.0.count,
                });
            }
            prefix
                .add(&frame)
                .map_err(|error| IndexWriteError::FrameFields {
                    position: prefix.0.count,
                    error,
                })?;
        }
        Ok(prefix)
    }
}

impl IndexPrefix {
    fn add(&mut self, frame: &Frame<'_>) -> Result<(), HeaderError> {
        self.0
            .add(frame.frame_type, frame.content, frame.stored_payload)
    }

    /// The payload of a structural index: the four claims that need no fold (P5 4.1a).
    fn structural_payload(self, root: Digest) -> Value {
        record([
            self.0.type_runs(),
            self.0.graph_directory(),
            digest(root),
            self.0.pack_members(),
        ])
    }

    fn payload(self, fold: IndexFold, root: Digest) -> Value {
        let predicates = self
            .0
            .predicates
            .iter()
            .map(|(&id, &rows)| integers([id, rows]));
        let statistics = record([
            Value::from(fold.lines),
            Value::from(fold.records),
            Value::from(fold.blank_nodes),
            Value::Array(predicates.collect()),
        ]);
        let content_digest = fold.content_digest.map_or_else(
            || integers([1]),
            |bytes| record([Value::from(2), digest(bytes)]),
        );
        record([
            self.0.type_runs(),
            self.0.graph_directory(),
            statistics,
            digest(root),
            content_digest,
            self.0.pack_members(),
        ])
    }
}

#[derive(Default)]
struct IndexPrefix(CoveredClaims);
