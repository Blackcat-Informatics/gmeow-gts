// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The converter of the first generation (P9): the conversion reading of a first-generation
//! source and the stops of its section 8.
//!
//! [`convert`] performs the five steps of P9 section 6: it reads the source twice and judges its
//! items in source order, builds `M(SF)` and its content digest, compacts it to the canonical file,
//! reads that file with the converter's capacity and compares the two content digests. It returns
//! the result and the proof of section 7, or the stop or the `read_stopped` of the first step that
//! gives one.

mod blobs;
mod canonical;
mod emit;
mod fold;
mod legacy;

mod mapped;
mod rdf;
mod source;
mod suppress;
mod values;

use std::{error::Error, fmt};

use source::SourceCapacity;

use super::budget::{ReadStopped, WorkBudget};

/// The converter's capacity (P7, "Capacity").
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConvertCapacity {
    /// The largest item of the source and the largest stored payload of a canonical frame.
    pub stored_bytes_per_frame: u64,
    /// The largest decoded payload of one frame.
    pub decoded_bytes_per_frame: u64,
    /// The labelling credit of the whole conversion.
    pub labelling_units: u64,
    /// The cryptographic credit, which a conversion never debits.
    pub cryptographic_units: u64,
    /// The largest size of a labelled set, in lines.
    pub labelled_lines: u64,
    /// The largest sum of decoded payloads.
    pub decoded_bytes_per_read: u64,
    /// The largest number of items.
    pub items_per_read: u64,
    /// The largest total rebuilt length of the result.
    pub rebuilt_bytes_per_read: u64,
    /// The largest total formed length of the result.
    pub formed_bytes_per_read: u64,
    /// The largest total labelled weight.
    pub labelled_bytes_per_read: u64,
}

/// The `conversion_reason` of a stop (P2, "The conversion reasons").
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reason {
    /// An item fails a check of the first generation itself.
    SourceDamaged,
    /// A frame cannot be decoded.
    SourceNotDecodable,
    /// A term, or a use of a term, has no image in this generation.
    UnrepresentableTerm,
    /// A frame or header, or a field of one, has no image.
    UnrepresentableFrame,
    /// The two reads of the source differ.
    SourceNotDeterministic,
    /// The source or a canonical result exceeds the capacity.
    SourceExceedsCapacity,
    /// The two content digests differ, or the read of the result fails.
    ContentMismatch,
}

impl Reason {
    /// The label of the reason in the vectors.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::SourceDamaged => "source_damaged",
            Self::SourceNotDecodable => "source_not_decodable",
            Self::UnrepresentableTerm => "unrepresentable_term",
            Self::UnrepresentableFrame => "unrepresentable_frame",
            Self::SourceNotDeterministic => "source_not_deterministic",
            Self::SourceExceedsCapacity => "source_exceeds_capacity",
            Self::ContentMismatch => "content_mismatch",
        }
    }
}

/// The finding `conversion_stopped`: its reason and the offset of the item that it names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Stop {
    /// The reason of the stop.
    pub reason: Reason,
    /// The byte offset in the source that the reason names.
    pub offset: usize,
}

/// A step of the conversion that this engine cannot complete.
#[derive(Debug)]
pub enum ConvertError {
    /// The first-generation `zstd` dictionary of a frame is not implemented by the reader.
    UnsupportedZstdDictionary,
    /// A state that the reading rules out.
    Invariant(&'static str),
    /// The labelling credit or the caller's signal ended a labelling run (P9-61).
    Stopped(ReadStopped),
}

impl fmt::Display for ConvertError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedZstdDictionary => out
                .write_str("a frame is under zstd with an in-band dictionary, which is not ported"),
            Self::Invariant(message) => write!(out, "conversion invariant broken: {message}"),
            Self::Stopped(stopped) => {
                write!(out, "the conversion ended before its result: {stopped:?}")
            }
        }
    }
}

impl Error for ConvertError {}

/// The record `conversion_proof` (P9 7.1).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConversionProof {
    /// `H_ctx(source_bytes, source)`, the digest of the whole source.
    pub source_bytes: [u8; 32],
    /// The content digest of `M(SF)`, which is that of the canonical file.
    pub content: [u8; 32],
    /// The number of segments of the source.
    pub source_segments: u64,
    /// The number of frames of the source whose map holds `"sig"`.
    pub source_signatures: u64,
}

impl ConversionProof {
    /// The deterministic encoding of the record: `[source_bytes, content, source_segments,
    /// source_signatures]`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        crate::wire::encode(&ciborium::Value::Array(vec![
            ciborium::Value::Bytes(self.source_bytes.to_vec()),
            ciborium::Value::Bytes(self.content.to_vec()),
            ciborium::Value::from(self.source_segments),
            ciborium::Value::from(self.source_signatures),
        ]))
    }
}

/// The result of a conversion.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Conversion {
    /// The canonical file of `M(SF)` and its proof.
    Converted {
        /// The canonical file, with `profile` absent.
        result: Vec<u8>,
        /// The proof of the conversion, which travels beside the result.
        proof: ConversionProof,
    },
    /// The conversion stopped with the finding `conversion_stopped`.
    Stopped(Stop),
}

/// Convert a first-generation source to the canonical file of its image (P9 section 2).
///
/// ```
/// use gmeow_gts::v2::convert::{convert, Conversion, ConvertCapacity};
///
/// let capacity = ConvertCapacity {
///     stored_bytes_per_frame: 1 << 26,
///     decoded_bytes_per_frame: 1 << 26,
///     labelling_units: u64::MAX,
///     cryptographic_units: u64::MAX,
///     labelled_lines: 1 << 26,
///     decoded_bytes_per_read: 1 << 36,
///     items_per_read: 1 << 26,
///     rebuilt_bytes_per_read: 1 << 37,
///     formed_bytes_per_read: 1 << 37,
///     labelled_bytes_per_read: 1 << 37,
/// };
/// // A source of one byte is no first-generation file, so its first item stops the conversion.
/// let Ok(Conversion::Stopped(stop)) = convert(|| vec![0x1c], &capacity) else {
///     return Err("the source stops at its first item".into());
/// };
/// assert_eq!(stop.offset, 0);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// # Errors
///
/// Returns [`ConvertError::Stopped`] for the `read_stopped` of a failed debit of the labelling
/// credit (P9-61), [`ConvertError::UnsupportedZstdDictionary`] for a codec that the converter does
/// not implement, and [`ConvertError::Invariant`] for a state that the reading rules out.
pub fn convert(
    mut read: impl FnMut() -> Vec<u8>,
    capacity: &ConvertCapacity,
) -> Result<Conversion, ConvertError> {
    let source = SourceCapacity {
        stored_bytes_per_frame: capacity.stored_bytes_per_frame,
        decoded_bytes_per_frame: capacity.decoded_bytes_per_frame,
        decoded_bytes_per_read: capacity.decoded_bytes_per_read,
        items_per_read: capacity.items_per_read,
    };
    let mut budget = WorkBudget::new(capacity.labelling_units, 0, None);
    let mapped = match fold::judge(&mut read, source, &mut budget)? {
        Err(stop) => return Ok(Conversion::Stopped(stop)),
        Ok(mapped) => mapped,
    };
    Ok(match canonical::finish(&mapped, capacity, &mut budget)? {
        Err(stop) => Conversion::Stopped(stop),
        Ok(result) => Conversion::Converted {
            result,
            proof: ConversionProof {
                source_bytes: mapped.source_bytes,
                content: mapped.content,
                source_segments: mapped.segments,
                source_signatures: mapped.signatures,
            },
        },
    })
}
