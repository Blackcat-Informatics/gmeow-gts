// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The converter of the first generation (P9): the conversion reading of a first-generation
//! source and the stops of its section 8.
//!
//! [`convert`] reads the source twice and judges its items in source order (P9 section 6 step 1).
//! The mapping `M` of section 5, the content digest of the mapped fold, the canonical compaction of
//! step 3 and the read of the result in step 4 are not ported: a source that no item stops ends
//! in [`ConvertError::NotPorted`], never in a result or a proof.

mod blobs;
mod fold;
mod legacy;
mod mapped;
mod rdf;
mod source;
mod suppress;
mod values;

use std::{error::Error, fmt};

use source::SourceCapacity;

use super::budget::ReadStopped;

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
    /// A source that no item stops continues in a step that is not ported.
    NotPorted(&'static str),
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
            Self::NotPorted(step) => write!(out, "the conversion step is not ported: {step}"),
            Self::Invariant(message) => write!(out, "conversion invariant broken: {message}"),
            Self::Stopped(stopped) => {
                write!(out, "the conversion ended before its result: {stopped:?}")
            }
        }
    }
}

impl Error for ConvertError {}

/// The result of a conversion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Conversion {
    /// The conversion stopped with the finding `conversion_stopped`.
    Stopped(Stop),
}

/// Read the source twice and judge its items in source order.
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
/// Returns [`ConvertError::NotPorted`] for a source that no item stops, and the other
/// [`ConvertError`] variants for a codec that the converter does not implement.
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
    match fold::judge(&mut read, source, capacity.labelling_units)? {
        Err(stop) => Ok(Conversion::Stopped(stop)),
        Ok(_content_digest) => Err(ConvertError::NotPorted(
            "the mapping M, its content digest, the canonical compaction and the read of the result",
        )),
    }
}
