// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The finding codes and reasons that the opening of sealed frames reports (P2 5.1 and 6.1, P8
//! 3.4 and 3.5), and the findings themselves.

use crate::v2::MalformedReason;

/// The finding code `malformed_value`.
pub(super) const MALFORMED_VALUE: u64 = 7;
/// The finding code `unknown_enumeration_value`.
pub(super) const UNKNOWN_ENUMERATION_VALUE: u64 = 5;
/// The reason `unknown_codec`.
pub(super) const UNKNOWN_CODEC: u64 = 1;
/// The tag of the subject that names a codec.
pub(super) const CODEC_SUBJECT: u64 = 1;
/// The finding code `damaged_frame`.
pub(super) const DAMAGED_FRAME: u64 = 13;
/// The finding code `index_claim_failed`.
pub(super) const INDEX_CLAIM_FAILED: u64 = 18;
/// The finding code `exceeds_capacity`.
pub(super) const EXCEEDS_CAPACITY: u64 = 20;
/// The finding code `unreferenced_unit`.
pub(super) const UNREFERENCED_UNIT: u64 = 44;
/// The finding code `segment_key_not_held`.
pub(super) const SEGMENT_KEY_NOT_HELD: u64 = 49;
/// The finding code `unwrap_failed`.
pub(super) const UNWRAP_FAILED: u64 = 50;
/// The finding code `key_conflict`.
pub(super) const KEY_CONFLICT: u64 = 51;
/// The finding code `seal_failed`.
pub(super) const SEAL_FAILED: u64 = 52;

/// The reason `not_deterministic`.
pub(super) const NOT_DETERMINISTIC: u64 = 3;
/// The reason `wrong_type`.
pub(super) const WRONG_TYPE: u64 = 4;
/// The reason `wrong_length`.
pub(super) const WRONG_LENGTH: u64 = 5;
/// The reason `out_of_range`.
pub(super) const OUT_OF_RANGE: u64 = 6;
/// The reason `unregistered_value`.
pub(super) const UNREGISTERED_VALUE: u64 = 7;
/// The reason `unordered_or_repeated`.
pub(super) const UNORDERED_OR_REPEATED: u64 = 8;
/// The reason `inconsistent_counts`.
pub(super) const INCONSISTENT_COUNTS: u64 = 9;
/// The reason `forbidden_combination`.
pub(super) const FORBIDDEN_COMBINATION: u64 = 10;
/// The reason `codec_constraint`.
pub(super) const CODEC_CONSTRAINT: u64 = 11;
/// The reason `payload_digest`.
pub(super) const PAYLOAD_DIGEST: u64 = 12;
/// The reason `decoded_length`.
pub(super) const DECODED_LENGTH: u64 = 13;
/// The reason `decode_failed`.
pub(super) const DECODE_FAILED: u64 = 16;
/// The reason `decoded_size`.
pub(super) const DECODED_SIZE: u64 = 30;
/// The reason `total_decoded`.
pub(super) const TOTAL_DECODED: u64 = 86;
/// The reason `padding`.
pub(super) const PADDING: u64 = 93;
/// The reason `sealed_ordinal`.
pub(super) const SEALED_ORDINAL: u64 = 94;
/// The reason `sealed_members`.
pub(super) const SEALED_MEMBERS: u64 = 95;
/// The reason `failed_openings`.
pub(super) const FAILED_OPENINGS: u64 = 96;
/// The reason `aead`.
pub(super) const AEAD: u64 = 97;
/// The reason `commitment`.
pub(super) const COMMITMENT: u64 = 98;

/// The reason `nesting_depth`.
pub(super) const NESTING_DEPTH: u64 = 100;

/// The code of a P1 malformed-value reason (P2 6.1).
#[must_use]
pub(crate) const fn malformed_code(reason: MalformedReason) -> u64 {
    match reason {
        MalformedReason::NotDeterministic => NOT_DETERMINISTIC,
        MalformedReason::WrongType => WRONG_TYPE,
        MalformedReason::WrongLength => WRONG_LENGTH,
        MalformedReason::OutOfRange => OUT_OF_RANGE,
        MalformedReason::UnregisteredValue => UNREGISTERED_VALUE,
        MalformedReason::ForbiddenCombination => FORBIDDEN_COMBINATION,
        MalformedReason::UnorderedOrRepeated => UNORDERED_OR_REPEATED,
        MalformedReason::InconsistentCounts => INCONSISTENT_COUNTS,
    }
}

/// A finding of P8 3.4 or of P8 7.2 and 8 that the opening of a segment produced.
///
/// It states the fields that P2 marks present for its code. `item` says that it also states the
/// offset and the length of the item at `position`, as `malformed_value`, `seal_failed`,
/// `damaged_frame` and the refusals of a frame by capacity do.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SealedFinding {
    /// The position of the frame that the finding is reported at.
    pub position: usize,
    /// The finding code.
    pub code: u64,
    /// The reason, if the code states one.
    pub reason: Option<u64>,
    /// The registry and the code of the value that the finding is about, if the code states one.
    pub subject: Option<(u64, u64)>,
    /// The count, if the code states one.
    pub count: Option<u64>,
    /// Whether the finding states the offset and the length of the item at `position`.
    pub item: bool,
    /// The number of the step of the reader procedure that produces the finding, the first key of
    /// the order of a findings list (P7 1.4).
    pub step: u8,
}

/// The step of the content phase that judges the values of a record (P7 `R11`), which produces
/// the findings of the key table and of the opening of a sealed frame.
const CONTENT_STEP: u8 = 11;

impl SealedFinding {
    /// This finding as produced by the step `step` of the reader procedure.
    #[must_use]
    pub const fn at_step(self, step: u8) -> Self {
        Self { step, ..self }
    }

    /// A finding with a reason, at the item at `position`.
    #[must_use]
    pub const fn at_item(position: usize, code: u64, reason: u64) -> Self {
        Self {
            position,
            code,
            reason: Some(reason),
            subject: None,
            count: None,
            item: true,
            step: CONTENT_STEP,
        }
    }

    /// A finding of the segment's key table at `position`, with no reason, offset or length.
    #[must_use]
    pub const fn at_position(position: usize, code: u64) -> Self {
        Self {
            position,
            code,
            reason: None,
            subject: None,
            count: None,
            item: false,
            step: CONTENT_STEP,
        }
    }

    /// A finding with a reason, at `position` only.
    #[must_use]
    pub const fn with_reason(position: usize, code: u64, reason: u64) -> Self {
        Self {
            position,
            code,
            reason: Some(reason),
            subject: None,
            count: None,
            item: false,
            step: CONTENT_STEP,
        }
    }
}
