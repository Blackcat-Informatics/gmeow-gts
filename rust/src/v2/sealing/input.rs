// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The reader's key input for sealing and its validation (P8 section 4.4, P7 section 2.2, the
//! caller key-input schedule).

use std::collections::HashMap;

use super::{
    hpke::{recipient_key_id, HPKE_BASE_XWING},
    xwing,
};
use crate::v2::{
    budget::{ordering_charge, primitive_charge, scan_charge, ReadStopped, Stage, WorkBudget},
    parity::head_size,
};

/// The length of the deterministic CBOR head that carries `argument` (RFC 8949, section 3).
fn head_length(argument: u64) -> usize {
    usize::try_from(head_size(argument)).unwrap_or(usize::MAX)
}

/// The encoded length of a byte string of `length` bytes.
fn bytes_length(length: usize) -> usize {
    head_length(u64::try_from(length).unwrap_or(u64::MAX)) + length
}

/// Debit the scan of each entry of a caller list in caller order, then the ordering of the list
/// (P7 section 2.2). The ordering is debited after the last scan and before the list is ordered.
fn scan<T>(
    entries: &[T],
    length: impl Fn(&T) -> usize,
    work: &mut WorkBudget<'_>,
) -> Result<(), ReadStopped> {
    let mut total = 0_u128;
    for entry in entries {
        let charge = scan_charge(length(entry));
        work.debit(Stage::KeyInputValidation, charge)?;
        total = total.saturating_add(charge);
    }
    work.debit(
        Stage::KeyInputValidation,
        ordering_charge(entries.len(), total),
    )
}

/// The `base` and `per_block` of the tag-9 charge for deriving and identifying one recipient
/// public key (P7 2.2, the cryptographic constants).
const RECIPIENT_KEY_CHARGE: (u128, u128) = (64, 1);

/// A segment key that the reader holds for one key identifier (P8 4.4).
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct SegmentKey {
    /// The key identifier of the key entry that the key opens.
    pub key_id: [u8; 32],
    /// The 32-byte segment key.
    pub segment_key: [u8; 32],
}

impl std::fmt::Debug for SegmentKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SegmentKey")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

/// A recipient decapsulation key that the reader holds in its seed form (P8 4.4 and 9.1).
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct RecipientKey {
    /// The code of the key-wrap suite.
    pub suite: u64,
    /// The identifier of the recipient's public key.
    pub recipient_key_id: [u8; 32],
    /// The 32-byte decapsulation seed.
    pub seed: [u8; 32],
}

impl std::fmt::Debug for RecipientKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RecipientKey")
            .field("suite", &self.suite)
            .field("recipient_key_id", &self.recipient_key_id)
            .finish_non_exhaustive()
    }
}

/// The reader's own key input for sealing, as offered (P8 4.4). The lists are not assumed
/// bounded, ordered or valid; the reader validates them before it reads the file.
#[derive(Clone, Copy, Debug, Default)]
pub struct SealingInput<'k> {
    /// The segment keys the reader holds, in caller order.
    pub segment_keys: &'k [SegmentKey],
    /// The recipient keys the reader holds, in caller order.
    pub recipient_keys: &'k [RecipientKey],
}

/// The reason a sealing input is refused (`sealing_refusal_reason`, P2).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RefusalReason {
    /// Two entries of `segment_keys` have one `key_id`.
    DuplicateSegmentKey,
    /// Two entries of `recipient_keys` have one `suite` and one `recipient_key_id`.
    DuplicateRecipientKey,
    /// The `suite` of an entry is not a value of this registry, or its `recipient_key_id` is not
    /// the identifier of the public key that its `seed` derives.
    RecipientKeyMismatch,
}

/// The outcome `sealing_input_refused`: the reason and the position of the first invalid entry in
/// its list (P8 4.4). It is an outcome of the reader's interface, no finding of a file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SealingRefusal {
    /// The rule that the first invalid entry breaks.
    pub reason: RefusalReason,
    /// The zero-based position of that entry in its list.
    pub index: usize,
}

/// How the validation of the key inputs ended before the file was read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InputStop {
    /// A debit failed or the caller's signal was observed.
    Stopped(ReadStopped),
    /// The sealing input is not valid.
    Refused(SealingRefusal),
}

impl From<ReadStopped> for InputStop {
    fn from(stop: ReadStopped) -> Self {
        Self::Stopped(stop)
    }
}

/// A valid sealing input, by identifier (P8 9.4).
#[derive(Debug, Default)]
pub(crate) struct ValidatedSealing {
    pub(crate) segment_keys: HashMap<[u8; 32], [u8; 32]>,
    pub(crate) recipient_seeds: HashMap<(u64, [u8; 32]), [u8; 32]>,
}

/// `E([key_id, segment_key])`, the length of a segment-key entry.
fn segment_key_length(_: &SegmentKey) -> usize {
    1 + 2 * bytes_length(32)
}

/// `E([suite, recipient_key_id, seed])`, the length of a recipient-key entry.
fn recipient_key_length(entry: &RecipientKey) -> usize {
    1 + head_length(entry.suite) + 2 * bytes_length(32)
}

/// Validate the sealing input under the caller key-input schedule (P7 2.2, tag 9; P8 4.4).
///
/// Each list is scanned and ordered under its debits, in the order `segment_keys` then
/// `recipient_keys`. A repeated segment key is refused before `recipient_keys` is scanned. Each
/// recipient key is debited before its public key is derived, and a repeat or an unknown suite is
/// refused without a derivation.
///
/// # Errors
///
/// Returns [`InputStop::Stopped`] at the first failed debit and [`InputStop::Refused`] at the first
/// invalid entry.
pub(crate) fn validate(
    input: &SealingInput<'_>,
    work: &mut WorkBudget<'_>,
) -> Result<ValidatedSealing, InputStop> {
    let mut validated = ValidatedSealing::default();
    scan(input.segment_keys, segment_key_length, work)?;
    for (index, entry) in input.segment_keys.iter().enumerate() {
        if validated
            .segment_keys
            .insert(entry.key_id, entry.segment_key)
            .is_some()
        {
            return Err(InputStop::Refused(SealingRefusal {
                reason: RefusalReason::DuplicateSegmentKey,
                index,
            }));
        }
    }
    scan(input.recipient_keys, recipient_key_length, work)?;
    for (index, entry) in input.recipient_keys.iter().enumerate() {
        let refuse = |reason| InputStop::Refused(SealingRefusal { reason, index });
        let pair = (entry.suite, entry.recipient_key_id);
        if validated.recipient_seeds.contains_key(&pair) {
            return Err(refuse(RefusalReason::DuplicateRecipientKey));
        }
        if entry.suite != HPKE_BASE_XWING {
            return Err(refuse(RefusalReason::RecipientKeyMismatch));
        }
        work.debit(
            Stage::KeyInputValidation,
            primitive_charge(
                RECIPIENT_KEY_CHARGE.0,
                RECIPIENT_KEY_CHARGE.1,
                entry.seed.len(),
            ),
        )?;
        let derived = recipient_key_id(entry.suite, &xwing::public_key(&entry.seed));
        if derived != entry.recipient_key_id {
            return Err(refuse(RefusalReason::RecipientKeyMismatch));
        }
        validated.recipient_seeds.insert(pair, entry.seed);
    }
    Ok(validated)
}
