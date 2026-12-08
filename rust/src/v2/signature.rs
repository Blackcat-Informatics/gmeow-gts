// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Verification of the signatures of a frame (P6 sections 2 to 4 and 6).

use ciborium::value::Value;
use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey};
use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature as MlDsaSignature};
use sha2::{Digest, Sha512};

use super::budget::{
    ordering_charge, primitive_charge, scan_charge, ReadStopped, Resource, Stage, WorkBudget,
};
use super::frame::Signature;
use super::sealing::SealingInput;
use crate::wire;

const ED25519: u64 = 1;
const COMPOSITE: u64 = 2;
const ED25519_KEY_LENGTH: usize = 32;
const ED25519_VALUE_LENGTH: usize = 64;
const MLDSA_KEY_LENGTH: usize = 1952;
const MLDSA_VALUE_LENGTH: usize = 3309;
const COMPOSITE_KEY_LENGTH: usize = MLDSA_KEY_LENGTH + ED25519_KEY_LENGTH;
const COMPOSITE_VALUE_LENGTH: usize = MLDSA_VALUE_LENGTH + ED25519_VALUE_LENGTH;
const COMPOSITE_PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";
const COMPOSITE_LABEL: &[u8; 30] = b"COMPSIG-MLDSA65-Ed25519-SHA512";

/// The group order `L` of Ed25519 as 32 little-endian bytes.
const GROUP_ORDER: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

/// The eight encodings of the points of small order (P6 section 4.1).
const SMALL_ORDER: [[u8; 32]; 8] = [
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ],
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [0; 32],
    [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0x80,
    ],
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x05,
    ],
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x85,
    ],
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ],
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0xfa,
    ],
];

/// A public key the verifier can check a signature with (P6 section 3.3).
///
/// `key_id` is the identifier under which the caller files the key. A held key
/// verifies a signature only when it is consistent with it: its `algorithm`
/// equals the signature's and the hash of `[algorithm, public_key]` equals
/// `key_id`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HeldKey {
    /// The identifier the caller files the key under.
    pub key_id: [u8; 32],
    /// The registry code of the signature algorithm of the key.
    pub algorithm: u64,
    /// The public key bytes in the form of the algorithm.
    pub public_key: Vec<u8>,
}

impl HeldKey {
    /// The key identifier of `public_key` under `algorithm`:
    /// `H_ctx(key_id, E([algorithm, public_key]))` (P6 section 3.2).
    #[must_use]
    pub fn identifier(algorithm: u64, public_key: &[u8]) -> [u8; 32] {
        let preimage = Value::Array(vec![
            Value::from(algorithm),
            Value::Bytes(public_key.to_vec()),
        ]);
        blake3::derive_key("gts2 key id", &wire::encode(&preimage))
    }

    /// `E(held_key)`, the encoding that orders the set of held keys.
    fn encoding(&self) -> Vec<u8> {
        wire::encode(&Value::Array(vec![
            Value::Bytes(self.key_id.to_vec()),
            Value::from(self.algorithm),
            Value::Bytes(self.public_key.clone()),
        ]))
    }

    /// The length of `E(held_key)`, computed from the typed fields without encoding the entry.
    fn entry_length(&self) -> usize {
        1 + bytes_length(self.key_id.len())
            + head_length(self.algorithm)
            + bytes_length(self.public_key.len())
    }
}

/// The caller's typed key inputs of P6 section 3.3, as offered (P7 section 2.2).
///
/// The lists are not assumed bounded, sorted, deduplicated or valid. The reader debits the scan and
/// the ordering of each list before it canonicalizes it.
#[derive(Clone, Copy, Debug, Default)]
pub struct KeyInputs<'k> {
    /// The identifiers of the trusted keys, in caller order and with any repetition.
    pub trusted_keys: &'k [[u8; 32]],
    /// The held verification keys, in caller order and with any repetition.
    pub held_keys: &'k [HeldKey],
    /// The reader's key input for sealing (`P8`, 4.4), in caller order and with any repetition.
    pub sealing: SealingInput<'k>,
}

/// The held keys of a verifier, as the set of P6 section 3.3.
///
/// The set holds each key once, in ascending bytewise order of `E(held_key)`,
/// whatever order and repetition the caller gives (P6-13). Two keys with one
/// `key_id` and different bytes are two keys.
///
/// Each key records whether its `key_id` is the identifier of its algorithm and public key. That is
/// computed once, when the key is charged at the key-input schedule, and never again.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct HeldKeys {
    keys: Vec<HeldKey>,
    consistent: Vec<bool>,
}

impl HeldKeys {
    /// Canonicalize the caller's key inputs under the key-input schedule of P7 section 2.2.
    ///
    /// The trusted identifiers and the held keys are scanned entry by entry, the held keys are
    /// ordered, and each canonical held key of a performed algorithm is debited its identifier before
    /// that identifier is computed. No entry is inspected before its scan debit.
    ///
    /// # Errors
    ///
    /// Returns the [`ReadStopped`] of the first debit that fails, or of an observed signal.
    pub(super) fn schedule(
        inputs: &KeyInputs<'_>,
        work: &mut WorkBudget<'_>,
    ) -> Result<Self, ReadStopped> {
        work.boundary()?;
        scan(inputs.trusted_keys, |_| TRUSTED_ENTRY_LENGTH, work)?;
        scan(inputs.held_keys, HeldKey::entry_length, work)?;
        let mut keyed: Vec<(Vec<u8>, &HeldKey)> = inputs
            .held_keys
            .iter()
            .map(|key| (key.encoding(), key))
            .collect();
        keyed.sort_by(|left, right| left.0.cmp(&right.0));
        keyed.dedup_by(|left, right| left.0 == right.0);
        let mut keys = Vec::with_capacity(keyed.len());
        let mut consistent = Vec::with_capacity(keyed.len());
        for (_, key) in keyed {
            let identified = match identifier_constant(key.algorithm) {
                Some((base, per_block)) => {
                    let charge = primitive_charge(base, per_block, key.public_key.len());
                    work.debit(Resource::Cryptographic, Stage::KeyInputValidation, charge)?;
                    HeldKey::identifier(key.algorithm, &key.public_key) == key.key_id
                }
                None => false,
            };
            keys.push(key.clone());
            consistent.push(identified);
        }
        Ok(Self { keys, consistent })
    }
}

/// Debit the scan of each entry of a caller list in caller order, then the ordering of the list
/// (P7 section 2.2). The ordering is debited after the last scan and before the list is ordered.
pub(super) fn scan<T>(
    entries: &[T],
    length: impl Fn(&T) -> usize,
    work: &mut WorkBudget<'_>,
) -> Result<(), ReadStopped> {
    let mut total = 0_u128;
    for entry in entries {
        let charge = scan_charge(length(entry));
        work.debit(Resource::Cryptographic, Stage::KeyInputValidation, charge)?;
        total = total.saturating_add(charge);
    }
    work.debit(
        Resource::Cryptographic,
        Stage::KeyInputValidation,
        ordering_charge(entries.len(), total),
    )
}

/// The encoded length of a trusted identifier: a two-byte head and 32 bytes.
const TRUSTED_ENTRY_LENGTH: usize = 2 + 32;

/// The length of the deterministic CBOR head that carries `argument` (RFC 8949, section 3).
pub(super) fn head_length(argument: u64) -> usize {
    match argument {
        0..=23 => 1,
        24..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

/// The encoded length of a byte string of `length` bytes.
pub(super) fn bytes_length(length: usize) -> usize {
    head_length(u64::try_from(length).unwrap_or(u64::MAX)) + length
}

/// `(base, per_block)` of the identifier of a held key of `algorithm` (P7 section 2.2, tag 9).
fn identifier_constant(algorithm: u64) -> Option<(u128, u128)> {
    match algorithm {
        ED25519 => Some((8, 1)),
        COMPOSITE => Some((64, 1)),
        _ => None,
    }
}

/// The status of one signature (P6 section 6.1).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignatureStatus {
    /// The value verifies under a held key.
    Valid,
    /// The value does not verify, or the key is inconsistent with the record.
    Invalid,
    /// The verifier lacks what it needs to check the signature.
    Unverified,
}

/// The reason of a signature that is not valid (P2, "The `reason` enumeration").
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignatureReason {
    /// The algorithm is not a code of the reader's registry version.
    UnknownSignatureAlgorithm,
    /// No held key has the `key_id` of the signature.
    KeyNotHeld,
    /// Held keys have the `key_id`, and none is consistent with the signature.
    KeyMismatch,
    /// The public key or the value is not the length of its algorithm.
    ValueLength,
    /// The Ed25519 scalar `S` is not below the group order.
    NonCanonicalScalar,
    /// The Ed25519 public key is one of the eight encodings of small order.
    SmallOrderKey,
    /// The Ed25519 `R` is one of the eight encodings of small order.
    SmallOrderNonce,
    /// The Ed25519 equation does not hold, or the key does not decode.
    EquationFailed,
    /// The Ed25519 half of a composite failed.
    CompositeClassicalFailed,
    /// The ML-DSA half of a composite failed.
    CompositePostQuantumFailed,
}

/// The outcome of one signature of one frame (P6 section 6.1).
///
/// Coverage and authentication (P6 section 7) are not part of this record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignatureResult {
    /// The status of the signature.
    pub status: SignatureStatus,
    /// The reason; absent exactly when the status is [`SignatureStatus::Valid`].
    pub reason: Option<SignatureReason>,
    /// The algorithm code of the record as read.
    pub algorithm: u64,
    /// The `key_id` of the record as read.
    pub key_id: [u8; 32],
}

impl SignatureResult {
    fn of(signature: &Signature<'_>, reason: Option<(SignatureStatus, SignatureReason)>) -> Self {
        let (status, reason) = match reason {
            Some((status, reason)) => (status, Some(reason)),
            None => (SignatureStatus::Valid, None),
        };
        Self {
            status,
            reason,
            algorithm: signature.algorithm,
            key_id: *signature.key_id,
        }
    }
}

/// Run `Verify(signature, frame)` of P6 section 6.2 for one signature.
///
/// `h0` is the identifier of the opener of the segment that holds the frame
/// and `frame_identifier` the effective identifier of the frame. The outcome
/// is that of the first step that gives one. The verification is debited to the
/// cryptographic credit at step 6, after the algorithm, key, consistency and length
/// steps pass and before the signature is checked (P7 section 2.2).
///
/// # Errors
///
/// Returns the [`ReadStopped`] of the debit of step 6 when it fails or a signal is observed.
pub(super) fn verify_signature(
    signature: &Signature<'_>,
    h0: &[u8; 32],
    frame_identifier: &[u8; 32],
    keys: &HeldKeys,
    work: &mut WorkBudget<'_>,
) -> Result<SignatureResult, ReadStopped> {
    use SignatureReason::{KeyMismatch, KeyNotHeld, UnknownSignatureAlgorithm, ValueLength};
    use SignatureStatus::{Invalid, Unverified};
    let failure = |status, reason| SignatureResult::of(signature, Some((status, reason)));
    let (key_length, value_length, (base, per_block)) = match signature.algorithm {
        ED25519 => (ED25519_KEY_LENGTH, ED25519_VALUE_LENGTH, (16, 1)),
        COMPOSITE => (COMPOSITE_KEY_LENGTH, COMPOSITE_VALUE_LENGTH, (64, 1)),
        _ => return Ok(failure(Unverified, UnknownSignatureAlgorithm)),
    };
    let mut filed = keys
        .keys
        .iter()
        .zip(&keys.consistent)
        .filter(|(key, _)| key.key_id == *signature.key_id)
        .peekable();
    if filed.peek().is_none() {
        return Ok(failure(Unverified, KeyNotHeld));
    }
    let Some((key, _)) =
        filed.find(|(key, identified)| **identified && key.algorithm == signature.algorithm)
    else {
        return Ok(failure(Invalid, KeyMismatch));
    };
    if key.public_key.len() != key_length || signature.value.len() != value_length {
        return Ok(failure(Invalid, ValueLength));
    }
    let charge = primitive_charge(base, per_block, SIGNATURE_MESSAGE_LENGTH);
    work.debit(
        Resource::Cryptographic,
        Stage::SignatureVerification,
        charge,
    )?;
    let message = subject_message(signature, h0, frame_identifier);
    let reason = if signature.algorithm == ED25519 {
        match (key.public_key.first_chunk(), signature.value.first_chunk()) {
            (Some(key), Some(value)) => ed25519_strict(key, &message, value),
            _ => Some(ValueLength),
        }
    } else {
        composite_strict(&key.public_key, &message, signature.value)
    };
    Ok(SignatureResult::of(
        signature,
        reason.map(|reason| (Invalid, reason)),
    ))
}

/// The length of the message that every signature verifies: a 32-byte digest.
const SIGNATURE_MESSAGE_LENGTH: usize = 32;

/// `H_ctx(signature_subject, E(subject))` of P6 section 2.
fn subject_message(
    signature: &Signature<'_>,
    h0: &[u8; 32],
    frame_identifier: &[u8; 32],
) -> [u8; 32] {
    let subject = Value::Array(vec![
        Value::from(signature.algorithm),
        Value::Bytes(signature.key_id.to_vec()),
        Value::Bytes(h0.to_vec()),
        Value::Bytes(frame_identifier.to_vec()),
    ]);
    blake3::derive_key("gts2 signature subject", &wire::encode(&subject))
}

/// Whether the 32-byte little-endian integer `scalar` is below the group order.
fn below_group_order(scalar: &[u8]) -> bool {
    for (byte, order) in scalar.iter().zip(&GROUP_ORDER).rev() {
        if byte != order {
            return byte < order;
        }
    }
    false
}

/// `Ed25519-Strict` of P6 section 4.1: the first failing check of the policy.
///
/// The caller has checked the lengths. The first three checks are byte
/// comparisons. The equation is the cofactorless check of the library's
/// strict verification, entered only for a key that decodes by the
/// canonical decoding of the policy.
fn ed25519_strict(
    key: &[u8; ED25519_KEY_LENGTH],
    message: &[u8],
    value: &[u8; ED25519_VALUE_LENGTH],
) -> Option<SignatureReason> {
    let (nonce, scalar) = value.split_at(32);
    if !below_group_order(scalar) {
        return Some(SignatureReason::NonCanonicalScalar);
    }
    if SMALL_ORDER.iter().any(|point| point == key) {
        return Some(SignatureReason::SmallOrderKey);
    }
    if SMALL_ORDER.iter().any(|point| point == nonce) {
        return Some(SignatureReason::SmallOrderNonce);
    }
    // A key decodes only when its bytes are the encoding of its point: this
    // refuses y at least p and a set sign bit on x = 0, which the library
    // would accept.
    let decoded = VerifyingKey::from_bytes(key)
        .ok()
        .filter(|decoded| decoded.to_edwards().compress().to_bytes() == *key);
    let holds = decoded.is_some_and(|decoded| {
        decoded
            .verify_strict(message, &Ed25519Signature::from_bytes(value))
            .is_ok()
    });
    (!holds).then_some(SignatureReason::EquationFailed)
}

/// `Composite-Strict` of P6 section 4.2: the Ed25519 half over `M'`, then the
/// ML-DSA-65 half over `M'` with `Label` as its context.
///
/// The caller has checked the lengths.
fn composite_strict(
    public_key: &[u8],
    message: &[u8; 32],
    value: &[u8],
) -> Option<SignatureReason> {
    let (Some((mldsa_key, ed25519_key)), Some((mldsa_value, ed25519_value))) = (
        public_key.split_last_chunk::<ED25519_KEY_LENGTH>(),
        value.split_last_chunk::<ED25519_VALUE_LENGTH>(),
    ) else {
        return Some(SignatureReason::CompositeClassicalFailed);
    };
    let mut representative = Vec::with_capacity(127);
    representative.extend_from_slice(COMPOSITE_PREFIX);
    representative.extend_from_slice(COMPOSITE_LABEL);
    representative.push(0);
    representative.extend_from_slice(&Sha512::digest(message));
    if ed25519_strict(ed25519_key, &representative, ed25519_value).is_some() {
        return Some(SignatureReason::CompositeClassicalFailed);
    }
    let holds = || -> Option<bool> {
        let key = EncodedVerifyingKey::<MlDsa65>::try_from(mldsa_key).ok()?;
        let signature = MlDsaSignature::<MlDsa65>::try_from(mldsa_value).ok()?;
        Some(
            ml_dsa::VerifyingKey::<MlDsa65>::decode(&key).verify_with_context(
                &representative,
                COMPOSITE_LABEL,
                &signature,
            ),
        )
    };
    (!holds().unwrap_or(false)).then_some(SignatureReason::CompositePostQuantumFailed)
}
