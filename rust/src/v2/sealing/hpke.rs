// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The key wrap of registry version 2: HPKE base mode with X-Wing, HKDF-SHA256 and AES-256-GCM
//! (P8 section 9). The key schedule is RFC 9180 sections 4 and 5.1 written out over HKDF, as P8
//! 9.2 states it.

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm,
};
use ciborium::value::Value;
use hkdf::Hkdf;
use sha2::Sha256;

use super::xwing::{self, CIPHERTEXT_LENGTH, ENCAPSULATION_SEED_LENGTH, PUBLIC_KEY_LENGTH};
use crate::wire;

/// The code of the key-wrap suite `hpke_base_xwing` (P8 3.2).
pub const HPKE_BASE_XWING: u64 = 1;
/// The length of `wrapped`: the 32-byte segment key and the 16-byte tag.
pub const WRAPPED_LENGTH: usize = 48;
/// The `suite_id` of the suite: `HPKE`, then the KEM `0x647a`, the KDF `0x0001` and the AEAD
/// `0x0002`, each two bytes (P8 9.1).
const SUITE_ID: [u8; 10] = *b"HPKE\x64\x7a\x00\x01\x00\x02";
const VERSION: &[u8] = b"HPKE-v1";

/// The values of the HPKE key schedule of one wrap, as the known-answer record prints them.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Schedule {
    /// The AEAD key `key`.
    pub key: [u8; 32],
    /// The AEAD nonce `base_nonce`.
    pub base_nonce: [u8; 12],
}

/// The one recipient entry of a wrap (P8 9.2): HPKE's `enc` and its ciphertext.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Wrapped {
    /// `encapsulation`, 1,120 bytes.
    pub encapsulation: [u8; CIPHERTEXT_LENGTH],
    /// `wrapped`, 48 bytes.
    pub wrapped: [u8; WRAPPED_LENGTH],
}

/// A key wrap that cannot be written.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WrapError {
    /// The recipient public key is not a valid X-Wing encapsulation key (P8-60).
    PublicKey,
}

impl std::fmt::Display for WrapError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PublicKey => formatter.write_str("the recipient public key is not valid"),
        }
    }
}

impl std::error::Error for WrapError {}

/// `H_ctx(recipient_key_id, E([suite, public_key]))`, the identifier of a recipient public key
/// (P8 9.2).
#[must_use]
pub fn recipient_key_id(suite: u64, public_key: &[u8]) -> [u8; 32] {
    let message = wire::encode(&Value::Array(vec![
        Value::from(suite),
        Value::Bytes(public_key.to_vec()),
    ]));
    blake3::derive_key("gts2 recipient key id", &message)
}

/// `E(wrap_info)`, the HPKE `info` of a recipient entry: the segment's `h0`, the suite, the
/// recipient key identifier and the target key identifier (P8 9.2).
#[must_use]
pub fn wrap_info(
    header_identifier: &[u8; 32],
    suite: u64,
    recipient_key_id: &[u8; 32],
    target_key_id: &[u8; 32],
) -> Vec<u8> {
    wire::encode(&Value::Array(vec![
        Value::Bytes(header_identifier.to_vec()),
        Value::from(suite),
        Value::Bytes(recipient_key_id.to_vec()),
        Value::Bytes(target_key_id.to_vec()),
    ]))
}

/// `LabeledExtract(salt, label, ikm)` of RFC 9180 section 4.
fn labeled_extract(salt: &[u8], label: &[u8], ikm: &[u8]) -> (Vec<u8>, Hkdf<Sha256>) {
    let labeled: Vec<u8> = [VERSION, &SUITE_ID, label, ikm].concat();
    let (prk, hkdf) = Hkdf::<Sha256>::extract(Some(salt), &labeled);
    (prk.to_vec(), hkdf)
}

/// `LabeledExpand(prk, label, info, length)` of RFC 9180 section 4.
#[expect(
    clippy::expect_used,
    reason = "INVARIANT: the lengths asked for are 12 and 32 bytes, below the 255 blocks that HKDF can expand"
)]
fn labeled_expand(hkdf: &Hkdf<Sha256>, label: &[u8], info: &[u8], output: &mut [u8]) {
    let length = u16::try_from(output.len())
        .unwrap_or(u16::MAX)
        .to_be_bytes();
    hkdf.expand_multi_info(&[&length, VERSION, &SUITE_ID, label, info], output)
        .expect("INVARIANT: 12 and 32 bytes are below the HKDF limit");
}

/// The key schedule of HPKE base mode with empty `psk` and `psk_id` (RFC 9180 section 5.1).
#[must_use]
pub fn key_schedule(shared_secret: &[u8; 32], info: &[u8]) -> Schedule {
    let (psk_id_hash, _) = labeled_extract(&[], b"psk_id_hash", &[]);
    let (info_hash, _) = labeled_extract(&[], b"info_hash", info);
    let context: Vec<u8> = [&[0_u8][..], &psk_id_hash, &info_hash].concat();
    let (_, secret) = labeled_extract(shared_secret, b"secret", &[]);
    let mut key = [0; 32];
    let mut base_nonce = [0; 12];
    labeled_expand(&secret, b"key", &context, &mut key);
    labeled_expand(&secret, b"base_nonce", &context, &mut base_nonce);
    Schedule { key, base_nonce }
}

fn aead(schedule: &Schedule) -> (Aes256Gcm, aes_gcm::aead::Nonce<Aes256Gcm>) {
    (
        Aes256Gcm::new((&schedule.key).into()),
        aes_gcm::aead::Nonce::<Aes256Gcm>::from(schedule.base_nonce),
    )
}

/// Wrap the segment key `segment_key` to the recipient `public_key` with the encapsulation
/// randomness `encapsulation_seed` and the HPKE `info` (P8 9.2): `SealBase` with an empty `aad`.
///
/// The caller draws `encapsulation_seed` from a cryptographic random generator and never reuses
/// it (`P8-47`).
///
/// # Errors
///
/// Returns [`WrapError::PublicKey`] when `public_key` is not a valid encapsulation key.
pub fn wrap(
    public_key: &[u8; PUBLIC_KEY_LENGTH],
    encapsulation_seed: &[u8; ENCAPSULATION_SEED_LENGTH],
    info: &[u8],
    segment_key: &[u8; 32],
) -> Result<Wrapped, WrapError> {
    let (encapsulation, shared) = xwing::encapsulate(public_key, encapsulation_seed)
        .map_err(|_cause| WrapError::PublicKey)?;
    let schedule = key_schedule(&shared, info);
    let (cipher, nonce) = aead(&schedule);
    let sealed = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: segment_key,
                aad: &[],
            },
        )
        .map_err(|_cause| WrapError::PublicKey)?;
    let mut wrapped = [0; WRAPPED_LENGTH];
    wrapped.copy_from_slice(&sealed);
    Ok(Wrapped {
        encapsulation,
        wrapped,
    })
}

/// Unwrap a recipient entry with the recipient's seed (P8 9.2): `OpenBase` with an empty `aad`.
///
/// Returns `None` when the authenticated decryption refuses the entry, which is a failure of the
/// entry and no more (P8 9.4).
#[must_use]
pub fn unwrap(
    seed: &[u8; 32],
    info: &[u8],
    encapsulation: &[u8; CIPHERTEXT_LENGTH],
    wrapped: &[u8; WRAPPED_LENGTH],
) -> Option<[u8; 32]> {
    let shared = xwing::decapsulate(seed, encapsulation);
    let schedule = key_schedule(&shared, info);
    let (cipher, nonce) = aead(&schedule);
    let opened = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: wrapped,
                aad: &[],
            },
        )
        .ok()?;
    opened.try_into().ok()
}
