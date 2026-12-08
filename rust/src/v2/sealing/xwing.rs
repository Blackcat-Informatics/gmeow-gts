// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The X-Wing KEM of the key-wrap suite (P8 section 9.1): ML-KEM-768 with X25519 under the
//! SHA3-256 combiner, as `draft-connolly-cfrg-xwing-kem-11` defines it.
//!
//! The decapsulation key is the 32-byte seed (`P8-52`); the public key is the 1,216-byte
//! encapsulation key; the ciphertext is 1,120 bytes and the shared secret 32. The X25519 output
//! is used as the draft computes it, with no further check.

use x_wing::{
    kem::common::{array::Array, typenum::consts::U64},
    Decapsulate, Decapsulator, EncapsulationKey, KeyExport,
};

/// The length of an X-Wing public key, `Npk` (P8 9.1).
pub const PUBLIC_KEY_LENGTH: usize = 1216;
/// The length of an X-Wing ciphertext, `Nenc` (P8 9.1).
pub const CIPHERTEXT_LENGTH: usize = 1120;
/// The length of the encapsulation randomness of the draft: 32 bytes for ML-KEM and 32 for
/// X25519.
pub const ENCAPSULATION_SEED_LENGTH: usize = 64;

/// A public key that is not a valid X-Wing encapsulation key (P8-60).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidPublicKey;

impl std::fmt::Display for InvalidPublicKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("the bytes are not an X-Wing encapsulation key")
    }
}

impl std::error::Error for InvalidPublicKey {}

/// The public key of the 32-byte seed `seed`: the ML-KEM-768 encapsulation key followed by the
/// X25519 public key.
#[must_use]
pub fn public_key(seed: &[u8; 32]) -> [u8; PUBLIC_KEY_LENGTH] {
    let key = x_wing::DecapsulationKey::from(*seed);
    let mut out = [0; PUBLIC_KEY_LENGTH];
    out.copy_from_slice(&key.encapsulation_key().to_bytes());
    out
}

/// Encapsulate to `public_key` with the explicit randomness `encapsulation_seed`, returning the
/// ciphertext and the shared secret.
///
/// The caller draws `encapsulation_seed` from a cryptographic random generator and never reuses
/// it (`P8-47`); the first 32 bytes feed ML-KEM and the last 32 feed X25519.
///
/// # Errors
///
/// Returns [`InvalidPublicKey`] when `public_key` is not a valid encapsulation key.
pub fn encapsulate(
    public_key: &[u8; PUBLIC_KEY_LENGTH],
    encapsulation_seed: &[u8; ENCAPSULATION_SEED_LENGTH],
) -> Result<([u8; CIPHERTEXT_LENGTH], [u8; 32]), InvalidPublicKey> {
    let key = EncapsulationKey::try_from(&public_key[..]).map_err(|_cause| InvalidPublicKey)?;
    let (ciphertext, shared) =
        key.encapsulate_deterministic(&Array::<u8, U64>::from(*encapsulation_seed));
    let mut out = [0; CIPHERTEXT_LENGTH];
    out.copy_from_slice(&ciphertext);
    Ok((out, shared.into()))
}

/// Decapsulate `ciphertext` with the seed `seed`, returning the shared secret.
///
/// X-Wing decapsulation is implicit-rejecting: a ciphertext that was not produced for the key
/// gives an unrelated secret, which fails at the authenticated decryption that follows.
#[must_use]
pub fn decapsulate(seed: &[u8; 32], ciphertext: &[u8; CIPHERTEXT_LENGTH]) -> [u8; 32] {
    let key = x_wing::DecapsulationKey::from(*seed);
    key.decapsulate(&(*ciphertext).into()).into()
}
