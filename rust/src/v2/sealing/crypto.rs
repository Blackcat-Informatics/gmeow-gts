// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The sealing cipher of registry version 2: the key schedule, the associated data, the padding
//! and the sealed plaintext (P8 sections 5 and 6).

use aes_gcm_siv::{
    aead::{Aead, KeyInit, Payload},
    Aes256GcmSiv, Nonce,
};
use ciborium::value::Value;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::wire;

/// The length of a segment key, a key identifier, a synthetic value and a header identifier.
pub const DIGEST_LENGTH: usize = 32;
/// The length of the authentication tag that follows the ciphertext of a sealed frame.
pub const TAG_LENGTH: usize = 16;
/// The code of the sealing cipher `aes256_gcm_siv` (P8 3.2).
pub const AES256_GCM_SIV: u64 = 1;
/// The code of the key purpose `aead` (P8 3.2).
const PURPOSE_AEAD: u64 = 1;
/// The code of the key purpose `commit` (P8 3.2).
const PURPOSE_COMMIT: u64 = 2;

/// The two keys that a segment key derives (P8 5): `K_aead`, the key of AES-256-GCM-SIV, and
/// `K_commit`, the key of the synthetic value.
#[derive(Clone, Eq, PartialEq)]
pub struct SealKeys {
    aead: [u8; 32],
    commit: [u8; 32],
}

impl std::fmt::Debug for SealKeys {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SealKeys(..)")
    }
}

/// The two ways the sealing cipher refuses a sealed frame (P8 7.2 steps 6 and 7).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpenFailure {
    /// The cipher refuses the triple `(nonce, associated data, ciphertext)` (`aead`).
    Aead,
    /// The cipher accepts it and the recomputed synthetic value differs (`commitment`).
    Commitment,
}

impl SealKeys {
    /// Derive `K_aead` and `K_commit` from the segment key `segment_key` for the cipher
    /// `aes256_gcm_siv` (P8 5): HKDF-SHA-256 with the salt `0^32` and the `info` `E([cipher,
    /// purpose])`.
    ///
    /// ```
    /// use gmeow_gts::v2::sealing::SealKeys;
    ///
    /// let keys = SealKeys::derive(&[7; 32]);
    /// let (synthetic_value, ciphertext) = keys.seal(b"place", b"payload")?;
    /// assert_eq!(
    ///     keys.open(b"place", &synthetic_value, &ciphertext).as_deref(),
    ///     Ok(&b"payload"[..])
    /// );
    /// assert!(keys.open(b"another place", &synthetic_value, &ciphertext).is_err());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn derive(segment_key: &[u8; 32]) -> Self {
        let (prk, _) = Hkdf::<Sha256>::extract(Some(&[0; 32]), segment_key);
        let prk: [u8; 32] = prk.into();
        Self {
            aead: expand(&prk, PURPOSE_AEAD),
            commit: expand(&prk, PURPOSE_COMMIT),
        }
    }

    /// The key of the AEAD, `K_aead`.
    #[must_use]
    pub const fn aead_key(&self) -> &[u8; 32] {
        &self.aead
    }

    /// The key of the synthetic value, `K_commit`.
    #[must_use]
    pub const fn commit_key(&self) -> &[u8; 32] {
        &self.commit
    }

    /// The synthetic value `sv = HMAC(K_commit, AD || P)` (P8 6.3).
    #[must_use]
    pub fn synthetic_value(&self, associated_data: &[u8], padded: &[u8]) -> [u8; 32] {
        let mut mac = commit_mac(&self.commit);
        mac.update(associated_data);
        mac.update(padded);
        mac.finalize().into_bytes().into()
    }

    /// Seal the padded plaintext `padded` under the associated data `associated_data`: the
    /// synthetic value and the ciphertext with its 16-byte tag (P8 6.4 steps 5 and 6).
    ///
    /// # Errors
    ///
    /// Returns [`SealRefused`] when the cipher refuses a plaintext or associated data above its
    /// length limit of `2^36` bytes (RFC 8452, section 6).
    pub fn seal(
        &self,
        associated_data: &[u8],
        padded: &[u8],
    ) -> Result<([u8; 32], Vec<u8>), SealRefused> {
        let sv = self.synthetic_value(associated_data, padded);
        let ciphertext = cipher(&self.aead)
            .encrypt(
                &nonce(&sv),
                Payload {
                    msg: padded,
                    aad: associated_data,
                },
            )
            .map_err(|_cause| SealRefused)?;
        Ok((sv, ciphertext))
    }

    /// Open the ciphertext `ciphertext` with the synthetic value `sv` and the associated data
    /// `associated_data` (P8 7.2 steps 6 and 7): the cipher decrypts, and the synthetic value is
    /// recomputed and compared whole in constant time.
    ///
    /// # Errors
    ///
    /// Returns [`OpenFailure::Aead`] when the cipher refuses the frame and
    /// [`OpenFailure::Commitment`] when the cipher accepts it and the synthetic value differs.
    pub fn open(
        &self,
        associated_data: &[u8],
        sv: &[u8; 32],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, OpenFailure> {
        let padded = cipher(&self.aead)
            .decrypt(
                &nonce(sv),
                Payload {
                    msg: ciphertext,
                    aad: associated_data,
                },
            )
            .map_err(|_cause| OpenFailure::Aead)?;
        let mut mac = commit_mac(&self.commit);
        mac.update(associated_data);
        mac.update(&padded);
        // `verify_slice` compares all 32 bytes in constant time (P8-24).
        mac.verify_slice(sv)
            .map_err(|_cause| OpenFailure::Commitment)?;
        Ok(padded)
    }
}

/// The cipher refuses to seal: the plaintext or the associated data is above its length limit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SealRefused;

impl std::fmt::Display for SealRefused {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("the sealing cipher refuses a plaintext above its length limit")
    }
}

impl std::error::Error for SealRefused {}

/// `HKDF-Expand(PRK, E([cipher, purpose]), 32)` of the key schedule (P8 5).
fn expand(prk: &[u8; 32], purpose: u64) -> [u8; 32] {
    let info = wire::encode(&Value::Array(vec![
        Value::from(AES256_GCM_SIV),
        Value::from(purpose),
    ]));
    expand_block(prk, &[&info])
}

/// The HMAC-SHA-256 of a key of 32 bytes. HMAC pads a key shorter than its block with zeros, so the
/// key stands in a block of 64 bytes, which the type of the block accepts without a length check.
fn commit_mac(key: &[u8; 32]) -> Hmac<Sha256> {
    let mut block = [0_u8; 64];
    block[..32].copy_from_slice(key);
    Hmac::<Sha256>::new(&block.into())
}

/// `HKDF-Expand(prk, info, 32)` of RFC 5869: the first block of the expansion, which is the
/// whole output of 32 bytes, so that no length can exceed the 255 blocks that HKDF allows. `info`
/// is the concatenation of `parts`.
pub(super) fn expand_block(prk: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = commit_mac(prk);
    for part in parts {
        mac.update(part);
    }
    mac.update(&[1]);
    mac.finalize().into_bytes().into()
}

fn cipher(key: &[u8; 32]) -> Aes256GcmSiv {
    Aes256GcmSiv::new(key.into())
}

fn nonce(sv: &[u8; 32]) -> Nonce {
    let mut bytes = [0; 12];
    bytes.copy_from_slice(&sv[..12]);
    Nonce::from(bytes)
}

/// The associated data of a sealed frame, `AD = E([h0, key_id, context, key_index, ordinal])`
/// (P8 6.2).
#[must_use]
pub fn associated_data(
    header_identifier: &[u8; 32],
    key_id: &[u8; 32],
    context: &[u8],
    key_index: u64,
    ordinal: u64,
) -> Vec<u8> {
    wire::encode(&Value::Array(vec![
        Value::Bytes(header_identifier.to_vec()),
        Value::Bytes(key_id.to_vec()),
        Value::Bytes(context.to_vec()),
        Value::from(key_index),
        Value::from(ordinal),
    ]))
}

/// `padme(n)` of P8 6.5: `n` below 2 is unchanged, and otherwise `n` is rounded up to a multiple
/// of `2^z` with `e = floor(log2 n)`, `s = floor(log2 e) + 1` and `z = e - s`.
#[must_use]
pub fn padme(length: usize) -> usize {
    if length < 2 {
        return length;
    }
    let exponent = length.ilog2();
    let shift = exponent - (exponent.ilog2() + 1);
    let quantum = 1_usize << shift;
    length.div_ceil(quantum).saturating_mul(quantum)
}

/// `pad(x)` of P8 6.5: `x` followed by zero bytes up to `padme(len(x))`.
#[must_use]
pub fn pad(mut plaintext: Vec<u8>) -> Vec<u8> {
    plaintext.resize(padme(plaintext.len()), 0);
    plaintext
}

#[cfg(test)]
mod tests {
    use super::{padme, SealKeys};

    /// INVARIANT: `padme` reproduces the examples that P8 6.5 prints, and never pads a length
    /// that is already a multiple of its quantum.
    #[test]
    fn padme_reproduces_the_printed_examples() {
        for (length, padded) in [
            (0, 0),
            (1, 1),
            (82, 88),
            (100, 104),
            (129, 144),
            (1000, 1024),
            (1 << 27, 1 << 27),
        ] {
            assert_eq!(padme(length), padded, "padme({length})");
        }
    }

    /// INVARIANT: a sealed frame that is opened with a flipped byte of its ciphertext, or under
    /// another associated data, is refused, and the commitment is compared whole.
    #[test]
    fn a_flipped_ciphertext_or_another_place_is_refused() {
        let keys = SealKeys::derive(&[7; 32]);
        let (sv, ciphertext) = keys
            .seal(b"place", b"payload bytes")
            .expect("a short plaintext");
        assert_eq!(
            keys.open(b"place", &sv, &ciphertext).as_deref(),
            Ok(&b"payload bytes"[..])
        );
        assert!(keys.open(b"another place", &sv, &ciphertext).is_err());
        let mut flipped = ciphertext;
        flipped[0] ^= 1;
        assert!(keys.open(b"place", &sv, &flipped).is_err());
    }
}
