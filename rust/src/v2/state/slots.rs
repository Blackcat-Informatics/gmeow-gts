// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Fixed slot envelopes and private protection for P12 working files.

use std::{fmt, sync::Arc};

use aes_gcm_siv::{
    aead::{Aead, KeyInit, Payload},
    Aes256GcmSiv, Nonce,
};
use ciborium::value::Value;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;

use super::{
    error::{require, Result, StateError},
    image::Pin,
};
use crate::{
    v2::frame::{frame_identifier, payload_digest},
    wire,
};

/// Atomic per-secret accounting in nonrollbackable host storage.
///
/// Reservations survive failure. Deny unknown, exhausted or unavailable counters before key use.
/// A successful open releases only its own reservation.
pub trait KeyLedger: Send + Sync {
    /// Reserve `count` encryptions of the secret.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::Capacity`] when the counter is unknown or exhausted.
    fn reserve_encryptions(&self, count: u64) -> Result<()>;

    /// Reserve one failed opening before the secret is used to open.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::Capacity`] when the counter is unknown or exhausted.
    fn reserve_failed_open(&self) -> Result<()>;

    /// Release the reservation of an opening that succeeded.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::Capacity`] when the counter is unavailable.
    fn release_successful_open(&self) -> Result<()>;
}

/// A page secret, its identifier and the ledger that accounts for its use.
#[derive(Clone)]
pub struct Protection {
    /// The identifier of the secret.
    pub key_id: [u8; 32],
    secret: [u8; 32],
    /// The ledger of the secret.
    pub ledger: Arc<dyn KeyLedger>,
}

impl Protection {
    /// A protection of `secret` under `key_id`, accounted by `ledger`.
    #[must_use]
    pub fn new(key_id: [u8; 32], secret: [u8; 32], ledger: Arc<dyn KeyLedger>) -> Self {
        Self {
            key_id,
            secret,
            ledger,
        }
    }

    /// The secret.
    #[must_use]
    pub const fn secret(&self) -> &[u8; 32] {
        &self.secret
    }

    /// The protection of the same secret under another ledger.
    #[must_use]
    pub fn with_ledger(&self, ledger: Arc<dyn KeyLedger>) -> Self {
        Self {
            key_id: self.key_id,
            secret: self.secret,
            ledger,
        }
    }
}

impl fmt::Debug for Protection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Protection")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

/// Maximum cumulative operation costs, in bytes or primitive calls.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Resources {
    /// Bytes read.
    pub read: u64,
    /// Bytes written.
    pub write: u64,
    /// Bytes hashed.
    pub hashed: u64,
    /// Cryptographic operations.
    pub crypto: u64,
}

/// One metered resource.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Resource {
    /// Bytes read.
    Read,
    /// Bytes written.
    Write,
    /// Bytes hashed.
    Hashed,
    /// Cryptographic operations.
    Crypto,
}

impl Resource {
    const fn name(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Hashed => "hashed",
            Self::Crypto => "crypto",
        }
    }
}

/// The running totals of one operation against its limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Meter {
    /// The ceilings.
    pub limits: Resources,
    /// Bytes read so far.
    pub read: u64,
    /// Bytes written so far.
    pub write: u64,
    /// Bytes hashed so far.
    pub hashed: u64,
    /// Cryptographic operations so far.
    pub crypto: u64,
    /// Successful protected opens.
    pub opened: u64,
    /// Protected payload bytes of the successful opens.
    pub opened_bytes: u64,
}

impl Meter {
    /// A meter with nothing charged.
    #[must_use]
    pub const fn new(limits: Resources) -> Self {
        Self {
            limits,
            read: 0,
            write: 0,
            hashed: 0,
            crypto: 0,
            opened: 0,
            opened_bytes: 0,
        }
    }

    const fn total(&self, resource: Resource) -> (u64, u64) {
        match resource {
            Resource::Read => (self.read, self.limits.read),
            Resource::Write => (self.write, self.limits.write),
            Resource::Hashed => (self.hashed, self.limits.hashed),
            Resource::Crypto => (self.crypto, self.limits.crypto),
        }
    }

    /// Check every amount, in order, without charging.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::Capacity`] for the first resource that the amount would exceed.
    pub fn reserve(&self, amounts: &[(Resource, u64)]) -> Result<()> {
        for &(resource, amount) in amounts {
            let (spent, limit) = self.total(resource);
            let total = spent.saturating_add(amount);
            if total > limit {
                return Err(StateError::Capacity {
                    resource: resource.name(),
                    requested: total,
                });
            }
        }
        Ok(())
    }

    /// Check and charge every amount.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::Capacity`] for the first resource that the amount would exceed.
    /// Nothing is charged then.
    pub fn debit(&mut self, amounts: &[(Resource, u64)]) -> Result<()> {
        self.reserve(amounts)?;
        for &(resource, amount) in amounts {
            let slot = match resource {
                Resource::Read => &mut self.read,
                Resource::Write => &mut self.write,
                Resource::Hashed => &mut self.hashed,
                Resource::Crypto => &mut self.crypto,
            };
            *slot += amount;
        }
        Ok(())
    }
}

/// The record `[[1, digest], size]` of a pin.
pub(super) fn pin_record(pin: &Pin) -> Value {
    pin.record()
}

fn cipher(material: &[u8; 76]) -> Result<Aes256GcmSiv> {
    let key = <[u8; 32]>::try_from(&material[..32]).map_err(|_cause| StateError::Invalid("key"))?;
    Ok(Aes256GcmSiv::new((&key).into()))
}

fn nonce(material: &[u8; 76]) -> Result<Nonce> {
    let bytes =
        <[u8; 12]>::try_from(&material[32..44]).map_err(|_cause| StateError::Invalid("nonce"))?;
    Ok(Nonce::from(bytes))
}

fn bytes(value: &Value) -> Vec<u8> {
    wire::encode(value)
}

fn uint(value: u64) -> Vec<u8> {
    wire::encode(&Value::from(value))
}

/// The digest, protected payload and identifier of a prepared slot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SlotParts {
    /// The digest of the stored payload.
    pub digest: [u8; 32],
    /// The stored payload.
    pub stored: Vec<u8>,
    /// The identifier of the frame.
    pub identifier: [u8; 32],
}

/// One fixed frame of a working file: its place, its shape and its protection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Slot {
    /// The absolute offset of the frame.
    pub offset: usize,
    prefix: Vec<u8>,
    middle: Vec<u8>,
    /// The length of the plaintext.
    pub plain_size: usize,
    /// The length of the stored payload.
    pub size: usize,
    opener: [u8; 32],
    aad: Vec<u8>,
}

impl Slot {
    /// The slot of `bank` and `index` at `offset`, holding `plain_size` bytes of plaintext.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::Invalid`] when a size does not fit the platform.
    #[expect(
        clippy::too_many_arguments,
        reason = "a slot is fully identified by these nine independent facts of its release and place"
    )]
    pub fn at(
        offset: usize,
        opener: [u8; 32],
        release: [u8; 32],
        definition: Pin,
        revision: u64,
        bank: u64,
        index: u64,
        plain_size: usize,
        protection: Option<&Protection>,
    ) -> Result<Self> {
        let size = if protection.is_none() {
            plain_size
        } else {
            plain_size.div_ceil(256) * 256 + 80
        };
        let wide = size as u64;
        let content = Value::Array(vec![
            Value::from(revision),
            Value::Bytes(release.to_vec()),
            pin_record(&definition),
            Value::from(bank),
            Value::from(index),
            Value::from(wide),
        ]);
        let mut prefix = vec![0x8b, 0x02, 0x17, 0xf4, 0xf5];
        prefix.extend(bytes(&content));
        prefix.extend(uint(wide));
        prefix.extend([0x58, 0x20]);
        let mut head = uint(wide);
        head[0] |= 0x40;
        let mut middle = vec![0x81, 0x01];
        middle.extend(head);
        let aad = protection.map_or_else(Vec::new, |key| {
            bytes(&Value::Array(vec![
                Value::Text("gts2 private page".to_owned()),
                Value::Bytes(opener.to_vec()),
                content.clone(),
                Value::Bytes(key.key_id.to_vec()),
            ]))
        });
        Ok(Self {
            offset,
            prefix,
            middle,
            plain_size,
            size,
            opener,
            aad,
        })
    }

    /// The offset of the payload digest.
    #[must_use]
    pub fn digest_at(&self) -> usize {
        self.offset + self.prefix.len()
    }

    /// The offset of the stored payload.
    #[must_use]
    pub fn payload_at(&self) -> usize {
        self.digest_at() + 32 + self.middle.len()
    }

    /// The offset of the frame identifier.
    #[must_use]
    pub fn id_at(&self) -> usize {
        self.payload_at() + self.size + 2
    }

    /// The offset just after the frame.
    #[must_use]
    pub fn end(&self) -> usize {
        self.id_at() + 33
    }

    /// Require the fixed bytes of the frame around its payload.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::Invalid`] when a fixed byte differs.
    pub fn check_shape(&self, raw: &[u8]) -> Result<()> {
        let at = |from: usize, to: usize| raw.get(from..to).unwrap_or_default();
        require(at(self.offset, self.digest_at()) == self.prefix)?;
        require(at(self.digest_at() + 32, self.payload_at()) == self.middle)?;
        require(at(self.id_at() - 2, self.id_at()) == [0x58, 0x20])?;
        require(at(self.end() - 1, self.end()) == [0x80])
    }

    fn hash_cost(&self) -> u64 {
        // P1 frame hashes include the record head, opener and six identity fields.
        (self.size + 35 + self.prefix.len() - 2 + 32) as u64
    }

    fn protection_cost(&self) -> u64 {
        if self.aad.is_empty() {
            return 0;
        }
        let aad = self.aad.len() as u64;
        let size = self.size as u64;
        // HKDF extract, three expand blocks, AEAD and the outer commitment.
        32 + 3 * (aad + 1) + 64 + aad + size - 80 + aad + size - 32
    }

    fn keys(&self, secret: &[u8; 32], salt: &[u8], meter: &mut Meter) -> Result<[u8; 76]> {
        meter.debit(&[
            (Resource::Crypto, 4),
            (Resource::Hashed, 32 + 3 * (self.aad.len() as u64 + 1) + 64),
        ])?;
        let mut material = [0_u8; 76];
        Hkdf::<Sha256>::new(Some(salt), secret)
            .expand(&self.aad, &mut material)
            .map_err(|_cause| StateError::Invalid("key schedule"))?;
        Ok(material)
    }

    fn identity(&self, stored: &[u8], meter: &mut Meter) -> Result<([u8; 32], [u8; 32])> {
        meter.debit(&[(Resource::Hashed, self.hash_cost()), (Resource::Crypto, 2)])?;
        let digest = payload_digest(stored);
        let mut fields = self.prefix[2..].to_vec();
        fields.extend(digest);
        Ok((digest, frame_identifier(&self.opener, &fields)))
    }

    /// Open the slot. `None` is a failed integrity check, never a denied read.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::Capacity`] when the meter or the ledger refuses, and
    /// [`StateError::Invalid`] when the slot lies outside `raw` or its protection disagrees with
    /// `key`.
    pub fn open(
        &self,
        raw: &[u8],
        key: Option<&Protection>,
        meter: &mut Meter,
    ) -> Result<Option<(Vec<u8>, [u8; 32])>> {
        let area = |from: usize, to: usize| {
            raw.get(from..to)
                .ok_or(StateError::Invalid("slot outside the working file"))
        };
        let stored = area(self.payload_at(), self.id_at() - 2)?;
        let (digest, identifier) = self.identity(stored, meter)?;
        if digest != area(self.digest_at(), self.digest_at() + 32)?
            || identifier != area(self.id_at(), self.id_at() + 32)?
        {
            return Ok(None);
        }
        let Some(key) = key else {
            require(self.aad.is_empty())?;
            return Ok(Some((stored.to_vec(), identifier)));
        };
        require(!self.aad.is_empty())?;
        meter.reserve(&[
            (Resource::Crypto, 6),
            (Resource::Hashed, self.protection_cost()),
        ])?;
        key.ledger.reserve_failed_open()?;
        let aad = self.aad.len() as u64;
        let size = self.size as u64;
        let material = self.keys(key.secret(), &stored[..32], meter)?;
        meter.debit(&[(Resource::Crypto, 1), (Resource::Hashed, aad + size - 32)])?;
        let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(&material[44..]) else {
            return Err(StateError::Invalid("mac key"));
        };
        mac.update(&self.aad);
        mac.update(&stored[..stored.len() - 32]);
        if mac.verify_slice(&stored[stored.len() - 32..]).is_err() {
            return Ok(None);
        }
        meter.debit(&[(Resource::Crypto, 1), (Resource::Hashed, aad + size - 80)])?;
        let cipher = cipher(&material)?;
        let Ok(clear) = cipher.decrypt(
            &nonce(&material)?,
            Payload {
                msg: &stored[32..stored.len() - 32],
                aad: &self.aad,
            },
        ) else {
            return Ok(None);
        };
        if clear
            .get(self.plain_size..)
            .is_none_or(|rest| rest.iter().any(|byte| *byte != 0))
        {
            return Ok(None);
        }
        key.ledger.release_successful_open()?;
        meter.opened += 1;
        meter.opened_bytes += size;
        Ok(Some((clear[..self.plain_size].to_vec(), identifier)))
    }

    /// Encode `clear` for the slot after the caller reserves the whole transaction's
    /// encryptions. `salt` is fresh randomness from the host's cryptographic source.
    ///
    /// # Errors
    ///
    /// Returns [`StateError::Invalid`] when `clear` or `key` does not fit the slot, and
    /// [`StateError::Capacity`] when the meter refuses.
    pub fn prepare(
        &self,
        clear: &[u8],
        key: Option<&Protection>,
        meter: &mut Meter,
        salt: &[u8; 32],
    ) -> Result<SlotParts> {
        require(clear.len() == self.plain_size && self.aad.is_empty() == key.is_none())?;
        let mut stored = clear.to_vec();
        if let Some(key) = key {
            meter.reserve(&[
                (Resource::Crypto, 8),
                (Resource::Hashed, self.protection_cost() + self.hash_cost()),
            ])?;
            let aad = self.aad.len() as u64;
            let size = self.size as u64;
            let material = self.keys(key.secret(), salt, meter)?;
            meter.debit(&[(Resource::Crypto, 1), (Resource::Hashed, aad + size - 80)])?;
            let mut padded = clear.to_vec();
            padded.resize(self.size - 80, 0);
            let cipher = cipher(&material)?;
            let sealed = cipher
                .encrypt(
                    &nonce(&material)?,
                    Payload {
                        msg: &padded,
                        aad: &self.aad,
                    },
                )
                .map_err(|_cause| StateError::Invalid("seal"))?;
            meter.debit(&[(Resource::Crypto, 1), (Resource::Hashed, aad + size - 32)])?;
            let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(&material[44..]) else {
                return Err(StateError::Invalid("mac key"));
            };
            mac.update(&self.aad);
            mac.update(salt);
            mac.update(&sealed);
            stored = salt.to_vec();
            stored.extend(sealed);
            stored.extend(mac.finalize().into_bytes());
        }
        let (digest, identifier) = self.identity(&stored, meter)?;
        Ok(SlotParts {
            digest,
            stored,
            identifier,
        })
    }

    /// The bytes of the frame for prepared parts.
    #[must_use]
    pub fn envelope(&self, parts: &SlotParts) -> Vec<u8> {
        let mut frame = self.prefix.clone();
        frame.extend(parts.digest);
        frame.extend(&self.middle);
        frame.extend(&parts.stored);
        frame.extend([0x58, 0x20]);
        frame.extend(parts.identifier);
        frame.push(0x80);
        frame
    }
}
