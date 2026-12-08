// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The work budget of a wire read (P7 section 2.2): the key-input schedule, the sealing and
//! labelling stages and the ordinary-signature stage.

use std::collections::{HashMap, HashSet};

use super::{
    budget::{rounds, BudgetRefusal, ReadStopped, Stage, WorkBudget},
    parity::head_size,
    sealing::{validate, InputStop, SealingRefusal, ValidatedSealing},
    signature::{HeldKey, KeyInputs, SignatureReason, COMPOSITE},
};

// E(key_id) is a two-byte byte-string head followed by 32 octets.
const TRUST_SCAN: u128 = 1 + 34_u128.div_ceil(8);

/// The P7 stage that spent the wire reader's cryptographic credit.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[repr(u8)]
pub enum SignatureStage {
    /// An eligible ordinary signature (P6 step 6).
    Verification = 5,
    /// Admission of caller-supplied held keys.
    KeyInput = 9,
}

/// A P7 stop replaces all observations from the read.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum WireWorkStop {
    /// The cryptographic credit cannot cover the next operation at this stage.
    CryptographicBudget(SignatureStage),
    /// The credit of a stage outside the signature stages cannot cover its next operation: a
    /// labelling run, the resolution of a segment key or the opening of a sealed frame.
    Budget(BudgetRefusal),
    /// The reader observed the caller's cancellation signal.
    Cancelled,
}

impl WireWorkStop {
    /// The `read_stopped` of P7 section 1.1 that this stop encodes.
    #[must_use]
    pub fn read_stopped(self) -> ReadStopped {
        match self {
            Self::CryptographicBudget(stage) => ReadStopped::Budget(BudgetRefusal {
                resource: super::budget::Resource::Cryptographic,
                stage: match stage {
                    SignatureStage::Verification => Stage::SignatureVerification,
                    SignatureStage::KeyInput => Stage::KeyInputValidation,
                },
            }),
            Self::Budget(refusal) => ReadStopped::Budget(refusal),
            Self::Cancelled => ReadStopped::Cancelled,
        }
    }
}

impl From<ReadStopped> for WireWorkStop {
    fn from(stop: ReadStopped) -> Self {
        match stop {
            ReadStopped::Cancelled => Self::Cancelled,
            ReadStopped::Budget(refusal) => match refusal.stage {
                Stage::SignatureVerification => {
                    Self::CryptographicBudget(SignatureStage::Verification)
                }
                Stage::KeyInputValidation => Self::CryptographicBudget(SignatureStage::KeyInput),
                _ => Self::Budget(refusal),
            },
        }
    }
}

impl std::fmt::Display for WireWorkStop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CryptographicBudget(stage) => write!(
                f,
                "cryptographic credit exhausted at stage {}",
                *stage as u8
            ),
            Self::Budget(refusal) => write!(f, "credit exhausted at stage {}", refusal.stage.tag()),
            Self::Cancelled => f.write_str("read cancelled"),
        }
    }
}

impl std::error::Error for WireWorkStop {}

pub(super) struct WireVerifier<'k, 's> {
    trusted: HashSet<[u8; 32]>,
    keys: HashMap<[u8; 32], Option<&'k [u8]>>,
    budget: WorkBudget<'s>,
    sealing: ValidatedSealing,
}

/// The outcome of admitting the key inputs of a read.
pub(super) enum Admission<'k, 's> {
    /// The key inputs are admitted and the read may begin.
    Admitted(Box<WireVerifier<'k, 's>>),
    /// The sealing input is not valid (P8 4.4).
    Refused(SealingRefusal),
}

impl<'k, 's> WireVerifier<'k, 's> {
    pub(super) fn admit(
        inputs: &KeyInputs<'k>,
        labelling_units: u64,
        remaining: u64,
        cancelled: Option<&'s dyn Fn() -> bool>,
        registry_version: u64,
    ) -> Result<Admission<'k, 's>, WireWorkStop> {
        let (trusted, offered) = (inputs.trusted_keys, inputs.held_keys);
        let mut verifier = Self {
            trusted: HashSet::new(),
            keys: HashMap::new(),
            budget: WorkBudget::new(labelling_units, remaining, cancelled),
            sealing: ValidatedSealing::default(),
        };
        verifier.boundary()?;
        for _ in trusted {
            verifier.debit(SignatureStage::KeyInput, TRUST_SCAN)?;
        }
        verifier.debit(
            SignatureStage::KeyInput,
            rounds(trusted.len()) * trusted.len() as u128 * TRUST_SCAN,
        )?;
        verifier.trusted.extend(trusted.iter().copied());
        let mut keys = Vec::new();
        let mut total = 0_u128;
        for key in offered {
            let size = key.public_key.len() as u64;
            // Array of three, the fixed 32-byte identifier and its two-byte head,
            // the algorithm, then the public key and its byte-string head.
            let entry = 35
                + u128::from(head_size(key.algorithm))
                + u128::from(head_size(size))
                + u128::from(size);
            let scan = 1 + entry.div_ceil(8);
            verifier.debit(SignatureStage::KeyInput, scan)?;
            total += scan;
            keys.push(key);
        }
        verifier.debit(SignatureStage::KeyInput, rounds(keys.len()) * total)?;
        keys.sort_unstable_by(|a, b| a.compare_encoded(b));
        keys.dedup();
        for key in keys {
            let consistent = if key.algorithm == COMPOSITE {
                verifier.debit(
                    SignatureStage::KeyInput,
                    64 + (key.public_key.len() as u128).div_ceil(8),
                )?;
                HeldKey::identifier(key.algorithm, &key.public_key) == key.key_id
            } else {
                false
            };
            let filed = verifier.keys.entry(key.key_id).or_default();
            if consistent && filed.is_none() {
                *filed = Some(key.public_key.as_slice());
            }
        }
        if registry_version >= 2 {
            match validate(&inputs.sealing, &mut verifier.budget) {
                Ok(sealing) => verifier.sealing = sealing,
                Err(InputStop::Stopped(stop)) => return Err(stop.into()),
                Err(InputStop::Refused(refusal)) => return Ok(Admission::Refused(refusal)),
            }
        }
        Ok(Admission::Admitted(Box::new(verifier)))
    }

    /// The validated sealing input and the work budget, for the opening of sealed frames and the
    /// labelling of folds.
    pub(super) fn sealing_and_work(&mut self) -> (&ValidatedSealing, &mut WorkBudget<'s>) {
        (&self.sealing, &mut self.budget)
    }

    pub(super) fn trusts(&self, id: &[u8; 32]) -> bool {
        self.trusted.contains(id)
    }

    pub(super) fn lookup(&self, id: &[u8; 32]) -> Result<&'k [u8], SignatureReason> {
        self.keys
            .get(id)
            .ok_or(SignatureReason::KeyNotHeld)?
            .ok_or(SignatureReason::KeyMismatch)
    }

    pub(super) fn charge_signature(&mut self) -> Result<(), WireWorkStop> {
        // P7 charges 64 + ceil(32 / 8) for the 32-byte subject digest.
        self.debit(SignatureStage::Verification, 68)
    }

    pub(super) fn boundary(&self) -> Result<(), WireWorkStop> {
        self.budget
            .boundary()
            .map_err(|_cancelled| WireWorkStop::Cancelled)
    }

    fn debit(&mut self, stage: SignatureStage, units: u128) -> Result<(), WireWorkStop> {
        let operation = match stage {
            SignatureStage::KeyInput => Stage::KeyInputValidation,
            SignatureStage::Verification => Stage::SignatureVerification,
        };
        self.budget
            .debit(operation, units)
            .map_err(|stop| match stop {
                ReadStopped::Cancelled => WireWorkStop::Cancelled,
                ReadStopped::Budget(_) => WireWorkStop::CryptographicBudget(stage),
            })
    }
}
