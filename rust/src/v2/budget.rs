// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The work budget of a read (P7 section 2.2): two credits, the stage tags and the typed stops.
//!
//! A read holds one remaining value for each credit. Every metered operation is debited before
//! it starts. A debit that its credit cannot cover ends the read with [`ReadStopped::Budget`]; a
//! caller signal observed at an observation point ends it with [`ReadStopped::Cancelled`].

use ciborium::value::Value;

use crate::wire;

/// The credit that a debit is taken from (P7 section 2.2).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Resource {
    /// The labelling credit, `labelling_units`.
    Labelling = 0,
    /// The cryptographic credit, `cryptographic_units`.
    Cryptographic = 1,
}

impl Resource {
    /// The code of the resource in a `budget` refusal: `labelling` is `0`, `cryptographic` is `1`.
    #[must_use]
    pub const fn code(self) -> u64 {
        self as u64
    }
}

/// A labelling invocation in a P7 read or P9 conversion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum LabellingStage {
    /// The `L1` run of the segment's own fold.
    OwnFold = 3,
    /// The `L1` run of the labelled set of the file.
    FileFold = 4,
    /// The `L1` run of the canonical check.
    CanonicalCheck = 6,
    /// Each `L1` run that the converter of `P9` performs outside compaction.
    Converter = 7,
    /// The `L1` run of 4.3 step 1 inside the converter's compaction.
    ConverterCompaction = 8,
}

/// The operation whose next debit exhausted its credit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stage {
    /// An L1 labelling in a P7 read or P9 conversion.
    Labelling(LabellingStage),
    /// Resolution of a P8 segment key.
    SealedKeyResolution,
    /// Opening a P8 sealed frame.
    SealedOpening,
    /// Verification of an ordinary signature.
    SignatureVerification,
    /// The canonicalization and validation of the caller's key inputs (`P6` 3.3, `P8` 4.4).
    KeyInputValidation,
}

impl Stage {
    /// The tag of the stage in the table of P7 section 2.2.
    #[must_use]
    pub const fn tag(self) -> u64 {
        match self {
            Self::SealedKeyResolution => 1,
            Self::SealedOpening => 2,
            Self::Labelling(stage) => stage as u64,
            Self::SignatureVerification => 5,
            Self::KeyInputValidation => 9,
        }
    }

    const fn resource(self) -> Resource {
        match self {
            Self::Labelling(_) => Resource::Labelling,
            _ => Resource::Cryptographic,
        }
    }
}

/// A debit that its credit cannot cover: the resource of the credit and the stage of the debit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BudgetRefusal {
    /// The credit that could not cover the debit.
    pub resource: Resource,
    /// The stage whose operation the debit would have started.
    pub stage: Stage,
}

/// The reason a read ended in place of its result (P7 section 1.1, `read_stopped`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadStopped {
    /// A debit failed: the variant `budget`.
    Budget(BudgetRefusal),
    /// The caller's signal was observed: the variant `cancelled`.
    Cancelled,
}

impl ReadStopped {
    /// The deterministic encoding of the `read_stopped`: `[1, resource, stage]` for `budget` and
    /// `[2]` for `cancelled`.
    #[must_use]
    pub fn encode(self) -> Vec<u8> {
        let value = match self {
            Self::Budget(refusal) => Value::Array(vec![
                Value::from(1_u64),
                Value::from(refusal.resource.code()),
                Value::from(refusal.stage.tag()),
            ]),
            Self::Cancelled => Value::Array(vec![Value::from(2_u64)]),
        };
        wire::encode(&value)
    }
}

/// The remaining credits of one read, and the caller's signal that it observes.
///
/// The signal is observed immediately before each debit and at each stage boundary. A signal
/// observed at a failed debit's observation point gives `cancelled`, not `budget`.
pub struct WorkBudget<'s> {
    remaining: [u64; 2],
    signal: Option<&'s dyn Fn() -> bool>,
}

impl std::fmt::Debug for WorkBudget<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WorkBudget")
            .field("remaining", &self.remaining)
            .finish_non_exhaustive()
    }
}

impl<'s> WorkBudget<'s> {
    /// Start a read with the two credits of its capacity and the caller's signal, if any.
    #[must_use]
    pub fn new(
        labelling_units: u64,
        cryptographic_units: u64,
        signal: Option<&'s dyn Fn() -> bool>,
    ) -> Self {
        Self {
            remaining: [labelling_units, cryptographic_units],
            signal,
        }
    }

    /// The credit of `resource` that the debits so far leave.
    #[must_use]
    pub fn remaining(&self, resource: Resource) -> u64 {
        self.remaining[resource as usize]
    }

    /// Observe the caller's signal at a stage boundary.
    ///
    /// # Errors
    ///
    /// Returns [`ReadStopped::Cancelled`] when the signal is observed.
    pub fn boundary(&self) -> Result<(), ReadStopped> {
        match self.signal {
            Some(signal) if signal() => Err(ReadStopped::Cancelled),
            _ => Ok(()),
        }
    }

    /// Charge the resource associated with this stage before starting its operation.
    ///
    /// A zero debit observes the signal and spends no credit. A charge above `2^64 - 1` fails.
    ///
    /// # Errors
    ///
    /// Returns [`ReadStopped::Cancelled`] when the signal is observed at this debit, and
    /// [`ReadStopped::Budget`] when the remaining credit of `resource` cannot cover `units`. In
    /// both cases no part of the operation may run, and the remaining credit is unchanged.
    pub fn debit(&mut self, stage: Stage, units: u128) -> Result<(), ReadStopped> {
        self.boundary()?;
        let resource = stage.resource();
        let slot = &mut self.remaining[resource as usize];
        let refused = ReadStopped::Budget(BudgetRefusal { resource, stage });
        let Ok(units) = u64::try_from(units) else {
            return Err(refused);
        };
        if units > *slot {
            return Err(refused);
        }
        *slot -= units;
        Ok(())
    }
}

/// `R(k)`: the rounds of a merge sort of `k` items, `ceil(log2 k)` for `k >= 2` and `0` below
/// (L1, "The work budget").
#[must_use]
pub(super) fn rounds(items: usize) -> u128 {
    if items < 2 {
        0
    } else {
        u128::from((items - 1).ilog2() + 1)
    }
}

/// `ceil(n / 8)`, the number of blocks of an `n`-byte length.
#[must_use]
pub(super) fn blocks(length: usize) -> u128 {
    u128::try_from(length).unwrap_or(u128::MAX).div_ceil(8)
}

/// The scan charge `1 + ceil(k / 8)` of one caller entry whose deterministic encoding is `k` bytes.
#[must_use]
pub(super) fn scan_charge(entry_length: usize) -> u128 {
    1 + blocks(entry_length)
}

/// The ordering charge `R(m) * Sigma` of `count` entries whose scan charges sum to `total`.
#[must_use]
pub(super) fn ordering_charge(count: usize, total: u128) -> u128 {
    rounds(count).saturating_mul(total)
}

/// The primitive charge `base + per_block * ceil(n / 8)` of one cryptographic operation (P7 2.2).
#[must_use]
pub(super) fn primitive_charge(base: u128, per_block: u128, length: usize) -> u128 {
    base.saturating_add(per_block.saturating_mul(blocks(length)))
}

#[cfg(test)]
mod tests {
    use super::{Stage, WorkBudget};

    /// INVARIANT: a charge above `2^64 - 1` is a failed debit under every credit, because no
    /// credit can hold it (P7 2.2, DEBIT ORDER AND REFUSAL, rule 3).
    #[test]
    fn a_charge_above_the_largest_credit_fails_even_under_the_largest_credit() {
        let mut budget = WorkBudget::new(u64::MAX, u64::MAX, None);
        let over = u128::from(u64::MAX) + 1;
        assert!(budget.debit(Stage::KeyInputValidation, over).is_err());
    }
}
