// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The debits of one labelling run (L1 8.6), made against a read's labelling credit.
//!
//! A debit is made before the operation it measures, and a debit of zero is still an observation
//! point of the caller's signal.

use crate::v2::budget::{LabellingStage, ReadStopped, Stage, WorkBudget};

use super::LabellingError;

/// A sink for the debits of a labelling pass.
pub(crate) trait Meter {
    /// Debit `units` before the operation that they measure.
    fn debit(&mut self, units: u128) -> Result<(), LabellingError>;
}

/// A sink that makes no debit: the unmetered labelling of [`super::label`].
pub(crate) struct NoMeter;

impl Meter for NoMeter {
    fn debit(&mut self, _units: u128) -> Result<(), LabellingError> {
        Ok(())
    }
}

/// The labelling credit of a read, debited under one stage tag.
pub(crate) struct BudgetMeter<'b, 'w> {
    budget: &'b mut WorkBudget<'w>,
    stage: LabellingStage,
}

impl<'b, 'w> BudgetMeter<'b, 'w> {
    /// A meter that debits the labelling resource of `budget` under `stage`.
    pub(crate) fn new(budget: &'b mut WorkBudget<'w>, stage: LabellingStage) -> Self {
        Self { budget, stage }
    }
}

/// A meter that forwards each debit and keeps every debit in order, so that the same operations can
/// be debited again by a later pass (L1 8.6 item 12).
pub(crate) struct Recording<'m> {
    inner: &'m mut dyn Meter,
    entries: Vec<u128>,
}

impl<'m> Recording<'m> {
    /// A recording of the debits that are forwarded to `inner`.
    pub(crate) fn new(inner: &'m mut dyn Meter) -> Self {
        Self {
            inner,
            entries: Vec::new(),
        }
    }

    /// The debits in the order that they were made.
    pub(crate) fn into_entries(self) -> Vec<u128> {
        self.entries
    }
}

impl Meter for Recording<'_> {
    fn debit(&mut self, units: u128) -> Result<(), LabellingError> {
        self.inner.debit(units)?;
        self.entries.push(units);
        Ok(())
    }
}

/// Make the debits of a recorded pass again, in order (L1 8.6 item 12).
pub(crate) fn replay(entries: &[u128], meter: &mut dyn Meter) -> Result<(), LabellingError> {
    for &units in entries {
        meter.debit(units)?;
    }
    Ok(())
}

impl Meter for BudgetMeter<'_, '_> {
    fn debit(&mut self, units: u128) -> Result<(), LabellingError> {
        self.budget
            .debit(Stage::Labelling(self.stage), units)
            .map_err(LabellingError::from)
    }
}

impl From<ReadStopped> for LabellingError {
    fn from(stopped: ReadStopped) -> Self {
        Self::Stopped(stopped)
    }
}
