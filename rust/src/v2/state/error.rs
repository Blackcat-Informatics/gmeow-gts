// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The failures of the P12 state operations.

use std::{error::Error, fmt};

/// Why a state operation did not complete.
///
/// `Invalid`, `Continuation`, `Migration` and `Overflow` are the kinds of an invalid state record. A
/// `Continuation` is a definition that does not continue its admitted predecessor, and a
/// `Migration` is a migration record that does not bind the admitted predecessor pins.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum StateError {
    /// An invalid state field, record or image.
    Invalid(&'static str),
    /// A definition that does not continue its admitted predecessor (P12-3).
    Continuation(&'static str),
    /// A migration record that does not bind the admitted predecessor pins.
    Migration(&'static str),
    /// Layout arithmetic that leaves the unsigned 64-bit range (P12 section 1).
    Overflow(&'static str),
    /// An operation outside the supported view.
    Unsupported(&'static str),
    /// The page key is not available for the definition's protection.
    Opaque,
    /// A charge, a counter or a capacity refused its request. `requested` is the total that the
    /// refused charge would have made.
    Capacity {
        /// The resource that refused.
        resource: &'static str,
        /// The total that the charge requested.
        requested: u64,
    },
    /// Durability or publication is uncertain.
    Indeterminate(&'static str),
    /// The working extent is shorter than its layout.
    Incomplete(&'static str),
    /// A storage read, write or barrier failed.
    Io(&'static str),
    /// The caller's input is unusable. It is never absorbed into a verdict.
    Malformed(&'static str),
}

impl StateError {
    /// Whether the failure is an invalid state record of any kind.
    #[must_use]
    pub const fn is_invalid(&self) -> bool {
        matches!(
            self,
            Self::Invalid(_) | Self::Continuation(_) | Self::Migration(_) | Self::Overflow(_)
        )
    }
}

impl fmt::Display for StateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(what) => write!(formatter, "invalid state: {what}"),
            Self::Continuation(what) => write!(formatter, "invalid continuation: {what}"),
            Self::Migration(what) => write!(formatter, "invalid migration: {what}"),
            Self::Overflow(what) => write!(formatter, "state overflow: {what}"),
            Self::Unsupported(what) => write!(formatter, "unsupported state: {what}"),
            Self::Opaque => formatter.write_str("the page key is not available"),
            Self::Capacity {
                resource,
                requested,
            } => write!(formatter, "{resource} refused a request of {requested}"),
            Self::Indeterminate(what) => write!(formatter, "indeterminate: {what}"),
            Self::Incomplete(what) => write!(formatter, "incomplete: {what}"),
            Self::Io(what) => write!(formatter, "storage failure: {what}"),
            Self::Malformed(what) => write!(formatter, "unusable input: {what}"),
        }
    }
}

impl Error for StateError {}

/// The result of a state operation.
pub(super) type Result<T> = std::result::Result<T, StateError>;

/// Require `condition`, or fail with an invalid state record.
pub(super) const fn require(condition: bool) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(StateError::Invalid("invalid state record"))
    }
}
