// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! P12 working state: the deterministic records and fixed-width images, the slot envelopes and
//! private page protection, fixed-address recovery, direct publication over locked storage, and
//! the verifier of a checkpoint and handoff between two working files (P12 section 10).
//!
//! The verifier takes every release identifier, extent, pin, key, grant, head, asset name and
//! field mapping from its caller. Nothing in either file supplies that authority. It writes no
//! working byte and invokes no guest.

mod error;
mod handoff;
mod image;
mod publication;
mod recovery;
mod release;
mod slots;

pub use error::StateError;
pub use handoff::{
    check_clone, verify_handoff, Charge, Charges, FieldMap, FileAdmission, Handoff, HandoffLimits,
    Head, History, Request, SlotListing, Trust, Verdict, View, Work,
};
pub use image::{Field, FieldKind, FieldValue, Pin};
pub use publication::{freeze_blobs, frozen_manifest, initial_bytes, recover, LockedFile, Storage};
pub use recovery::{Layout, LayoutInput, Selection, State};
pub use release::{admit_release, Release, ReleaseRead};
pub use slots::{KeyLedger, Meter, Protection, Resource, Resources, Slot, SlotParts};
