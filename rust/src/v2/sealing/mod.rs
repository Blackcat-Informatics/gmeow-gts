// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Sealed frames of registry version 2 (P8): the key schedule and the sealing cipher, the
//! X-Wing key wrap, the reader's key input and the opening of sealed frames.

mod code;
mod crypto;
mod depth;
pub mod hpke;
mod inner;
mod input;
mod members;
pub(crate) mod open;
pub mod xwing;

pub(crate) use code::malformed_code;
pub use code::SealedFinding;
pub use crypto::{
    associated_data, pad, padme, OpenFailure, SealKeys, SealRefused, AES256_GCM_SIV, DIGEST_LENGTH,
    TAG_LENGTH,
};
pub(in crate::v2) use inner::UnreadInner;
pub use inner::{InnerDetail, InnerFrame, MemberEntry, MemberIndex, PackUnits, Unit};
pub(crate) use input::{validate, ValidatedSealing};
pub use input::{InputStop, RecipientKey, RefusalReason, SealingInput, SealingRefusal, SegmentKey};
pub use open::{NotOpened, SealedOutcome, KEYS, SEALED};
