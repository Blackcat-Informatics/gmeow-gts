// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Case fields that the tests of the v2 vectors share.

use std::path::Path;

use serde_json::Value;

/// Whether `file` names a JSON document.
pub(crate) fn has_json_extension(file: &str) -> bool {
    Path::new(file)
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("json"))
}

/// A credit or limit that a case declares in its `capacity` object.
pub(crate) fn declared(case: &Value, key: &str) -> u64 {
    case["capacity"][key]
        .as_u64()
        .unwrap_or_else(|| panic!("the case declares {key}"))
}
