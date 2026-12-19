// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The checks of PF-bundle (section 6) over the nested-file terms of the fold of the whole file.
//! Checks `4` and `5` judge the nested reads of section 4, which this encoder does not make: a
//! term that those checks would judge refuses the read.

use std::collections::BTreeMap;

use super::Whole;
use crate::v2::file_result::ResultError;

/// The number of checks that PF-bundle defines.
pub(super) const CHECKS: u64 = 5;

/// The class of a nested-file term (PF-bundle section 2).
const NESTED_FILE: &str = "https://w3id.org/gts/pf/bundle#NestedFile";
/// The size `Smax` (PF-bundle section 3).
const SIZE: u64 = 1 << 32;

/// The checks `1` to `checks` of PF-bundle, as each failing check and the number of nested-file
/// terms for which it is the first failing check, in ascending order of check.
///
/// # Errors
///
/// Returns [`ResultError::Unsupported`] when a term reaches check `4`, which needs the nested
/// read of its blob.
pub(super) fn violations(whole: &Whole<'_>, checks: u64) -> Result<Vec<(u64, u64)>, ResultError> {
    let graph = &whole.graph;
    let mut failed: BTreeMap<u64, u64> = BTreeMap::new();
    if checks == 0 {
        return Ok(Vec::new());
    }
    for term in graph.nodes_of(graph.iri(NESTED_FILE)) {
        if let Some(check) = first_failure(whole, term, checks)? {
            *failed.entry(check).or_default() += 1;
        }
    }
    Ok(failed.into_iter().collect())
}

/// The first of the checks `1` to `checks` that the nested-file term `term` fails. A term whose
/// bound blob has no verified declaration and one that is refused or not run is judged by checks
/// `1` and `2` only (PF-bundle-15).
fn first_failure(whole: &Whole<'_>, term: usize, checks: u64) -> Result<Option<u64>, ResultError> {
    let mut bound = whole
        .graph
        .bindings()
        .iter()
        .filter(|&&(bound, _)| bound == term);
    let (Some(&(_, Some(name))), None) = (bound.next(), bound.next()) else {
        return Ok(Some(1));
    };
    if checks < 2 {
        return Ok(None);
    }
    let entry = whole.projection.blobs().get(&name);
    if entry.is_some_and(|entry| entry.length > SIZE) {
        return Ok(Some(2));
    }
    if checks < 3 {
        return Ok(None);
    }
    if !entry.is_some_and(|entry| entry.present) {
        return Ok(Some(3));
    }
    let state = whole.blobs.get(&name.1).copied().unwrap_or_default();
    if !state.verified {
        return Ok((!state.unchecked).then_some(3));
    }
    if checks < 4 {
        return Ok(None);
    }
    Err(ResultError::Unsupported(
        "the nested read of a PF-bundle nested file",
    ))
}
