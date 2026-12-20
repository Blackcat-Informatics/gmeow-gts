// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The census gate's test cases that the census tool's own check does not cover: the
//! ledger's canonical form and the detector self-test. The production Clippy receipt,
//! the workspace census and the debt record are judged by `cargo raf-census check` and
//! the debt write in the `census` recipe of the justfile, not by test cases.

use std::error::Error;
use std::path::{Path, PathBuf};

use raf_census::{Gate, Ledger, LEDGER_FILE};

type TestResult = Result<(), Box<dyn Error>>;

/// The package directory that owns the workspace root and the ledger.
fn workspace_dir() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn ledger_path() -> PathBuf {
    workspace_dir().join(LEDGER_FILE)
}

/// The ledger is canonical (the reader refuses any other bytes) and states that the
/// repository has no helper job, no preferred provider and no reference selector,
/// because it depends on neither purrdf nor Katamari.
#[test]
fn ledger_is_canonical_and_declares_no_helper_or_provider() -> TestResult {
    let text = std::fs::read_to_string(ledger_path())?;
    let ledger = Ledger::from_turtle(&text)?;
    assert!(ledger.jobs().is_empty(), "the ledger declares a helper job");
    assert!(
        ledger.reference().is_empty(),
        "the ledger names a reference package, which needs a sealed registry"
    );
    assert_eq!(ledger.roots(), ["."], "the census scans the workspace root");
    Ok(())
}

/// The census build still finds what it is built to find: every built-in detector
/// and the fixed engine cases pass their positive and negative fixtures, so a clean
/// verdict from the census tool is not a detector that stopped detecting.
#[test]
fn census_self_test_passes_every_detector_case() {
    let outcome = Gate::workspace(workspace_dir()).self_test();
    assert!(!outcome.cases().is_empty(), "the self-test ran no case");
    let failed: Vec<String> = outcome
        .cases()
        .iter()
        .filter_map(|case| case.failure().map(|why| format!("{}: {why}", case.id())))
        .collect();
    assert!(failed.is_empty(), "{}", failed.join("\n"));
    assert!(outcome.passed());
}
