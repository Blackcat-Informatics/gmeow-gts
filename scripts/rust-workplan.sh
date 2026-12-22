#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
#
# Workplan gate for the Rust package: the capability documents and the changes in
# progress against the sources, and the debt record of their orphan lines. A test that
# no capability binds fails it. The commit hook and `just workplan` run this script.
#
# Install the command with:
#   cargo install --locked --version "=<version>" cargo-raf-workplan
# where <version> is the raf-workplan dev-dependency of rust/Cargo.toml.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
cargo raf-workplan --root "$root" debt --write
git diff --exit-code -- work/debt/default.md
cargo raf-workplan --root "$root" check
