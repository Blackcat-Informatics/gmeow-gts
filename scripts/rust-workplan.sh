#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
#
# Workplan gate for the Rust package: the capability documents and the changes in
# progress against the sources, and the debt record of their orphan lines. A test that
# no capability binds fails it. The commit hook and `just workplan` run this script.
#
# The command and the `raf-workplan` dev-dependency must be the same release. Install
# the command with:
#   cargo install --locked --version "=<version>" cargo-raf-workplan
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
wanted="$(sed -n 's/^raf-workplan = "=\(.*\)"$/\1/p' rust/Cargo.toml)"
if [[ -z "$wanted" ]]; then
  echo "rust/Cargo.toml has no exact raf-workplan dev-dependency" >&2
  exit 1
fi
installed="$(cargo raf-workplan --version | awk '{print $NF}')"
if [[ "$installed" != "$wanted" ]]; then
  echo "cargo-raf-workplan $installed is installed but raf-workplan =$wanted is locked; run: cargo install --locked --version =$wanted cargo-raf-workplan" >&2
  exit 1
fi

cargo raf-workplan --root "$root" debt --write
git diff --exit-code -- work/debt/default.md
cargo raf-workplan --root "$root" check
