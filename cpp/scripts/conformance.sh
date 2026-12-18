#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
#
# Runs the selected shared v2 read jobs through the C++ wrapper and writes the observations that
# scripts/report_v2_matrix.py reads.
#
# Usage: cpp/scripts/conformance.sh WORK_TSV OBSERVATIONS_JSONL
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "usage: cpp/scripts/conformance.sh WORK_TSV OBSERVATIONS_JSONL" >&2
  exit 2
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CAPI="${ROOT}/rust/capi"
CPP="${ROOT}/cpp"
CAPI_TARGET="${ROOT}/rust/target/debug"
CXX_BIN="${CXX:-c++}"

cargo build --locked --manifest-path "${CAPI}/Cargo.toml"

"${CXX_BIN}" -std=c++17 -Wall -Wextra -Werror \
  -I"${CPP}/include" \
  -I"${CAPI}/include" \
  "${CPP}/examples/conformance.cpp" \
  -L"${CAPI_TARGET}" -lgts \
  -Wl,-rpath,"${CAPI_TARGET}" \
  -o "${CAPI_TARGET}/gts-cpp-conformance"

LD_LIBRARY_PATH="${CAPI_TARGET}${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}" \
  "${CAPI_TARGET}/gts-cpp-conformance" "$1" "$2"
