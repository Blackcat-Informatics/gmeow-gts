#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
#
# Builds and runs the C++ wrapper's v2 observer for scripts/check_wrapper_v2.py.
#
# Usage: cpp/scripts/observe_v2.sh build
#        cpp/scripts/observe_v2.sh run WORK_TSV READS_JSONL COMPACT_TSV COMPACTIONS_JSONL
#
# `build` compiles the debug C ABI library and the observer; `run` only runs the observer.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CAPI="${ROOT}/rust/capi"
CPP="${ROOT}/cpp"
CAPI_TARGET="${ROOT}/rust/target/debug"
OBSERVER="${CAPI_TARGET}/gts-cpp-conformance"
CXX_BIN="${CXX:-c++}"

usage() {
  echo "usage: cpp/scripts/observe_v2.sh build | run WORK_TSV READS_JSONL COMPACT_TSV COMPACTIONS_JSONL" >&2
  exit 2
}

case "${1:-}" in
  build)
    [[ $# -eq 1 ]] || usage
    cargo build --locked --manifest-path "${CAPI}/Cargo.toml"
    "${CXX_BIN}" -std=c++17 -O2 -Wall -Wextra -Werror \
      -I"${CPP}/include" \
      -I"${CAPI}/include" \
      "${CPP}/examples/conformance.cpp" \
      -L"${CAPI_TARGET}" -lgts \
      -Wl,-rpath,"${CAPI_TARGET}" \
      -o "${OBSERVER}"
    ;;
  run)
    [[ $# -eq 5 ]] || usage
    if [[ ! -x "${OBSERVER}" ]]; then
      echo "observe_v2.sh: ${OBSERVER} is missing; run cpp/scripts/observe_v2.sh build first" >&2
      exit 1
    fi
    LD_LIBRARY_PATH="${CAPI_TARGET}${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}" \
      "${OBSERVER}" "$2" "$3" "$4" "$5"
    ;;
  *)
    usage
    ;;
esac
