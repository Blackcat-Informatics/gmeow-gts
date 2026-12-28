#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
#
# usage: observe_v2.sh build
#        observe_v2.sh run WORK_TSV READS_JSONL COMPACT_TSV COMPACTIONS_JSONL
#
# `build` builds the debug C ABI library, the R image (when R is not installed locally) and the
# package. `run` only runs r/scripts/observe_reads.R over the work lists.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CAPI="${ROOT}/rust/capi"
CAPI_TARGET="${ROOT}/rust/target/debug"
R_IMAGE="${R_IMAGE:-gmeow-gts-r-smoke:4.5.1}"
CAPI_REAL="$(readlink -f "${CAPI_TARGET}")"
SCRATCH="${ROOT}/.stage/r-observe"
R_LIB="${SCRATCH}/lib"
R_PKG="${SCRATCH}/package"

local_r() {
  [[ "${GTS_R_FORCE_DOCKER:-0}" != "1" ]] && command -v R >/dev/null 2>&1 && command -v Rscript >/dev/null 2>&1
}

in_container() {
  docker run --rm \
    --user "$(id -u):$(id -g)" \
    -e HOME=/tmp \
    -e GTS_LIB_DIR="${CAPI_REAL}" \
    -e LD_LIBRARY_PATH="${CAPI_REAL}" \
    -e R_LIBS_USER="${R_LIB}" \
    -v "${ROOT}:${ROOT}" \
    -v "${CAPI_REAL}:${CAPI_REAL}:ro" \
    -w "${ROOT}" \
    "${R_IMAGE}" "$@"
}

build() {
  cd "${ROOT}"
  cargo build --locked --manifest-path "${CAPI}/Cargo.toml"
  rm -rf "${R_LIB}" "${R_PKG}"
  mkdir -p "${R_LIB}"
  cp -R r "${R_PKG}"
  if local_r; then
    GTS_LIB_DIR="${CAPI_TARGET}" R CMD INSTALL --library="${R_LIB}" "${R_PKG}"
  else
    docker build -t "${R_IMAGE}" r
    in_container R CMD INSTALL --library="${R_LIB}" "${R_PKG}"
  fi
}

run() {
  if [[ $# -ne 4 ]]; then
    echo "usage: observe_v2.sh run WORK_TSV READS_JSONL COMPACT_TSV COMPACTIONS_JSONL" >&2
    exit 2
  fi
  cd "${ROOT}"
  if local_r; then
    LD_LIBRARY_PATH="${CAPI_TARGET}${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}" \
      R_LIBS_USER="${R_LIB}" Rscript r/scripts/observe_reads.R "$@"
  else
    in_container Rscript r/scripts/observe_reads.R "$@"
  fi
}

case "${1:-}" in
  build) build ;;
  run) shift; run "$@" ;;
  *) echo "usage: observe_v2.sh build | run WORK_TSV READS_JSONL COMPACT_TSV COMPACTIONS_JSONL" >&2; exit 2 ;;
esac
