#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
# usage: observe_v2.sh build
#        observe_v2.sh run WORK_TSV READS_JSONL COMPACT_TSV COMPACTIONS_JSONL
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CAPI="${ROOT}/rust/capi"
CAPI_TARGET="${ROOT}/rust/target/debug"
LUAJIT_IMAGE="${LUAJIT_IMAGE:-gmeow-gts-luajit-smoke:2.1}"

use_local() {
  [[ "${GTS_LUA_FORCE_DOCKER:-0}" != "1" ]] && command -v luajit >/dev/null 2>&1
}

case "$(uname -s)" in
  Darwin) LIB_NAME="libgts.dylib" ;;
  MINGW* | MSYS* | CYGWIN*) LIB_NAME="gts.dll" ;;
  *) LIB_NAME="libgts.so" ;;
esac

mode="${1:-}"
case "${mode}" in
  build)
    cd "${ROOT}"
    cargo build --locked --manifest-path "${CAPI}/Cargo.toml"
    if ! use_local; then
      docker build -t "${LUAJIT_IMAGE}" lua
    fi
    ;;
  run)
    if [[ $# -ne 5 ]]; then
      echo "usage: observe_v2.sh run WORK_TSV READS_JSONL COMPACT_TSV COMPACTIONS_JSONL" >&2
      exit 2
    fi
    shift
    cd "${ROOT}"
    if use_local; then
      GTS_LIBGTS="${CAPI_TARGET}/${LIB_NAME}" \
        LD_LIBRARY_PATH="${CAPI_TARGET}${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}" \
        DYLD_LIBRARY_PATH="${CAPI_TARGET}${DYLD_LIBRARY_PATH:+:${DYLD_LIBRARY_PATH}}" \
        LUA_PATH="${ROOT}/lua/?.lua;${ROOT}/lua/?/init.lua;${LUA_PATH:-}" \
        luajit lua/scripts/observe_reads.lua "$@"
    else
      docker run --rm \
        --user "$(id -u):$(id -g)" \
        -e GTS_LIBGTS=/gts-capi-target/libgts.so \
        -e LD_LIBRARY_PATH=/gts-capi-target \
        -e LUA_PATH="${ROOT}/lua/?.lua;${ROOT}/lua/?/init.lua;;" \
        -v "${ROOT}:${ROOT}" \
        -v "$(readlink -f "${CAPI_TARGET}"):/gts-capi-target" \
        -w "${ROOT}" \
        "${LUAJIT_IMAGE}" \
        luajit lua/scripts/observe_reads.lua "$@"
    fi
    ;;
  *)
    echo "usage: observe_v2.sh build | run WORK_TSV READS_JSONL COMPACT_TSV COMPACTIONS_JSONL" >&2
    exit 2
    ;;
esac
