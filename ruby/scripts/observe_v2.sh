#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
#
# usage: observe_v2.sh build
#        observe_v2.sh run WORK_TSV READS_JSONL COMPACT_TSV COMPACTIONS_JSONL
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CAPI="${ROOT}/rust/capi"
CAPI_TARGET="${ROOT}/rust/target/debug"
RUBY_IMAGE="${RUBY_IMAGE:-gmeow-gts-ruby-ffi-smoke:3.4}"

use_local() {
  [[ "${GTS_RUBY_FORCE_DOCKER:-0}" != "1" ]] &&
    command -v ruby >/dev/null 2>&1 &&
    ruby -rffi -e 'exit 0' >/dev/null 2>&1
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
      docker build -t "${RUBY_IMAGE}" ruby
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
        ruby -I ruby/lib ruby/scripts/observe_reads.rb "$@"
    else
      if [[ "$(uname -s)" != "Linux" ]]; then
        echo "Ruby with ffi is unavailable locally and the Docker fallback requires a Linux libgts build." >&2
        exit 1
      fi
      docker run --rm \
        --user "$(id -u):$(id -g)" \
        -e GTS_LIBGTS=/gts-capi-target/libgts.so \
        -e LD_LIBRARY_PATH=/gts-capi-target \
        -v "${ROOT}:${ROOT}" \
        -v "$(readlink -f "${CAPI_TARGET}"):/gts-capi-target" \
        -w "${ROOT}" \
        "${RUBY_IMAGE}" \
        ruby -I ruby/lib ruby/scripts/observe_reads.rb "$@"
    fi
    ;;
  *)
    echo "usage: observe_v2.sh build | run WORK_TSV READS_JSONL COMPACT_TSV COMPACTIONS_JSONL" >&2
    exit 2
    ;;
esac
