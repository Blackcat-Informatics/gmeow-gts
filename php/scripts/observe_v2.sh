#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
#
# Runs the shared v2 work lists through the PHP C ABI wrapper (scripts/check_wrapper_v2.py).
#
# usage: observe_v2.sh build
#        observe_v2.sh run WORK_TSV READS_JSONL COMPACT_TSV COMPACTIONS_JSONL
#
# `build` builds the debug C ABI library and, without a local PHP with FFI, the container image;
# `run` only runs php/tools/observe_reads.php.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CAPI="${ROOT}/rust/capi"
CAPI_TARGET="${ROOT}/rust/target/debug"
OBSERVER="${ROOT}/php/tools/observe_reads.php"
PHP_FFI_IMAGE="${PHP_FFI_IMAGE:-gmeow-gts-php-ffi-smoke:8.4}"

case "$(uname -s)" in
  Darwin)
    LIB_NAME="libgts.dylib"
    ;;
  MINGW* | MSYS* | CYGWIN*)
    LIB_NAME="gts.dll"
    ;;
  *)
    LIB_NAME="libgts.so"
    ;;
esac

has_php_ffi() {
  command -v php >/dev/null 2>&1 && php -m | grep -Eq '^FFI$'
}

usage() {
  echo "usage: observe_v2.sh build | run WORK_TSV READS_JSONL COMPACT_TSV COMPACTIONS_JSONL" >&2
  exit 2
}

[[ $# -ge 1 ]] || usage

case "$1" in
  build)
    [[ $# -eq 1 ]] || usage
    cargo build --locked --manifest-path "${CAPI}/Cargo.toml"
    if ! has_php_ffi; then
      if [[ "$(uname -s)" != "Linux" ]]; then
        echo "PHP FFI is unavailable locally and the Docker fallback requires a Linux libgts build." >&2
        exit 1
      fi
      docker build -t "${PHP_FFI_IMAGE}" "${ROOT}/php"
    fi
    ;;
  run)
    [[ $# -eq 5 ]] || usage
    shift
    if has_php_ffi; then
      export GTS_LIBGTS="${CAPI_TARGET}/${LIB_NAME}"
      export LD_LIBRARY_PATH="${CAPI_TARGET}${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}"
      export DYLD_LIBRARY_PATH="${CAPI_TARGET}${DYLD_LIBRARY_PATH:+:${DYLD_LIBRARY_PATH}}"
      exec php -d ffi.enable=1 "${OBSERVER}" "$@"
    fi
    if [[ "$(uname -s)" != "Linux" ]]; then
      echo "PHP FFI is unavailable locally and the Docker fallback requires a Linux libgts build." >&2
      exit 1
    fi
    # The work lists name inputs by absolute path inside the checkout, so the checkout is mounted
    # at its own path; the output paths are made absolute for the same reason.
    args=()
    for arg in "$@"; do
      args+=("$(realpath -m "${arg}")")
    done
    exec docker run --rm \
      --user "$(id -u):$(id -g)" \
      -e GTS_LIBGTS="/gts-capi-target/${LIB_NAME}" \
      -e LD_LIBRARY_PATH=/gts-capi-target \
      -v "${ROOT}:${ROOT}" \
      -v "$(readlink -f "${CAPI_TARGET}"):/gts-capi-target:ro" \
      -w "${ROOT}" \
      "${PHP_FFI_IMAGE}" \
      php -d ffi.enable=1 "${OBSERVER}" "${args[@]}"
    ;;
  *)
    usage
    ;;
esac
