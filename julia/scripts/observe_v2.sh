#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
#
# Runs the shared v2 vectors through the Julia binding (protocol: scripts/check_wrapper_v2.py).
#
# usage: observe_v2.sh build
#        observe_v2.sh run WORK_TSV READS_JSONL COMPACT_TSV COMPACTIONS_JSONL
#
# `build` builds the debug C ABI library and, without a local Julia, the image smoke.sh uses;
# `run` only runs julia/scripts/observe_reads.jl. The module loads from julia/src through
# JULIA_LOAD_PATH, so the run neither instantiates nor writes into the package directory, and
# `build` precompiles it into a depot under .stage/ that `run` reuses.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CAPI_TARGET="${ROOT}/rust/target/debug"
JULIA_IMAGE="${JULIA_IMAGE:-gmeow-gts-julia-smoke:1.12.2}"
OBSERVER="${ROOT}/julia/scripts/observe_reads.jl"
LOAD_PATH_ENTRIES="${ROOT}/julia/src:@stdlib"
# The trailing separator keeps the image's default depots, which hold the stdlib caches.
DEPOT="${ROOT}/.stage/julia-observe-depot"
DEPOT_PATH_ENTRIES="${DEPOT}:"
# The observer runs its independent jobs on this many threads.
export JULIA_NUM_THREADS="${JULIA_NUM_THREADS:-8}"

local_julia() {
  [[ "${GTS_JULIA_FORCE_DOCKER:-0}" != "1" ]] && command -v julia >/dev/null 2>&1
}

# Runs julia with the arguments given, locally or in the image, with the checkout mounted at its
# own path so the absolute paths of the work lists resolve unchanged.
run_julia() {
  if local_julia; then
    case "$(uname -s)" in
      Darwin) LIB_NAME="libgts.dylib" ;;
      MINGW* | MSYS* | CYGWIN*) LIB_NAME="gts.dll" ;;
      *) LIB_NAME="libgts.so" ;;
    esac
    GTS_LIBGTS="${CAPI_TARGET}/${LIB_NAME}" JULIA_LOAD_PATH="${LOAD_PATH_ENTRIES}" \
      JULIA_DEPOT_PATH="${DEPOT_PATH_ENTRIES}" julia --startup-file=no "$@"
  else
    docker run --rm \
      --user "$(id -u):$(id -g)" \
      -e HOME=/tmp \
      -e GTS_LIBGTS=/gts-capi-target/libgts.so \
      -e LD_LIBRARY_PATH=/gts-capi-target \
      -e JULIA_NUM_THREADS="${JULIA_NUM_THREADS}" \
      -e JULIA_LOAD_PATH="${LOAD_PATH_ENTRIES}" \
      -e JULIA_DEPOT_PATH="${DEPOT_PATH_ENTRIES}" \
      -v "${ROOT}:${ROOT}" \
      -v "$(readlink -f "${CAPI_TARGET}"):/gts-capi-target:ro" \
      -w "${ROOT}" \
      "${JULIA_IMAGE}" \
      julia --startup-file=no "$@"
  fi
}

case "${1:-}" in
  build)
    [[ $# -eq 1 ]] || { echo "usage: observe_v2.sh build" >&2; exit 2; }
    cargo build --locked --manifest-path "${ROOT}/rust/capi/Cargo.toml"
    if ! local_julia; then
      if [[ "$(uname -s)" != "Linux" ]]; then
        echo "Julia is unavailable locally and the Docker fallback requires a Linux libgts build." >&2
        exit 1
      fi
      docker build -t "${JULIA_IMAGE}" "${ROOT}/julia"
    fi
    mkdir -p "${DEPOT}"
    run_julia -e 'using GmeowGTS'
    ;;
  run)
    [[ $# -eq 5 ]] || {
      echo "usage: observe_v2.sh run WORK_TSV READS_JSONL COMPACT_TSV COMPACTIONS_JSONL" >&2
      exit 2
    }
    shift
    args=()
    for path in "$@"; do
      args+=("$(realpath -m "${path}")")
    done
    run_julia "${OBSERVER}" "${args[@]}"
    ;;
  *)
    echo "usage: observe_v2.sh build | run WORK_TSV READS_JSONL COMPACT_TSV COMPACTIONS_JSONL" >&2
    exit 2
    ;;
esac
