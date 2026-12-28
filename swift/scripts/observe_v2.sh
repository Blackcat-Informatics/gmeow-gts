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
SWIFT_IMAGE="${SWIFT_IMAGE:-swift@sha256:4e50a9e711e8682a8c42bacfeed204568adfd6985a63b3789a165f28d296a28a}"
SCRATCH="${SWIFT_OBSERVE_SCRATCH:-${ROOT}/.stage/swift-observe-build}"
OBSERVER="GmeowGTSObserveReads"

usage() {
  echo "usage: observe_v2.sh build | run WORK_TSV READS_JSONL COMPACT_TSV COMPACTIONS_JSONL" >&2
  exit 2
}

[[ $# -ge 1 ]] || usage
mode="$1"
shift

docker_run() {
  docker run --rm \
    --user "$(id -u):$(id -g)" \
    -e HOME=/tmp/swift-home \
    -e LIBRARY_PATH="${CAPI_TARGET}" \
    -e LD_LIBRARY_PATH="${CAPI_TARGET}" \
    -v "${ROOT}:${ROOT}" \
    -v "$(readlink -f "${CAPI_TARGET}"):${CAPI_TARGET}" \
    -w "${ROOT}" \
    "${SWIFT_IMAGE}" "$@"
}

case "${mode}" in
  build)
    [[ $# -eq 0 ]] || usage
    cargo build --locked --manifest-path "${CAPI}/Cargo.toml"
    mkdir -p "${SCRATCH}"
    if command -v swift >/dev/null 2>&1; then
      LIBRARY_PATH="${CAPI_TARGET}${LIBRARY_PATH:+:${LIBRARY_PATH}}" \
        swift build -c release --static-swift-stdlib --package-path "${ROOT}/swift" --scratch-path "${SCRATCH}" \
        -Xlinker "-L${CAPI_TARGET}" -Xlinker -rpath -Xlinker "${CAPI_TARGET}"
    else
      docker_run swift build -c release --static-swift-stdlib --package-path "${ROOT}/swift" --scratch-path "${SCRATCH}" \
        -Xlinker "-L${CAPI_TARGET}" -Xlinker -rpath -Xlinker "${CAPI_TARGET}"
    fi
    ;;
  run)
    [[ $# -eq 4 ]] || usage
    # The observer links the Swift runtime statically, so it runs without the toolchain image.
    LD_LIBRARY_PATH="${CAPI_TARGET}${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}" \
      "${SCRATCH}/release/${OBSERVER}" "$@"
    ;;
  *)
    usage
    ;;
esac
