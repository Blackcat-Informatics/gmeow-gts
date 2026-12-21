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
PROJECT="dotnet/Gmeow.Gts.Observer/Gmeow.Gts.Observer.csproj"
OUT="${ROOT}/.stage/dotnet-observer"
DOTNET_SDK_IMAGE="${DOTNET_SDK_IMAGE:-mcr.microsoft.com/dotnet/sdk:8.0@sha256:d80fdd84f7e18eea12f8e45c52914f1353395009c95c41197178ea19944e6d48}"

cd "${ROOT}"

docker_dotnet() {
  docker run --rm \
    --user "$(id -u):$(id -g)" \
    -e DOTNET_CLI_HOME=/tmp/dotnet-cli \
    -e NUGET_PACKAGES=/tmp/nuget-packages \
    -e DOTNET_NOLOGO=1 \
    -e DOTNET_TieredPGO=0 \
    -e DOTNET_TC_QuickJitForLoops=1 \
    -e LD_LIBRARY_PATH=/gts-capi-target \
    -v "${ROOT}:${ROOT}" \
    -v "$(readlink -f "${CAPI_TARGET}"):/gts-capi-target" \
    -w "${ROOT}" \
    "${DOTNET_SDK_IMAGE}" \
    "$@"
}

case "${1:-}" in
  build)
    cargo build --locked --manifest-path "${CAPI}/Cargo.toml"
    mkdir -p "${OUT}"
    if command -v dotnet >/dev/null 2>&1; then
      dotnet build "${PROJECT}" -c Release -o "${OUT}" --nologo
    else
      docker pull --quiet "${DOTNET_SDK_IMAGE}" >/dev/null 2>&1 || true
      docker_dotnet dotnet build "${PROJECT}" -c Release -o "${OUT}" --nologo
    fi
    ;;
  run)
    [ "$#" -eq 5 ] || { echo "usage: observe_v2.sh run WORK_TSV READS_JSONL COMPACT_TSV COMPACTIONS_JSONL" >&2; exit 2; }
    shift
    if command -v dotnet >/dev/null 2>&1; then
      LD_LIBRARY_PATH="${CAPI_TARGET}${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}" \
        DYLD_LIBRARY_PATH="${CAPI_TARGET}${DYLD_LIBRARY_PATH:+:${DYLD_LIBRARY_PATH}}" \
        dotnet "${OUT}/Gmeow.Gts.Observer.dll" "$@"
    else
      docker_dotnet dotnet "${OUT}/Gmeow.Gts.Observer.dll" "$@"
    fi
    ;;
  *)
    echo "usage: observe_v2.sh build | run WORK_TSV READS_JSONL COMPACT_TSV COMPACTIONS_JSONL" >&2
    exit 2
    ;;
esac
