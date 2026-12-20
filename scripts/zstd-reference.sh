#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
#
# Builds the reference encoder of GTS v2 (P7 section 4.4): libzstd 1.5.7 from its release
# source archive, checked against a pinned SHA-256 digest, as a static library and a shared
# library (for the Smalltalk image) with a pkg-config file, and the verification filter ts/reference/zstd_reference.c linked against it.
#
# usage: scripts/zstd-reference.sh [CACHE_DIR]
#   Prints, on success, the two environment assignments that the verification runs need:
#     PKG_CONFIG_PATH=...      for the Go engine (tag zstdref) and its tests
#     GTS_ZSTD_REFERENCE=...   for the TypeScript engine's reference filter
#     GTS_ZSTD_PREFIX=...      install prefix (lib/, include/), the Smalltalk image's build context
#                              named zstdref
#   The build is cached in CACHE_DIR (default: ${XDG_CACHE_HOME:-$HOME/.cache}/gts/zstd-1.5.7)
#   under the archive digest, so a cached library is never reused for another archive.
#   Fails with the missing piece named when the archive cannot be fetched or its digest differs.

set -euo pipefail

readonly VERSION="1.5.7"
readonly URL="https://github.com/facebook/zstd/releases/download/v1.5.7/zstd-1.5.7.tar.gz"
readonly SHA256="eb33e51f49a15e023950cd7825ca74a4a2b43db8354825ac24fc1b7ee09e6fa3"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CACHE="${1:-${XDG_CACHE_HOME:-$HOME/.cache}/gts/zstd-${VERSION}}"
BUILD="${CACHE}/${SHA256}"
PREFIX="${BUILD}/prefix"

need() {
  command -v "$1" >/dev/null 2>&1 || { echo "zstd-reference: missing tool $1" >&2; exit 2; }
}
need curl
need sha256sum
need tar
need make
need cc

mkdir -p "${BUILD}"
ARCHIVE="${BUILD}/zstd-${VERSION}.tar.gz"

if [ ! -f "${ARCHIVE}" ] || ! echo "${SHA256}  ${ARCHIVE}" | sha256sum -c --status; then
  rm -f "${ARCHIVE}"
  curl -fsSL -o "${ARCHIVE}.part" "${URL}" || { echo "zstd-reference: cannot fetch ${URL}" >&2; exit 2; }
  mv "${ARCHIVE}.part" "${ARCHIVE}"
fi
if ! echo "${SHA256}  ${ARCHIVE}" | sha256sum -c --status; then
  echo "zstd-reference: ${ARCHIVE} does not match the pinned digest ${SHA256}" >&2
  exit 2
fi

if [ ! -f "${PREFIX}/lib/libzstd.a" ] || [ ! -f "${PREFIX}/lib/libzstd.so.${VERSION}" ]; then
  SRC="${BUILD}/src"
  rm -rf "${SRC}"
  mkdir -p "${SRC}"
  tar -xzf "${ARCHIVE}" -C "${SRC}" --strip-components=1
  # The flags match the build that produced the recorded storage bytes: no assembly
  # routines, so the result does not depend on the processor's instruction set.
  make -C "${SRC}/lib" -j"$(nproc)" libzstd.a libzstd CFLAGS="-O2 -DZSTD_DISABLE_ASM=1 -fPIC" >/dev/null
  mkdir -p "${PREFIX}/lib" "${PREFIX}/include" "${PREFIX}/lib/pkgconfig"
  cp "${SRC}/lib/libzstd.a" "${SRC}/lib/libzstd.so.${VERSION}" "${PREFIX}/lib/"
  ln -sf "libzstd.so.${VERSION}" "${PREFIX}/lib/libzstd.so.1"
  ln -sf "libzstd.so.${VERSION}" "${PREFIX}/lib/libzstd.so"
  cp "${SRC}/lib/zstd.h" "${SRC}/lib/zdict.h" "${SRC}/lib/zstd_errors.h" "${PREFIX}/include/"
  cat > "${PREFIX}/lib/pkgconfig/libzstd.pc" <<EOF
prefix=${PREFIX}
Name: libzstd
Description: zstd library pinned for the GTS v2 reference encoder
Version: ${VERSION}
Libs: \${prefix}/lib/libzstd.a
Cflags: -I\${prefix}/include
EOF
fi

PKG_CONFIG_PATH="${PREFIX}/lib/pkgconfig" pkg-config --exact-version="${VERSION}" libzstd || {
  echo "zstd-reference: pkg-config does not resolve libzstd ${VERSION}" >&2
  exit 2
}

PROGRAM="${BUILD}/zstd_reference"
if [ ! -x "${PROGRAM}" ] || [ "${ROOT}/ts/reference/zstd_reference.c" -nt "${PROGRAM}" ]; then
  cc -O2 -I"${PREFIX}/include" "${ROOT}/ts/reference/zstd_reference.c" \
    "${PREFIX}/lib/libzstd.a" -o "${PROGRAM}"
fi

echo "PKG_CONFIG_PATH=${PREFIX}/lib/pkgconfig"
echo "GTS_ZSTD_REFERENCE=${PROGRAM}"
echo "GTS_ZSTD_PREFIX=${PREFIX}"
