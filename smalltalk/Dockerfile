# SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

FROM ghcr.io/ba-st/pharo:v13.1.2 AS blake3-build

ARG BLAKE3_VERSION=1.8.5
ARG DEBIAN_FRONTEND=noninteractive

USER root

COPY native/gts_blake3.c /tmp/gts_blake3.c

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        gcc \
        libc6-dev \
    && curl -fsSL "https://github.com/BLAKE3-team/BLAKE3/archive/refs/tags/${BLAKE3_VERSION}.tar.gz" \
        | tar -xz -C /tmp \
    && gcc -O3 -fPIC -shared \
        -I"/tmp/BLAKE3-${BLAKE3_VERSION}/c" \
        -DBLAKE3_NO_AVX2 \
        -DBLAKE3_NO_AVX512 \
        -DBLAKE3_NO_NEON \
        -DBLAKE3_NO_SSE2 \
        -DBLAKE3_NO_SSE41 \
        -o /usr/local/lib/libblake3.so \
        "/tmp/BLAKE3-${BLAKE3_VERSION}/c/blake3.c" \
        "/tmp/BLAKE3-${BLAKE3_VERSION}/c/blake3_dispatch.c" \
        "/tmp/BLAKE3-${BLAKE3_VERSION}/c/blake3_portable.c" \
        /tmp/gts_blake3.c \
    && cp "/tmp/BLAKE3-${BLAKE3_VERSION}/c/blake3.h" /usr/local/include/blake3.h \
    && rm -rf "/tmp/BLAKE3-${BLAKE3_VERSION}" /tmp/gts_blake3.c /var/lib/apt/lists/*

FROM ghcr.io/ba-st/pharo:v13.1.2 AS sodium-build

ARG DEBIAN_FRONTEND=noninteractive

USER root

COPY native/gts_sodium.c /tmp/gts_sodium.c

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        gcc \
        libc6-dev \
        libsodium-dev \
        libssl-dev \
    && gcc -O3 -fPIC -shared \
        -o /usr/local/lib/libgts_sodium.so \
        /tmp/gts_sodium.c \
        -lsodium -lcrypto \
    && rm -rf /tmp/gts_sodium.c /var/lib/apt/lists/*

FROM ghcr.io/ba-st/pharo:v13.1.2

ARG DEBIAN_FRONTEND=noninteractive

USER root

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        libsodium-dev \
        libssl3t64 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=blake3-build /usr/local/lib/libblake3.so /usr/local/lib/libblake3.so
COPY --from=blake3-build /usr/local/include/blake3.h /usr/local/include/blake3.h
COPY --from=sodium-build /usr/local/lib/libgts_sodium.so /usr/local/lib/libgts_sodium.so
# libzstd 1.5.7, the reference encoder of P7 section 4.4, built by scripts/zstd-reference.sh and
# supplied as the build context zstdref.
COPY --from=zstdref lib/libzstd.so.1.5.7 /usr/local/lib/libzstd.so.1.5.7
RUN ln -s libzstd.so.1.5.7 /usr/local/lib/libzstd.so.1 \
    && ln -s libzstd.so.1.5.7 /usr/local/lib/libzstd.so

RUN ldconfig

COPY src /opt/gts/src
COPY scripts/gts /usr/local/bin/gts
RUN chmod 0755 /usr/local/bin/gts \
    && chown -R pharo:users /opt/pharo /opt/gts \
    && chmod -R u+rwX,g+rwX,o-rwX /opt/pharo /opt/gts

USER pharo
WORKDIR /workspace
