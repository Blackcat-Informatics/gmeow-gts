#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
set -euo pipefail
out=${1:?distribution directory}
cp publication/verify.mjs "$out/"
node "$out/verify.mjs" "$out" --full
cd "$out"
manifest=$(mktemp ../gts-inventory.XXXXXXXX)
find . -type f -printf '%P\0' |
    LC_ALL=C sort -z | xargs -0 sha256sum > "$manifest"
mv "$manifest" SHA256SUMS
gpg --batch --local-user '55A89A48E3BCD5BE17444ACD3AD2933C7D62577F!' --armor --detach-sign SHA256SUMS
gpg --verify SHA256SUMS.asc SHA256SUMS
sha256sum SHA256SUMS
