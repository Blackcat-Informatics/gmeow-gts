#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
set -euo pipefail

web=$(realpath "${1:?reviewed Isotrip blood/web directory}")
prior=$(realpath "${2:?previous signed distribution}")
digest=${3:?trusted SHA-256 of the previous inventory}
out=${4:?fresh output directory}
[[ "$digest" =~ ^[a-f0-9]{64}$ ]] || { echo "Invalid inventory digest" >&2; exit 1; }
(cd "$web" && sha256sum --strict --check "$OLDPWD/publication/reader.sha256")
mkdir "$out"
# Copy only unchanged publication inputs. Recheck the copies against the
# reviewed inventory before running any code or signing a new distribution.
cp -a --reflink=auto "$prior"/{data,index,notes,observations.tsv,reader.wasm,LICENSE,THIRD-PARTY-NOTICES.md,UNICODE-LICENSE.txt} "$out/"
(
    cd "$out"
    inventory=$(mktemp)
    trap 'rm -f "$inventory"' EXIT
    cp "$prior/SHA256SUMS" "$inventory"
    printf '%s  %s\n' "$digest" "$inventory" | sha256sum --check
    if [[ -n $(find . ! -type d ! -type f -print -quit) ]]; then
        echo "Expected only regular publication files" >&2
        exit 1
    fi
    find . -type f -printf '%P\0' | LC_ALL=C sort -z | xargs -0 sha256sum |
        diff -u <(grep -E '^[0-9a-f]{64}  ((data|index|notes)/|observations\.tsv$|reader\.wasm$|LICENSE$|THIRD-PARTY-NOTICES\.md$|UNICODE-LICENSE\.txt$)' "$inventory") -
)
node publication/reader.mjs "$web" "$out"
bash publication/seal.sh "$out"
