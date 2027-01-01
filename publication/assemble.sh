#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
set -euo pipefail
tool=$(realpath "${1:?extracted publisher}")
out=${2:?distribution directory}
web=$(realpath "${3:?isotrip web directory}")
(cd "$web" && sha256sum --check "$OLDPWD/publication/reader.sha256")
cp "$tool"/blood/dist/reader.wasm "$out/"
cp "$tool"/blood/dist/{LICENSE,THIRD-PARTY-NOTICES.md,UNICODE-LICENSE.txt} "$out/"
pin=$(cat "$out/data/root.sha256")
sed "s/BASE_DIGEST/$pin/" publication/observations.tsv > "$out/observations.tsv"
"$tool/isotrip-format-spec" annotate "$out/data" "$out/observations.tsv" --out "$out/notes" --limit 536870912
node publication/reader.mjs "$web" "$out"
