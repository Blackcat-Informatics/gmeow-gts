#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
set -euo pipefail
tool=$(realpath "${1:?publisher directory}")
input=${2:?prepared source tree}
out=${3:?fresh distribution directory}
web=${4:?isotrip web directory}
(cd "$tool" && sha256sum --check "$OLDPWD/publication/tool.sha256")
mkdir "$out"
"$tool/isotrip-format-spec" publication/standard.tsv "$input" "$out/data" 536870912
"$tool/isotrip-format-spec" index "$out/data" --out "$out/index" --limit 536870912
bash publication/assemble.sh "$tool" "$out" "$web"
bash publication/seal.sh "$out"
