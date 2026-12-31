#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0


# Run from the checkout root. Unpack committed source snapshots only.
set -euo pipefail
gts=${1:?GTS checkout}
input=${2:?fresh input directory}
expanded=$(realpath "${3:-$gts/.stage/expanded}")
mkdir "$input"
common=(README.md LICENSES LICENSE-APACHE LICENSE-MIT LICENSE-MULAN LICENSING.md)
material=(docs ietf "${common[@]}" REUSE.toml LICENSING-BACKTRANSLATION.md vectors/v2)
support=(
    CHANGELOG.md CODE_OF_CONDUCT.md CONTRIBUTING.md SECURITY.md
    go/{README,STATE,FROZEN,SNAPSHOT}.md kotlin/README.md python/{README,STATE}.md
    rust/README.md smalltalk/README.md ts/README.md quality/quality-budget-baseline.json
    python/scripts/{_snapshot_publication,_snapshot_transport,gen_native_snapshot_vectors,gen_signed_vectors,gen_site_conflict,gen_snapshot_recipient_vectors,measure_snapshot_graph_orders,site_admission_reference}.py
    python/tests/{test_snapshot_authority,test_snapshot_recipient,test_snapshot_release_card,test_v2_site_admission}.py
    scripts/{check-versions.sh,check_v2_locator.py,wrapper_smoke_matrix.sh}
)
git -C "$gts" archive 37361d137c7f838e7508627f7379b198ef267600 \
    "${material[@]}" "${support[@]}" DIFFERENCES_IN_v2.md blood/{README.md,author_lines.json,editorial_lines.json,line_witnesses.json,unresolved_jobs.json,evidence,conformance} \
    scripts/{v2_locator.toml,check_v2_conformance.py,v2_cases.py,v2_inputs.py} | tar -xf - -C "$input"
    (cd "$input/vectors/v2"
     find . -name '*.zst' ! -name '*.patch.zst' -exec zstd -dq -- {} +
     while read -r hash name; do
         if [[ ! -f "$name" && ! -f "$name.patch.zst" ]]; then
             cp --reflink=auto "$expanded/vectors/v2/$name" "$name"
             printf '%s  %s\n' "$hash" "$name" | sha256sum --quiet --check -
         fi
     done < SHA256SUMS
     for patch in PF-stream/*.patch.zst; do
         if [[ -f "$patch" ]]; then
             zstd -dq --patch-from=PF-stream/stream-pass.bin "$patch" -o "${patch%.patch.zst}"
         fi
     done
     sha256sum --quiet --check SHA256SUMS)
exporter=$(realpath publication/schedule.py)
(cd "$input"
 for collection in vectors/v2/examples vectors/v2/proposals/*; do
     (cd "$collection" && sha256sum --quiet --check SHA256SUMS)
 done
 PYTHONPATH=scripts python3 -B "$exporter")
study=${4:?verified study directory}
sums=$(realpath publication/study.sha256)
mkdir "$input/study"
cp "$study"/{study.md,study.py,environment.json,jobs.json,ro-crate-metadata.json} "$input/study/"
while read -r _ name; do
    cp "$study/$name" "$input/study/"
done < "$sums"
(cd "$input/study" && sha256sum --check "$sums")
