# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Extract the Unicode 17.0.0 properties that the descriptor proposal section 5 pins.

The descriptor tokenizer and label normalizer use these properties instead of the
Python standard library, whose Unicode version (15.1) differs. The source files are
read from a directory given on the command line, and each one is checked against
its pinned SHA-256 before use. The output is a JSON table with the source digests.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

# SHA-256 of the Unicode 17.0.0 files the table is extracted from.
PINNED = {
    "DerivedCoreProperties.txt": (
        "24c7fed1195c482faaefd5c1e7eb821c5ee1fb6de07ecdbaa64b56a99da22c08"
    ),
    "PropList.txt": (
        "130dcddcaadaf071008bdfce1e7743e04fdfbc910886f017d9f9ac931d8c64dd"
    ),
    "UnicodeData.txt": (
        "2e1efc1dcb59c575eedf5ccae60f95229f706ee6d031835247d843c11d96470c"
    ),
    "DerivedNormalizationProps.txt": (
        "71fd6a206a2c0cdd41feb6b7f656aa31091db45e9cedc926985d718397f9e488"
    ),
    "SpecialCasing.txt": (
        "efc25faf19de21b92c1194c111c932e03d2a5eaf18194e33f1156e96de4c9588"
    ),
}
NEEDED = list(PINNED)
OUT = (
    Path(__file__).resolve().parents[2]
    / "vectors/v2/proposals/snapshot-descriptors/ucd-17.0.0.json"
)


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def property_ranges(lines, name):
    out = []
    for line in lines:
        body = line.split("#", 1)[0].strip()
        if not body:
            continue
        span, prop = (part.strip() for part in body.split(";", 1))
        if prop != name:
            continue
        lo, _, hi = span.partition("..")
        out.append([int(lo, 16), int(hi or lo, 16)])
    return merge(out)


def merge(ranges):
    ranges.sort()
    merged: list[list[int]] = []
    for lo, hi in ranges:
        if merged and lo <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], hi)
        else:
            merged.append([lo, hi])
    return merged


def main(src: Path) -> None:
    files = {name: src / name for name in NEEDED}
    for path in files.values():
        if not path.is_file():
            raise SystemExit(f"missing UCD file: {path}")
    digests = {name: digest(path) for name, path in files.items()}
    for name, want in PINNED.items():
        if digests[name] != want:
            raise SystemExit(f"{name} does not match its pinned Unicode 17.0.0 digest")
    derived = (
        files["DerivedCoreProperties.txt"].read_text(encoding="utf-8").splitlines()
    )
    props = files["PropList.txt"].read_text(encoding="utf-8").splitlines()
    tables: dict[str, object] = {
        "unicode": "17.0.0",
        "source_sha256": digests,
        "alphabetic": property_ranges(derived, "Alphabetic"),
        "cased": property_ranges(derived, "Cased"),
        "case_ignorable": property_ranges(derived, "Case_Ignorable"),
        "white_space": property_ranges(props, "White_Space"),
    }
    numbers = []
    lower: dict[int, list[int]] = {}
    for line in files["UnicodeData.txt"].read_text(encoding="utf-8").splitlines():
        fields = line.split(";")
        cp = int(fields[0], 16)
        # General_Category N is the one-letter class; its subclasses are the numbers.
        if fields[2].startswith("N"):
            numbers.append([cp, cp])
        if fields[13]:
            lower[cp] = [int(fields[13], 16)]
    tables["number"] = merge(numbers)
    # Unconditional full lowercase mappings replace the simple mapping.
    final_sigma: list[object] | None = None
    for line in files["SpecialCasing.txt"].read_text(encoding="utf-8").splitlines():
        body = line.split("#", 1)[0].strip()
        if not body:
            continue
        fields = [f.strip() for f in body.split(";")]
        cp = int(fields[0], 16)
        condition = fields[4] if len(fields) > 4 else ""
        if condition == "":
            lower[cp] = [int(x, 16) for x in fields[1].split()]
        elif condition == "Final_Sigma":
            final_sigma = [cp, [int(x, 16) for x in fields[1].split()]]
    tables["lower"] = sorted(
        [cp, mapped] for cp, mapped in lower.items() if mapped != [cp]
    )
    tables["final_sigma"] = final_sigma
    # Normalization data for NFC: canonical combining classes, canonical decompositions
    # (Hangul is algorithmic and omitted), and Full_Composition_Exclusion.
    ccc: list[list[int]] = []
    decomposition: list[list[object]] = []
    for line in files["UnicodeData.txt"].read_text(encoding="utf-8").splitlines():
        fields = line.split(";")
        cp = int(fields[0], 16)
        if int(fields[3]):
            ccc.append([cp, int(fields[3])])
        mapping = fields[5]
        if mapping and not mapping.startswith("<") and not 0xAC00 <= cp <= 0xD7A3:
            decomposition.append([cp, [int(x, 16) for x in mapping.split()]])
    tables["ccc"] = ccc
    tables["decomposition"] = decomposition
    tables["composition_exclusion"] = property_ranges(
        files["DerivedNormalizationProps.txt"].read_text(encoding="utf-8").splitlines(),
        "Full_Composition_Exclusion",
    )
    OUT.write_text(
        json.dumps(tables, ensure_ascii=False, indent=1) + "\n", encoding="utf-8"
    )
    print(f"wrote {OUT} ({len(lower)} lowercase mappings)")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: gen_ucd_tables.py <UCD 17.0.0 directory>")
    main(Path(sys.argv[1]))
