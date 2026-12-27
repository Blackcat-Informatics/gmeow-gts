# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Compare the Python engine with the Rust reader on the sealed A/B fixture.

The Rust test `write_sealed_ab_fixture` writes files A and B and `fixture.json`, which
names the key of each case and the outcome of each sealed frame that the Rust reader
gives. This script reads each case's file with the single key of the case through
`read_content` and judges each sealed frame as opened or as `missing_key`. It exits with
status 1 when the two readers differ on any case.

Usage: `uv run python scripts/check_sealed_ab.py DIRECTORY`
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from gts.v2.content import ContentRead, read_content
from gts.v2.sealed import SealingInput, SegmentKey


def python_outcomes(data: bytes, key: SegmentKey, sealed: int) -> list[str]:
    """Return the outcome of each of the `sealed` frames of `data` read with `key`."""
    read = read_content(data, sealing_input=SealingInput(segment_keys=(key,)))
    if not isinstance(read, ContentRead) or read.visibility is None:
        raise SystemExit(f"the Python reader stopped the read: {read!r}")
    unopened = read.visibility.unopened_sealed
    if unopened == 0:
        return ["opened"] * sealed
    if unopened == sealed:
        return ["missing_key"] * sealed
    return ["mixed"] * sealed


def main() -> int:
    if len(sys.argv) != 2:
        raise SystemExit("usage: check_sealed_ab.py DIRECTORY")
    directory = Path(sys.argv[1])
    manifest = json.loads((directory / "fixture.json").read_text())
    files = {name: (directory / f"{name}.gts").read_bytes() for name in ("a", "b")}
    keys = {
        name: SegmentKey(
            bytes.fromhex(manifest[name]["key_id"]),
            bytes.fromhex(manifest[name]["segment_key"]),
        )
        for name in ("a", "b")
    }
    by_id = {key.key_id: key for key in keys.values()}
    mismatches = []
    for case in manifest["cases"]:
        key = by_id[bytes.fromhex(case["key"])]
        got = python_outcomes(files[case["file"]], key, len(case["outcomes"]))
        status = "agree" if got == case["outcomes"] else "DIFFER"
        print(f"{case['label']}: rust {case['outcomes']} python {got} {status}")
        if got != case["outcomes"]:
            mismatches.append(case["label"])
    return 1 if mismatches else 0


if __name__ == "__main__":
    raise SystemExit(main())
