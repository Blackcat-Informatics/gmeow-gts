#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Replay the labelling boundaries and retain the historical comparisons.

Run from the Python project with its dependencies installed. Each registry 3
case reads the original file at the same capacity. A stopped read has no result.
"""

from __future__ import annotations

import json

import cbor2

from _v2_sums import CORPUS, refresh
from gts.v2.access import Access
from gts.v2.content import ContentCapacity
from gts.v2.read_result import (
    FIRST_AND_SECOND,
    SECOND_ONLY,
    ReadDeclaration,
    read_result,
)

ENTRIES = (
    "P3/labelling-limit-guaranteed.json",
    "P3/labelling-limit-not-guaranteed.json",
    "P7/read__labelling__limit.json",
)


def replay(raw: bytes, case: dict, registry: int, readers: int) -> dict:
    limits = dict(case["capacity"])
    access = Access[limits.pop("access").upper()]
    declared = case.get("read", {})
    result = read_result(
        raw,
        ContentCapacity(access=access, **limits),
        ReadDeclaration(readers=readers, registry_version=registry),
        holds_reference_encoder=declared.get("holds_reference_encoder", False),
    )
    if isinstance(result, list):
        return {"read_result": cbor2.dumps(result, canonical=True).hex()}
    return {"read_stopped": result.encode().hex()}


def main() -> None:
    for name in ENTRIES:
        path = CORPUS / name
        doc = json.loads(path.read_bytes())
        originals = [c for c in doc["cases"] if not c["label"].endswith("-registry-3")]
        current = []
        for case in originals:
            raw = (path.parent / case["input_file"]).read_bytes()
            registry = case.get("read", {}).get("registry_version", 3)
            readers = FIRST_AND_SECOND
            if "read_result" in case:
                readers, registry = cbor2.loads(bytes.fromhex(case["read_result"]))[:2]
            if "read" in case:
                # A complete record identifies the reader that produced it.
                case["read"]["registry_version"] = registry
            expected = replay(raw, case, registry, readers)
            if not expected.items() <= case.items():
                raise ValueError(f"{name}: cannot reproduce {case['label']}")
            if registry == 3:
                continue
            declaration = {
                **case["read"],
                "registry_version": 3,
                "readers": "second_only"
                if readers == SECOND_ONLY
                else "first_and_second",
            }
            current.append(
                {
                    "label": case["label"] + "-registry-3",
                    "input_file": case["input_file"],
                    "capacity": case["capacity"],
                    "read": declaration,
                    **replay(raw, case, 3, readers),
                }
            )
        doc["cases"] = originals + current
        path.write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n", "utf-8")
    refresh(ENTRIES)


if __name__ == "__main__":
    main()
