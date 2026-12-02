# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Check the logical traces of GIP-sealed-member-partial-reads.md against its rules."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

CASES = json.loads(
    (
        Path(__file__).resolve().parents[2]
        / "vectors/v2/proposals/sealed-member-partial-reads/cases.json"
    ).read_bytes()
)
NR = CASES["nr"]


class Key:
    """Per-key state: A, U, n, s, S. Counters never see the audit flag."""

    def __init__(self) -> None:
        self.A = 0
        self.U: int | None = None
        self.n = 0
        self.s = 0
        self.S = False


def judge(frames: list[dict[str, Any]]) -> dict[str, Any]:
    """Apply the proposal rules to one trace of frames in ordinal order."""
    keys: dict[str, Key] = {}
    prev: dict[str, Any] = {"kind": "ordinary"}
    findings: list[dict[str, Any]] = []
    admitted: list[int] = []
    uncertain: list[int] = []

    for f in frames:
        o = f["o"]
        if f["outer"] == "ordinary":
            prev = {"kind": "ordinary"}
            continue
        if f["outer"] == "unknown":
            prev = {"kind": "unknown"}
            continue
        key = keys.setdefault(f["key"], Key())
        inner = f["inner"]
        if inner == "pack":
            if f["counted"]:
                key.n = min(key.n + 1, 2)
                key.s = min(key.s + f["members"], NR + 1)
            else:
                key.S = True  # members not counted: the uncounted-pack bit
            prev = {"kind": "pack", "key": f["key"], "o": o, "decided": f["counted"]}
            continue
        if inner == "undecided":
            key.U = o  # a candidate index; it may also be an uncounted pack
            key.S = True
            prev = {"kind": "undecided", "key": f["key"]}
            continue
        if inner == "other":
            prev = {"kind": "other", "key": f["key"]}
            continue
        # A decoded sealed_members frame: P8-43 order, then predecessor, place,
        # neighbour and cut.
        broken: str | None = None
        if not f["count_ok"]:
            broken = "inconsistent_counts"
        elif f["first"] >= o:
            broken = "out_of_range"
        elif not f["order_ok"]:
            broken = "unordered_or_repeated"
        p = f["first"]
        place_unresolved = False
        neighbour_unresolved = False
        cut_unresolved = False
        if (
            broken is None
            and p != 0
            and prev["kind"] == "pack"
            and prev["key"] == f["key"]
            and prev["decided"]
            and prev["o"] == p
        ):
            broken = "unordered_or_repeated"
        if broken is None:
            if key.U is None:
                if p != key.A:
                    broken = "unordered_or_repeated"
            elif p < key.A or p > key.U:
                broken = "unordered_or_repeated"
            else:
                place_unresolved = True
        if broken is None:
            if prev["kind"] == "pack" and prev["key"] == f["key"]:
                pass
            elif prev["kind"] == "undecided" and prev["key"] == f["key"]:
                neighbour_unresolved = True  # may be a pack; counted as a pack by P8-62
            elif prev["kind"] == "unknown":
                neighbour_unresolved = True
            else:
                broken = "unordered_or_repeated"
        if broken is None:
            if key.U is None and not key.S:
                if key.n == 0 or (key.n >= 2 and key.s >= NR + 1):
                    broken = "unordered_or_repeated"
            else:
                cut_unresolved = True
        if broken is not None:
            findings.append({"ordinal": o, "code": "malformed_value", "reason": broken})
            continue  # not admitted: A, U and the counters stand
        key.A = o
        key.U = None
        key.n = 0
        key.s = 0
        key.S = False
        admitted.append(o)
        if place_unresolved or neighbour_unresolved or cut_unresolved:
            uncertain.append(o)
        prev = {"kind": "index"}
    return {"findings": findings, "admitted": admitted, "uncertain": uncertain}


@pytest.mark.parametrize("case", CASES["cases"], ids=lambda c: c["name"])
def test_trace_gets_the_expected_judgments(case: dict[str, Any]) -> None:
    expected = case["expect"]
    assert judge(case["frames"]) == {
        "findings": expected["findings"],
        "admitted": expected["admitted"],
        "uncertain": expected["uncertain"],
    }
