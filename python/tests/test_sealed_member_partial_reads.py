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
    """The per-key state of the proposal: A, U, the counting start, n, s and S."""

    def __init__(self) -> None:
        self.A = 0
        self.U: int | None = None
        self.start = 0  # the ordinal after which n and s count: C, or A when C is none
        self.n = 0
        self.s = 0
        self.S = False


def judge(frames: list[dict[str, Any]], mutant: str | None = None) -> dict[str, Any]:
    """Apply the proposal rules to one segment of frames in ordinal order.

    `mutant` names one deliberate departure from the rules; the tests use it to
    show that a trace pins the rule it claims to pin.
    """
    keys: dict[str, Key] = {}
    last_unattributed: int | None = None  # L
    # The neighbour: the nearest ordinary frame. Ordinal 0 is the keys frame.
    neighbour: dict[str, Any] = {"kind": "clear", "o": 0}
    findings: list[dict[str, Any]] = []
    admitted: list[int] = []

    def apply_unattributed(key: Key) -> None:
        # A later L moves the counting start of every key; it is applied when
        # the reader next meets a frame under the key.
        if mutant == "no_counter_reset_at_candidate":
            return
        if last_unattributed is not None and last_unattributed > key.start:
            key.start = last_unattributed
            key.n = 0
            key.s = 0

    for f in frames:
        o = f["o"]
        if f["outer"] != "sealed":
            if f["transparent"] and mutant == "transparent_passes":
                neighbour = {"kind": "transparent", "o": o}
                continue
            if f["transparent"] and mutant != "transparent_is_neighbour":
                continue  # a transparent frame is never the neighbour
            neighbour = {"kind": f["outer"], "o": o}
            continue
        if f["key"] is None:  # a sealed frame whose content gives no key index
            last_unattributed = o
            neighbour = {"kind": "unattributed", "o": o}
            continue
        key = keys.setdefault(f["key"], Key())
        apply_unattributed(key)
        inner = f["inner"]
        if inner == "unresolved":  # not opened to an inner frame (section 6.7)
            key.U = o
            if mutant != "no_counter_reset_at_candidate":
                key.start = o
                key.n = 0
                key.s = 0
            neighbour = {"kind": "unresolved", "key": f["key"], "o": o}
            continue
        if inner == "pack":
            if f["counted"]:
                key.n = min(key.n + 1, 2)
                key.s = min(key.s + f["members"], NR + 1)
            else:
                key.S = True
            neighbour = {"kind": "pack", "key": f["key"], "o": o}
            continue
        if inner == "other":
            neighbour = {"kind": "other", "key": f["key"], "o": o}
            continue
        # A sealed_members inner frame under the key.
        cand = key.U
        if last_unattributed is not None and last_unattributed > key.A:
            cand = max(cand or 0, last_unattributed)
        p = f["first"]
        broken: str | None = None
        if not f["count_ok"]:
            broken = "inconsistent_counts"
        elif p >= o:
            broken = "out_of_range"
        elif not f["order_ok"]:
            broken = "unordered_or_repeated"
        # COLLISION: the neighbour cannot also be the previous member index.
        elif p != 0 and neighbour["o"] == p:
            broken = "unordered_or_repeated"
        # PLACE
        elif (cand is None and p != key.A) or (
            cand is not None and not key.A <= p <= cand
        ):
            broken = "unordered_or_repeated"
        # NEIGHBOUR
        elif not (
            neighbour["kind"] in ("unattributed", "transparent")
            or (
                neighbour["kind"] in ("pack", "unresolved")
                and neighbour["key"] == f["key"]
            )
        ):
            broken = "unordered_or_repeated"
        # CUT
        elif (key.n >= 2 and key.s >= NR + 1) or (
            cand is None and not key.S and key.n == 0
        ):
            broken = "unordered_or_repeated"
        neighbour = {"kind": "other", "key": f["key"], "o": o}
        if broken is not None:
            findings.append({"ordinal": o, "code": "malformed_value", "reason": broken})
            if mutant == "broken_sets_boundary":
                key.A = o
            continue  # not admitted: the state stands
        admitted.append(o)
        if mutant == "no_reset_on_admit":
            continue
        key.A = o
        key.U = None
        key.start = o
        key.n = 0
        key.s = 0
        key.S = False
    return {"findings": findings, "admitted": admitted}


def expected(case: dict[str, Any]) -> dict[str, Any]:
    e = case["expect"]
    return {
        "findings": e["findings"],
        "admitted": e["admitted"],
    }


@pytest.mark.parametrize("case", CASES["cases"], ids=lambda c: c["name"])
def test_trace_gets_the_expected_judgments(case: dict[str, Any]) -> None:
    assert judge(case["frames"]) == expected(case)


BY_NAME = {c["name"]: c for c in CASES["cases"]}

# Each pair names a trace and a departure from the rules that the trace detects.
PINNED = [
    ("unresolved-admission-resets-state-for-next-run", "no_reset_on_admit"),
    ("broken-index-leaves-boundary-first-zero-admitted", "broken_sets_boundary"),
    ("counters-reset-at-candidate", "no_counter_reset_at_candidate"),
    ("unattributed-frame-loses-size-finding", "no_counter_reset_at_candidate"),
    ("transparent-frame-does-not-hide-neighbour-mismatch", "transparent_passes"),
    (
        "transparent-frames-are-skipped-by-the-neighbour-rule",
        "transparent_is_neighbour",
    ),
]


@pytest.mark.parametrize(("name", "mutant"), PINNED, ids=[n for n, _ in PINNED])
def test_trace_detects_the_departure(name: str, mutant: str) -> None:
    case = BY_NAME[name]
    assert judge(case["frames"], mutant) != expected(case)
