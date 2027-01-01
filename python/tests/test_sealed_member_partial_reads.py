# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Check the logical traces of GIP-sealed-member-partial-reads.md against its rules."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from gts.v2.sealed_members import FrameView, MemberIndex, judge_member_indexes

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


class Judge:
    """The proposal rules as an incremental judge: one frame in, one decision out.

    `mutant` names one deliberate departure from the rules; the tests use it to
    show that a trace pins the rule it claims to pin. The physical tests feed a
    forward reader's frames to it one at a time.
    """

    def __init__(self, mutant: str | None = None) -> None:
        self.mutant = mutant
        self.keys: dict[str, Key] = {}
        self.last_unattributed: int | None = None  # L
        # The neighbour: the nearest ordinary frame. Ordinal 0 is the keys frame.
        self.neighbour: dict[str, Any] = {"kind": "clear", "o": 0}
        self.findings: list[dict[str, Any]] = []
        self.admitted: list[int] = []

    def open_segment(self) -> None:
        """An opener starts a segment, and the segment-scoped state starts clean.

        The keys, `L` and the neighbour belong to one segment. The findings and the
        admissions already made stand, since they are results and not state.
        """
        if self.mutant == "no_reset_at_opener":
            return
        self.keys = {}
        self.last_unattributed = None
        self.neighbour = {"kind": "clear", "o": 0}

    def _apply_unattributed(self, key: Key) -> None:
        # A later L moves the counting start of every key; it is applied when
        # the reader next meets a frame under the key.
        if self.mutant == "no_counter_reset_at_candidate":
            return
        last = self.last_unattributed
        if last is not None and last > key.start:
            key.start = last
            key.n = 0
            key.s = 0

    def feed(self, f: dict[str, Any]) -> None:
        mutant = self.mutant
        o = f["o"]
        if f["outer"] != "sealed":
            if f["transparent"] and mutant == "transparent_passes":
                self.neighbour = {"kind": "transparent", "o": o}
                return
            if f["transparent"] and mutant != "transparent_is_neighbour":
                return  # a transparent frame is never the neighbour
            self.neighbour = {"kind": f["outer"], "o": o}
            return
        if f["key"] is None:  # a sealed frame whose content gives no key index
            self.last_unattributed = o
            self.neighbour = {"kind": "unattributed", "o": o}
            return
        key = self.keys.setdefault(f["key"], Key())
        self._apply_unattributed(key)
        inner = f["inner"]
        if inner == "unresolved":  # not opened to an inner frame (section 6.7)
            key.U = o
            if mutant != "no_counter_reset_at_candidate":
                key.start = o
                key.n = 0
                key.s = 0
            self.neighbour = {"kind": "unresolved", "key": f["key"], "o": o}
            return
        if inner == "pack":
            if f["counted"]:
                key.n = min(key.n + 1, 2)
                key.s = min(key.s + f["members"], NR + 1)
            else:
                key.S = True
            self.neighbour = {"kind": "pack", "key": f["key"], "o": o}
            return
        if inner == "other":
            self.neighbour = {"kind": "other", "key": f["key"], "o": o}
            return
        # A sealed_members inner frame under the key.
        neighbour = self.neighbour
        cand = key.U
        last = self.last_unattributed
        if last is not None and last > key.A:
            cand = max(cand or 0, last)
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
        self.neighbour = {"kind": "other", "key": f["key"], "o": o}
        if broken is not None:
            self.findings.append(
                {"ordinal": o, "code": "malformed_value", "reason": broken}
            )
            if mutant == "broken_sets_boundary":
                key.A = o
            return  # not admitted: the state stands
        self.admitted.append(o)
        if mutant == "no_reset_on_admit":
            return
        key.A = o
        key.U = None
        key.start = o
        key.n = 0
        key.s = 0
        key.S = False


def judge(frames: list[dict[str, Any]], mutant: str | None = None) -> dict[str, Any]:
    """Apply the proposal rules to the frames in ordinal order.

    A frame `{"opener": true}` marks the opener of a new segment; the frames after it
    are judged with clean segment state and their ordinals count from its keys frame.
    """
    judged = Judge(mutant)
    for f in frames:
        if f.get("opener"):
            judged.open_segment()
        else:
            judged.feed(f)
    return {"findings": judged.findings, "admitted": judged.admitted}


def expected(case: dict[str, Any]) -> dict[str, Any]:
    e = case["expect"]
    return {
        "findings": e["findings"],
        "admitted": e["admitted"],
    }


@pytest.mark.parametrize("case", CASES["cases"], ids=lambda c: c["name"])
def test_trace_gets_the_expected_judgments(case: dict[str, Any]) -> None:
    assert judge(case["frames"]) == expected(case)


def _view(position: int, f: dict[str, Any]) -> FrameView:
    """The view of the engine for one frame of a trace."""
    if f["outer"] != "sealed":
        return FrameView(position, f["o"], f["transparent"], sealed=False)
    key = None if f["key"] is None else int(f["key"][1:] or 0)
    inner = f["inner"]
    index = None
    # The engine judges the rules of P8-43 before it makes a member index.
    if inner == "sealed_members" and (
        f["count_ok"] and f["order_ok"] and f["first"] < f["o"]
    ):
        assert key is not None
        index = MemberIndex(position, f["o"], key, f["first"], ())
    return FrameView(
        position,
        f["o"],
        False,
        sealed=True,
        key_index=key,
        resolved=inner not in ("unresolved", "unattributed"),
        is_pack=inner == "pack",
        pack_units=dict.fromkeys(range(f["members"]), b"")
        if f.get("counted")
        else None,
        is_member_index=inner == "sealed_members",
        member_index=index,
    )


@pytest.mark.parametrize("case", CASES["cases"], ids=lambda c: c["name"])
def test_the_reader_admits_the_indexes_that_the_trace_admits(
    case: dict[str, Any],
) -> None:
    """The layout of P8-62 over every trace, each segment judged by itself."""
    segments: list[list[FrameView]] = [[]]
    for position, f in enumerate(case["frames"]):
        if f.get("opener"):
            segments.append([])
        else:
            segments[-1].append(_view(position, f))
    admitted, refused = [], []
    for views in segments:
        broken = judge_member_indexes(views, check_claims=False).broken
        for view in views:
            if view.member_index is not None:
                (refused if view.position in broken else admitted).append(view.ordinal)
    assert admitted == case["expect"]["admitted"]
    assert refused == [
        note["ordinal"]
        for note in case["expect"]["findings"]
        if note["reason"] == "unordered_or_repeated"
    ]


@pytest.mark.parametrize("key", [0, None])
def test_a_neighbour_without_an_ordinal_breaks_the_layout(key: int | None) -> None:
    """A frame with no effective identifier is a neighbour and no candidate (P8-62)."""
    pack = FrameView(
        1, 1, False, sealed=True, key_index=0, resolved=True, is_pack=True,
        pack_units={0: b""},
    )  # fmt: skip
    index = FrameView(
        3, 2, False, sealed=True, key_index=0, resolved=True, is_member_index=True,
        member_index=MemberIndex(3, 2, 0, 0, ()),
    )  # fmt: skip
    between = FrameView(2, None, False, sealed=True, key_index=key)
    assert judge_member_indexes([pack, index], check_claims=False).broken == {}
    judged = judge_member_indexes([pack, between, index], check_claims=False)
    assert judged.broken == {3: "unordered_or_repeated"}


BY_NAME = {c["name"]: c for c in CASES["cases"]}

# Each pair names a trace and a departure from the rules that the trace detects.
PINNED = [
    ("unresolved-admission-resets-state-for-next-run", "no_reset_on_admit"),
    ("broken-index-leaves-boundary-first-zero-admitted", "broken_sets_boundary"),
    ("counters-reset-at-candidate", "no_counter_reset_at_candidate"),
    ("unattributed-frame-loses-size-finding", "no_counter_reset_at_candidate"),
    ("segment-reset-at-opener", "no_reset_at_opener"),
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
