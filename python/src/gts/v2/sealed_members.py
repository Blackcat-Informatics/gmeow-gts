# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

"""The layout, claims and runs of the sealed member index (P8 8.3).

A sealed member index is a sealed frame of inner type `sealed_members`. Its layout is
judged by P8-62 from the segment's frames in order, and its claims and the runs of its
packs by P8-44 and P8-45 once the packs of the segment are folded: a pack counts its
members only when its inner frame passes the fold. This module judges those rules from
per-frame views and holds no reader state of its own.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field

# `Nr`, the count constant of the entry frames (P7, "The constants").
RUN_MEMBERS = 1 << 20

# An entry of a member index: (unit digest, pack ordinal, member index).
type Entry = tuple[bytes, int, int]


@dataclass(frozen=True, slots=True)
class MemberIndex:
    """An opened sealed member index whose content and payload pass P8-43 (8.3)."""

    position: int
    ordinal: int
    key_index: int
    first: int
    entries: tuple[Entry, ...]


@dataclass(frozen=True, slots=True)
class FrameView:
    """What the judgement of P8-62 to P8-45 needs of one frame of a segment.

    `ordinal` is None for a frame without an effective identifier. A sealed frame is
    RESOLVED when it was opened to an inner frame. `pack_units` is set for a resolved
    pack whose members are counted (P8-62): it maps the member index of each chunk and
    blob member to its unit digest. `member_index` is a resolved member index that
    passed P8-43; `is_member_index` marks every resolved member index, whatever its
    outcome of P8-43.
    """

    position: int
    ordinal: int | None
    transparent: bool
    sealed: bool
    key_index: int | None = None
    resolved: bool = False
    is_pack: bool = False
    pack_units: dict[int, bytes] | None = None
    is_member_index: bool = False
    member_index: MemberIndex | None = None


@dataclass(frozen=True, slots=True)
class MemberJudgement:
    """The outcome of the member indexes of one segment.

    `broken` maps the position of each member index that P8-62 refuses to its
    `malformed_value` reason. `claims` lists the position of each `index_claim_failed`
    with the reason `sealed_members` (P8-44, P8-45), in the order they are found.
    """

    broken: dict[int, str] = field(default_factory=dict)
    claims: list[int] = field(default_factory=list)


@dataclass(slots=True)
class _KeyState:
    """The run state of one key index: A, U, S, its packs and its admitted indexes."""

    admitted_ordinal: int = 0  # A
    unresolved_ordinal: int | None = None  # U
    uncounted_after: bool = False  # S
    packs: list[FrameView] = field(default_factory=list)
    indexes: list[MemberIndex] = field(default_factory=list)
    has_unresolved: bool = False


def judge_member_indexes(
    frames: Sequence[FrameView], *, check_claims: bool
) -> MemberJudgement:
    """Judge the member indexes of a segment whose frames are given in segment order.

    The layout of each member index is judged first (P8-62), then, for each key index
    whose sealed frames all resolved, its claims (P8-44) and its runs (P8-45).
    """
    judgement = MemberJudgement()
    keys: dict[int, _KeyState] = {}
    unattributed: int | None = None  # L
    neighbour: FrameView | None = None
    for frame in frames:
        if frame.transparent:
            continue
        if not frame.sealed or frame.ordinal is None:
            neighbour = frame
            continue
        if frame.key_index is None:
            unattributed = frame.ordinal
            neighbour = frame
            continue
        state = keys.setdefault(frame.key_index, _KeyState())
        if not frame.resolved:
            state.unresolved_ordinal = frame.ordinal
            state.has_unresolved = True
        elif frame.is_pack:
            state.packs.append(frame)
            if frame.pack_units is None and frame.ordinal > state.admitted_ordinal:
                state.uncounted_after = True
        elif frame.member_index is not None:
            # A member index that fails P8-43 has no layout to judge and no state.
            _judge_layout(frame, neighbour, unattributed, state, judgement)
        neighbour = frame
    if not check_claims:  # Forward access judges only the layout at R11 (P7 3.7).
        return judgement
    for key_index, state in keys.items():
        if state.has_unresolved:
            continue
        _judge_runs(key_index, frames, state, judgement)
        _judge_claims(state, judgement)
    return judgement


def _judge_layout(
    frame: FrameView,
    neighbour: FrameView | None,
    unattributed: int | None,
    state: _KeyState,
    judgement: MemberJudgement,
) -> None:
    """Apply P8-62 to a member index, updating the key's state when it is admitted."""
    member = frame.member_index
    assert member is not None and frame.ordinal is not None
    first = member.first
    admitted = state.admitted_ordinal
    # C: the later of U and of L when L is above A, or none. U always stands after A.
    candidate = max(
        (
            ordinal
            for ordinal in (state.unresolved_ordinal, unattributed)
            if ordinal is not None and ordinal > admitted
        ),
        default=None,
    )
    threshold = admitted if candidate is None else candidate
    counted = [
        pack
        for pack in state.packs
        if pack.pack_units is not None
        and pack.ordinal is not None
        and pack.ordinal > threshold
    ]
    n = min(len(counted), 2)
    s = min(sum(len(pack.pack_units or {}) for pack in counted), RUN_MEMBERS + 1)
    if neighbour is None or not neighbour.sealed or neighbour.ordinal is None:
        # A frame with no effective identifier has no ordinal and breaks the layout.
        neighbour_ok = False
    elif neighbour.key_index is None:
        neighbour_ok = True  # an unattributed sealed frame
    else:
        neighbour_ok = neighbour.key_index == member.key_index and (
            neighbour.is_pack or not neighbour.resolved
        )
    breaks = (
        (first > 0 and neighbour is not None and neighbour.ordinal == first)
        or (candidate is None and first != admitted)
        or (candidate is not None and (first < admitted or first > candidate))
        or not neighbour_ok
        or (n >= 2 and s >= RUN_MEMBERS + 1)
        or (candidate is None and not state.uncounted_after and n == 0)
    )
    if breaks:
        judgement.broken[frame.position] = "unordered_or_repeated"
        return
    state.admitted_ordinal = frame.ordinal
    state.unresolved_ordinal = None
    state.uncounted_after = False
    state.indexes.append(member)


def _judge_runs(
    key_index: int,
    frames: Sequence[FrameView],
    state: _KeyState,
    judgement: MemberJudgement,
) -> None:
    """Form the runs of P8-45 and report each run whose last pack has no index after it.

    Only the packs whose members are counted form runs: a pack whose inner frame
    fails the fold has no members to weigh or to claim.
    """
    packs = [pack for pack in state.packs if pack.pack_units is not None]
    runs: list[FrameView] = []
    start = 0
    while start < len(packs):
        total = 0
        end = start
        while end < len(packs):
            weight = len(packs[end].pack_units or {})
            if end > start and total + weight > RUN_MEMBERS:
                break
            total += weight
            end += 1
        runs.append(packs[end - 1])
        start = end
    if not runs:
        return
    ordered = [frame for frame in frames if not frame.transparent]
    following: dict[int, FrameView | None] = {}
    for at, frame in enumerate(ordered):
        following[frame.position] = ordered[at + 1] if at + 1 < len(ordered) else None
    for last in runs:
        after = following.get(last.position)
        if after is None or not (
            after.is_member_index and after.key_index == key_index
        ):
            judgement.claims.append(last.position)


def _judge_claims(state: _KeyState, judgement: MemberJudgement) -> None:
    """Compare the admitted chain of member indexes with its packs (P8-44)."""
    if not state.indexes:
        return
    by_ordinal = {index.ordinal: index for index in state.indexes}
    current = max(state.indexes, key=lambda index: index.ordinal)
    while True:
        low, high = current.first, current.ordinal - 1
        covered = [
            pack
            for pack in state.packs
            if pack.pack_units is not None
            and pack.ordinal is not None
            and low <= pack.ordinal <= high
        ]
        listed: set[tuple[int, int]] = set()
        for digest, ordinal, member_index in current.entries:
            listed.add((ordinal, member_index))
            bears_out = any(
                pack.ordinal == ordinal
                and pack.pack_units is not None
                and pack.pack_units.get(member_index) == digest
                for pack in covered
            )
            if not bears_out:
                judgement.claims.append(current.position)
        for pack in covered:
            assert pack.ordinal is not None and pack.pack_units is not None
            for member_index in pack.pack_units:
                if (pack.ordinal, member_index) not in listed:
                    judgement.claims.append(current.position)
        if current.first == 0:
            return
        previous = by_ordinal.get(current.first)
        if previous is None:
            judgement.claims.append(current.position)
            return
        current = previous
