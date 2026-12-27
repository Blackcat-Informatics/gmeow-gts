# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""The input `marks` of a read and the folds an honoured `hostile` mark judges."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from .items import Item
from .resync import AdvisoryMark, DecodedResync

if TYPE_CHECKING:
    from .reader import WireRead

_UINT_MAX = (1 << 64) - 1

# The number of `uint` that `limits` holds (P7 1.1): the fields of `capacity` but the
# cryptographic units, items and access.
LIMITS_FIELDS = 8

# The code of the mark `hostile` (P1 2.4b).
_HOSTILE = 1


@dataclass(frozen=True, slots=True)
class MarkLimits:
    """The record `limits` of P7 1.1, in the order of `capacity`."""

    stored_bytes_per_frame: int
    decoded_bytes_per_frame: int
    labelling_units: int
    labelled_lines: int
    decoded_bytes_per_read: int
    rebuilt_bytes_per_read: int
    formed_bytes_per_read: int
    labelled_bytes_per_read: int

    @classmethod
    def of(cls, values: tuple[int, ...]) -> MarkLimits:
        """Return the eight limits of `values`; raise `ValueError` for another count."""
        if len(values) != LIMITS_FIELDS:
            raise ValueError(f"marks must hold {LIMITS_FIELDS} limits")
        return cls(*values)


def _hostile_marks(opener: object) -> tuple[AdvisoryMark, ...]:
    """Return the applicable `hostile` marks of the opener of a segment."""
    if not isinstance(opener, DecodedResync):
        return ()
    return tuple(mark for mark in opener.marks if mark.tag == _HOSTILE)


def scope_marked(opener: object) -> bool:
    """Whether an applicable `hostile` mark of the opener targets the scope it opens."""
    return any(mark.target is None for mark in _hostile_marks(opener))


@dataclass(frozen=True, slots=True)
class MarkScope:
    """The folds that the honoured marks of a read judge: own and file folds."""

    limits: MarkLimits
    segments: frozenset[int]


def _covering(wire: WireRead, start: int, end: int) -> list[int]:
    return [
        ordinal
        for ordinal, segment in enumerate(wire.segments)
        if any(
            isinstance(item, Item)
            and item.kind == "frame"
            and item.offset < end
            and start < item.end
            for item in segment.items
        )
    ]


def honoured_marks(wire: WireRead, limits: MarkLimits | None) -> MarkScope | None:
    """Return the folds that the applicable `hostile` marks of `wire` judge, or `None`.

    `None` means that the reader honours no mark (`limits` is `None`) or that no mark
    applies. A scope target judges the own fold of the segment it opens. A byte target
    `[offset, offset + length)` of the file in which the item is written judges the own
    folds of the segments that hold a frame of the range moved by `d`, the place of the
    item minus its `offset`; a mark of an item below its `offset` is not applied. Every
    honoured mark judges the fold of the file.
    """
    if limits is None:
        return None
    judged: set[int] = set()
    applied = False
    for ordinal, segment in enumerate(wire.segments):
        resync = segment.opener.value
        if not isinstance(resync, DecodedResync):
            continue
        place = segment.opener.item.offset
        for mark in _hostile_marks(resync):
            target = mark.target
            if target is None:
                applied = True
                judged.add(ordinal)
                continue
            if place < resync.offset:
                continue
            applied = True
            start = target.offset + (place - resync.offset)
            end = start + target.length
            if start <= _UINT_MAX and end <= _UINT_MAX:
                judged.update(_covering(wire, start, end))
    return MarkScope(limits, frozenset(judged)) if applied else None
