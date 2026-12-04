# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""The arrival listing of a stream read (P7 3.8, THE ARRIVAL LISTING).

A listing is the sequence of the arrival items of the frames decided at an item
boundary. Each item is `[kind, segment, position, index, status, finality]` in the
codes of P2 "Enumerations of the typed result". The collector gathers the items of the
frames of one read; `listing` orders them in the order of delivery.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterator

    from .reader import WireFrame, WireSegment

from .framing import ItemFramingError, item_end
from .items import DamagedRegion
from .resync import RESYNC_MAX

ARRIVAL_KIND = {
    "term": 1,
    "row": 2,
    "binding": 3,
    "entry": 4,
    "declaration": 5,
    "unit": 6,
    "index_claim": 7,
    "frame": 8,
}
ARRIVAL_STATUS = {
    "folded": 1,
    "held": 2,
    "dropped": 3,
    "unreadable": 4,
    "by_reference": 5,
    "unverified": 6,
}
OPEN_KIND = {
    "name": 1,
    "referent": 2,
    "hiding": 3,
    "count": 4,
    "empty_graph": 5,
    "blob_entry": 6,
}


@dataclass(frozen=True, slots=True)
class PendingItem:
    """An arrival item of one frame before its order is fixed.

    `finality` is `None` for a settled item and otherwise the open kinds, by name.
    """

    frame: int
    kind: str
    index: int
    status: str
    finality: tuple[str, ...] | None = None


@dataclass(slots=True)
class ArrivalCollector:
    """Collects the arrival items that the fold of one read produces, by frame.

    `segments` is the wire walk of the read, set by the read itself.
    """

    items: dict[tuple[int, int], list[PendingItem]] = field(default_factory=dict)
    segments: tuple[WireSegment, ...] = ()
    # Keys frames whose decision needs the next nontransparent item (P8-61).
    layout_keys: set[tuple[int, int]] = field(default_factory=set)
    item_limit_reached: bool = False
    # The bytes that the listing reads: the input up to its item boundary (P7 3.8).
    data: bytes = b""

    def add(
        self,
        ordinal: int,
        position: int,
        kind: str,
        index: int,
        status: str,
        finality: tuple[str, ...] | None = None,
    ) -> None:
        """Record one arrival item of the frame at ``position`` in ``ordinal``."""
        self.items.setdefault((ordinal, position), []).append(
            PendingItem(position, kind, index, status, finality)
        )

    def of_frame(self, ordinal: int, position: int) -> list[PendingItem]:
        """Return the items recorded for the frame at ``position`` of ``ordinal``."""
        return self.items.get((ordinal, position), [])


def plain_item(ordinal: int, position: int, item: PendingItem) -> list[object]:
    """Return the plain value of one arrival item (P7 3.8, ARRIVAL ITEM)."""
    if item.finality is None:
        finality: list[object] = [1]
    else:
        finality = [2, sorted(OPEN_KIND[kind] for kind in item.finality)]
    return [
        ARRIVAL_KIND[item.kind],
        ordinal,
        position,
        item.index,
        ARRIVAL_STATUS[item.status],
        finality,
    ]


def listing(collector: ArrivalCollector) -> list[list[object]]:
    """Return the arrival listing of a read, in order of delivery (P7 3.8).

    The frames of each segment are taken in delivery order. An ordinary frame with
    an effective identifier gives its item of kind `frame` first. A frame whose link
    state is `linked` or `healed` gives the items the fold recorded for it, in ascending
    `index` and, for one `index`, in ascending code of kind.
    """
    out: list[list[object]] = []
    segments = collector.segments
    for ordinal, segment in enumerate(segments):
        if ordinal and not _run_decided(collector, segments[ordinal - 1], segment):
            # The items after a lost framing are held until its run is decided (P7 3.8).
            continue
        pending = _pending_position(segment)
        for frame in _delivery_frames(collector, ordinal, segment):
            if frame.position == pending:
                continue
            position = frame.position
            items: list[PendingItem] = []
            if (
                not frame.transparent
                and frame.link.effective_identifier is not None
                and frame.link.state in ("linked", "healed")
            ):
                items.append(PendingItem(position, "frame", 0, "folded"))
            # The claims of a checked index are not judged by the link state (P7 3.8).
            linked = frame.link.state in ("linked", "healed")
            recorded = sorted(
                (
                    item
                    for item in collector.of_frame(ordinal, position)
                    if linked or item.kind == "index_claim"
                ),
                key=lambda item: (item.index, ARRIVAL_KIND[item.kind]),
            )
            items.extend(recorded)
            out.extend(plain_item(ordinal, position, item) for item in items)
    return out


def _pending_position(segment: WireSegment) -> int | None:
    """Return the position of a frame that is pending at the end of the read (P7 3.8).

    The last ordinary frame of a segment whose link does not hold is pending until the
    item after it decides it; at the end of the read nothing decides it.
    """
    last = None
    for frame in segment.frames:
        if not frame.transparent:
            last = frame
    if last is not None and last.link.state == "broken":
        return last.position
    return None


def _delivery_frames(
    collector: ArrivalCollector, ordinal: int, segment: WireSegment
) -> Iterator[WireFrame]:
    """Release each keys frame at the boundary that decides its layout (P7 3.8)."""
    frames = iter(segment.frames)
    frame = next(frames, None)
    waiting = None
    for position, item in enumerate(segment.items):
        if isinstance(item, DamagedRegion):
            # A lost delimiter decides a waiting keys frame without delivering it.
            return
        current = None
        if frame is not None and frame.position == position:
            current, frame = frame, next(frames, None)
        if waiting is not None and (current is None or not current.transparent):
            yield waiting
            waiting = None
        if current is not None:
            if (ordinal, position) in collector.layout_keys:
                waiting = current
            else:
                yield current
    if waiting is None:
        return
    # The opener of the next segment and a limit reached at the keys frame's
    # own end decide it. Declaring the end of input supplies no witness.
    if segment.framing_failure is None and (
        ordinal + 1 < len(collector.segments)
        or collector.item_limit_reached
        and waiting.position == len(segment.items) - 1
    ):
        yield waiting


def _run_decided(
    collector: ArrivalCollector, previous: WireSegment, segment: WireSegment
) -> bool:
    """Return whether the run of a lost framing in ``previous`` is decided (P1 6.7).

    The decision point is the later of the end of the item after the lost item `G` and
    ``resync_max`` bytes after the end of `G`, or the end of the input when sooner
    (P1 6.7, THE ORDER, step 3). The end of an incomplete `G` is the end of the input
    (P1 6.7, WHAT IS SCANNED), so its run is decided at the end of the bytes read. The
    declared end does not move the decision point: the declared end decides no pending
    frame in the listing (P7 3.8). A segment whose previous segment holds no lost
    framing is decided.
    """
    lost = previous.framing_failure
    if lost is None or lost.failure == "undelimitable_input":
        # A region's scan is decided at its first accepted candidate (P1 6.7, step 3).
        # A segment of the wire walk exists only once a candidate is accepted.
        return True
    try:
        lost_end = item_end(collector.data, lost.offset)
    except ItemFramingError:
        return True
    after = segment.opener.item.end
    return len(collector.data) >= max(after, lost_end + RESYNC_MAX)
