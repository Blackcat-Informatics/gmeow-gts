# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Stream reading of GTS v2 input with the access `forward` (P7 3.8).

A stream point is the value of a stream read at one input point: the `end` the caller
declares there and the `read_result` that the access `forward` gives for the bytes the
point names. The arrival listing (P7 3.8, THE ARRIVAL LISTING) is not built yet.
"""

from __future__ import annotations

import bisect
from collections.abc import Sequence
from dataclasses import dataclass

from .access import Access
from .arrival import ArrivalCollector, listing
from .budget import BudgetRefusal, Cancelled
from .content import ContentCapacity
from .items import Item
from .read_result import ReadDeclaration, encode_read_result, read_result
from .reader import read_wire
from .typed_file import CompleteVisibility, FileResult


@dataclass(frozen=True, slots=True)
class StreamPoint:
    """The `end`, the seven-element `read_result` and the arrival listing (P7 3.8).

    `listing` is the listing at the last item boundary, whatever `end` is.
    """

    end: bool
    read_result: list[object]
    listing: list[list[object]]


def item_boundaries(data: bytes, capacity: ContentCapacity) -> tuple[int, ...]:
    """Return the ends of the complete items of ``data``, ascending.

    The item boundary `0` is not included. The ends are read from the wire walk of the
    whole input; an item boundary at or before an input point does not depend on the
    bytes after that point (P7 3.8).
    """
    wire = read_wire(
        data,
        items_per_read=capacity.items_per_read,
        stored_bytes_per_frame=capacity.stored_bytes_per_frame,
        decoded_bytes_per_frame=capacity.decoded_bytes_per_frame,
        decoded_bytes_per_read=capacity.decoded_bytes_per_read,
    )
    ends = {
        item.end
        for segment in wire.segments
        for item in segment.items
        if isinstance(item, Item)
    }
    return tuple(sorted(ends))


def stream_point(
    data: bytes,
    at: int,
    *,
    end: bool,
    capacity: ContentCapacity,
    declaration: ReadDeclaration,
    boundaries: Sequence[int] | None = None,
) -> StreamPoint | BudgetRefusal | Cancelled:
    """Return the stream point of ``data`` at the input point ``at`` (P7 3.8).

    With ``end`` true the result is the access `forward` read of the first ``at``
    bytes as a file. With ``end`` false it is the read of the first `b` bytes, where
    `b` is the last item boundary at or before ``at``; when `b` is `0` the result is
    the file with no segment and no finding. The listing is the arrival listing at `b`
    whatever `end` is. A refused debit or an observed cancellation is returned as the
    read stops (P7 2.2), and the point is then not handed over.

    Raise ``ValueError`` when ``at`` is outside the input or the access of ``capacity``
    is not `forward`.
    """
    if not 0 <= at <= len(data):
        raise ValueError("the input point is outside the input")
    if capacity.access is not Access.FORWARD:
        raise ValueError("a stream point is a read with the access forward")
    ends = item_boundaries(data, capacity) if boundaries is None else boundaries
    index = bisect.bisect_right(ends, at) - 1
    boundary = ends[index] if index >= 0 else 0
    if not end and boundary == 0:
        empty = FileResult((), (), None, CompleteVisibility(0), "no_commit", 0)
        return StreamPoint(False, encode_read_result(declaration, capacity, empty), [])
    collector = ArrivalCollector(data=data[:boundary])
    # An end-false point reads the bytes before its boundary, the input of the listing.
    # An end-true point reads the bytes before the point; its listing is read separately
    # at the boundary.
    if end:
        record = read_result(data[:at], capacity, declaration)
    else:
        record = read_result(data[:boundary], capacity, declaration, arrival=collector)
    if isinstance(record, BudgetRefusal | Cancelled):
        return record
    if boundary == 0:
        return StreamPoint(end, record, [])
    if end:
        arrived = read_result(data[:boundary], capacity, declaration, arrival=collector)
        if isinstance(arrived, BudgetRefusal | Cancelled):
            return arrived
    return StreamPoint(end, record, listing(collector))
