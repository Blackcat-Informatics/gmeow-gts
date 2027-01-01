# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Stream reading of GTS v2 input with the access `forward` (P7 3.8).

A stream point is the value of a stream read at one input point: the `end` the caller
declares there and the `read_result` that the access `forward` gives for the bytes the
point names and the arrival listing at the last established item boundary.
"""

from __future__ import annotations

import bisect
from collections.abc import Sequence
from dataclasses import dataclass

from .access import Access
from .arrival import ArrivalCollector, listing
from .budget import BudgetExhausted, BudgetRefusal, Cancelled, ReadCancelled, WorkBudget
from .content import ContentCapacity, SealingInput, _fold_content
from .items import Item
from .read_result import ReadDeclaration, _admit_declaration, _encode_admitted_result
from .reader import WireRead, read_wire
from .typed_file import CompleteVisibility, FileResult, file_result


@dataclass(frozen=True, slots=True)
class StreamPoint:
    """The `end`, the seven-element `read_result` and the arrival listing (P7 3.8).

    `listing` is the listing at the last item boundary, whatever `end` is.
    """

    end: bool
    read_result: list[object]
    listing: list[list[object]]


def item_boundaries(
    data: bytes,
    capacity: ContentCapacity,
    *,
    registry_version: int = 2,
    first_and_second: bool = True,
) -> tuple[int, ...]:
    """Return the ends of the complete items of ``data``, ascending.

    The forward wire walk establishes these boundaries for the supplied bytes.
    A shorter prefix can still have a resynchronization decision pending (P7 3.8).
    The returned tuple omits the initial boundary at zero.
    """
    wire = read_wire(
        data,
        items_per_read=capacity.items_per_read,
        stored_bytes_per_frame=capacity.stored_bytes_per_frame,
        decoded_bytes_per_frame=capacity.decoded_bytes_per_frame,
        decoded_bytes_per_read=capacity.decoded_bytes_per_read,
        registry_version=registry_version,
        first_and_second=first_and_second,
        parity_recovery=False,
        end_declared=False,
    )
    return _item_ends(wire)


def _item_ends(wire: WireRead) -> tuple[int, ...]:
    ends = {
        item.end
        for segment in wire.segments
        for item in segment.items
        if isinstance(item, Item)
    }
    ends.update(item.end for item in wire.initial_scan if item.failure is None)
    first = wire.opening.first_item
    if first is not None and first.failure is None:
        ends.add(first.end)
    return tuple(sorted(ends))


def stream_point(
    data: bytes,
    at: int,
    *,
    end: bool,
    capacity: ContentCapacity,
    declaration: ReadDeclaration,
    boundaries: Sequence[int] | None = None,
    budget: WorkBudget | None = None,
    sealing_input: SealingInput | None = None,
) -> StreamPoint | BudgetRefusal | Cancelled:
    """Return the stream point of ``data`` at the input point ``at`` (P7 3.8).

    With ``end`` true the result is the access `forward` read of the first ``at``
    bytes as a file. While an item is in flight with ``end`` false the result is
    the read of the first `b` bytes, where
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
    try:
        admitted = _admit_declaration(
            declaration,
            capacity,
            budget=budget,
            sealing_input=sealing_input,
        )
        prefix = data[:at]
        wire = admitted.wire(prefix, end_declared=False)
        # A table for the complete input can contain resync items that the
        # current prefix cannot yet establish.
        ends = (
            boundaries
            if boundaries is not None and at == len(data)
            else _item_ends(wire)
        )
        index = bisect.bisect_right(ends, at) - 1
        boundary = ends[index] if index >= 0 else 0
        # An impossible delimiter or an exhausted item count is already decisive
        # even while the stream is open (P7 3.8).
        decisive = wire.item_limit_offset is not None or (
            wire.opening.decision == "undelimitable_input"
            or any(item.failure == "undelimitable_input" for item in wire.initial_scan)
            or bool(
                wire.segments
                and wire.segments[-1].framing_failure
                and wire.segments[-1].framing_failure.failure == "undelimitable_input"
            )
        )
        if not end and not decisive and boundary == 0:
            empty = FileResult((), (), None, CompleteVisibility(0), "no_commit", 0)
            point = StreamPoint(
                False,
                _encode_admitted_result(
                    declaration, capacity, admitted.verifier, empty
                ),
                [],
            )
            admitted.budget.boundary()
            return point
        boundary_bytes = prefix[:boundary]
        if not end and not decisive and boundary < at:
            prefix = boundary_bytes
            wire = admitted.wire(prefix)
        elif end and boundary < at:
            # Declaring end can recover a segment inside the in-flight item.
            # Its frames enter the file result. Arrivals end at the open boundary.
            wire = admitted.wire(prefix)
        collector = ArrivalCollector(data=boundary_bytes)
        read = _fold_content(prefix, admitted, wire, collector, open_end=not end)
        file = file_result(read, prefix, capacity)
        if boundary and boundary < len(prefix):
            # Only items decided by the last completed boundary enter the listing.
            boundary_wire = admitted.wire(boundary_bytes)
            collector.segments = boundary_wire.segments
            collector.item_limit_reached = boundary_wire.item_limit_reached
            collector.undecided_run_from = boundary_wire.undecided_run_from
        record = _encode_admitted_result(declaration, capacity, admitted.verifier, file)
        point = StreamPoint(end, record, listing(collector) if boundary else [])
        admitted.budget.boundary()
        return point
    except BudgetExhausted as exhausted:
        return exhausted.refusal
    except ReadCancelled:
        return Cancelled()
