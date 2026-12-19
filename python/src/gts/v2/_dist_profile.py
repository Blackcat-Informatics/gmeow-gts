# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""PF-dist checks 1 to 5 over one readable segment (PF-dist section 5)."""

from __future__ import annotations

from collections.abc import Iterator
from typing import TYPE_CHECKING

from .frame import Frame

if TYPE_CHECKING:
    from .canonical_check import CanonicalResult
    from .reader import WireSegment

DIST_PROFILE = 1
DIST_CHECKS = 5

# The decoded and stored ceilings `Cd` and `Cs`: the minimum capacity of `P7`
# (PF-dist section 2).
_CEILING = 1 << 26
# The frame types `keys` and `sealed` (PF-dist section 5, check 5).
_KEYS_FRAME = 17
_SEALED_FRAME = 18


def violations(
    segment: WireSegment,
    canonical: CanonicalResult,
    segment_count: int,
    checks: int,
) -> Iterator[tuple[int, int | None, int | None]]:
    """Yield `(check, position, count)` for each failed condition.

    The first `checks` checks run. A check that fails at the segment has no
    position; the count of check 2 is the number of segments of the file. Each
    frame that fails a size check or check 5 yields its own tuple.
    """
    if checks >= 1 and (
        not canonical.claimed
        or canonical.structure.state == "failed"
        or canonical.labelling.state == "failed"
    ):
        yield 1, None, None
    if checks >= 2 and segment_count > 1:
        yield 2, None, segment_count
    for wire in segment.frames:
        # An item whose envelope was refused has no decoded fields and gives
        # none of these checks (PF-dist section 5: a frame item has a type only
        # by a value).
        if not isinstance(wire.envelope, Frame):
            continue
        frame = wire.envelope
        if checks >= 3 and frame.decoded_length > _CEILING:
            yield 3, wire.position, frame.decoded_length
        if checks >= 4:
            stored = next(
                (
                    size
                    for size in (
                        len(frame.stored_payload),
                        len(frame.content),
                        frame.encoded_signatures_size,
                    )
                    if size > _CEILING
                ),
                None,
            )
            if stored is not None:
                yield 4, wire.position, stored
        if checks >= 5 and wire.frame_type in (_KEYS_FRAME, _SEALED_FRAME):
            yield 5, wire.position, None
