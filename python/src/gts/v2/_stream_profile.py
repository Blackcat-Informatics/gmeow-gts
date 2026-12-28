# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""PF-stream checks over the P5 commit and parity judgements of a readable segment."""

from collections.abc import Iterator, Set

from ._decode import WireError, _Decoder
from .frame import _PARITY, Frame
from .parity import SPAN_LENGTH, _read_content
from .reader import WireSegment

STREAM_PROFILE = 3
_COMMIT_INTERVAL = 200


def violations(
    segment: WireSegment, valid_commits: Set[int], checks: int
) -> Iterator[tuple[int, int, int]]:
    """Yield check, item position and count for each failed condition."""
    count = first_over = 0
    last_ordinary = 0
    for frame in segment.frames:
        if frame.transparent:
            continue
        last_ordinary = frame.position
        if frame.link.effective_identifier is None:
            continue
        if frame.position in valid_commits:
            if count > _COMMIT_INTERVAL:
                yield 1, first_over, count
            count = 0
        else:
            count += 1
            if count == _COMMIT_INTERVAL + 1:
                first_over = frame.position
    if count > _COMMIT_INTERVAL:
        yield 1, first_over, count
    if checks == 1:
        return

    # A full span is due only if another ordinary frame follows its reaching item.
    damaged = {
        note.position
        for note in segment.parity.findings
        if note.code == "parity_damaged"
    }
    frames = segment.frames
    cursor = stream_size = 0
    for position, item in enumerate(segment.items):
        if position >= last_ordinary:
            break
        if cursor < len(frames) and frames[cursor].position == position:
            frame = frames[cursor]
            cursor += 1
            if frame.transparent:
                continue
        if item.kind in ("offsets", "locator", "snapshot_locator"):
            continue
        first_span = stream_size // SPAN_LENGTH
        stream_size += item.end - item.offset
        reached = stream_size // SPAN_LENGTH - first_span
        if not reached:
            continue
        missing = reached
        for idx in range(cursor, len(frames)):
            candidate = frames[idx]
            distance = candidate.position - position
            if distance > reached:
                break
            envelope = candidate.envelope
            if (
                candidate.frame_type != _PARITY
                or candidate.position in damaged
                or not isinstance(envelope, Frame)
            ):
                continue
            try:
                _, first, end, _, _ = _read_content(
                    _Decoder(envelope.content, 0, WireError)
                )
            except WireError:
                # An unrecognised parity content cannot name this span.
                continue
            expected = (first_span + distance - 1) * SPAN_LENGTH
            if first == expected and end == expected + SPAN_LENGTH:
                missing -= 1
        if missing:
            yield 2, position, missing
