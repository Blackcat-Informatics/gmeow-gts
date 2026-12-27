# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""PF-evidence checks 1 to 6 and 8 over one readable segment (PF-evidence section 5)."""

from collections.abc import Iterator, Mapping, Set

from .authentication import SignatureResult
from .reader import WireSegment

EVIDENCE_PROFILE = 2
EVIDENCE_CHECKS = 8

# The commit cadence `Ne` and the pinned algorithm `mldsa65_ed25519` (section 2).
_CADENCE = 1024
_PINNED = 2
_COMMIT_FRAME = 14


def violations(
    segment: WireSegment,
    valid_commits: Set[int],
    checks: int,
    *,
    lineage_unchecked: bool,
    tail: tuple[int | None, int | None] | None,
    signatures: Mapping[int, tuple[SignatureResult, ...]],
    malformed: Set[int],
) -> Iterator[tuple[int, int | None, int | None]]:
    """Yield `(check, position, count)` for each failed condition.

    The first `checks` checks run. `lineage_unchecked` holds for a segment that is
    not the first of the file and whose lineage is not checked. `tail` is the
    position and count of the segment's `uncommitted_tail` finding. `malformed`
    holds the positions of frames whose signatures field is malformed, which
    checks 4 and 5 do not judge.
    """
    if checks >= 1 and lineage_unchecked:
        yield 1, None, None
    if checks >= 2:
        count = first_over = 0
        for frame in segment.frames:
            if frame.transparent or frame.link.effective_identifier is None:
                continue
            if frame.position in valid_commits:
                if count > _CADENCE:
                    yield 2, first_over, count
                count = 0
            else:
                count += 1
                if count == _CADENCE + 1:
                    first_over = frame.position
        if count > _CADENCE:
            yield 2, first_over, count
    if checks >= 3 and tail is not None:
        yield 3, tail[0], tail[1]
    if checks >= 4:
        for frame in segment.frames:
            if frame.transparent or frame.link.effective_identifier is None:
                continue
            results = signatures.get(frame.position, ())
            if frame.frame_type == _COMMIT_FRAME and frame.position not in malformed:
                pinned = [r for r in results if r.algorithm == _PINNED]
                if not pinned:
                    yield 4, frame.position, None
                elif checks >= 5 and not any(r.authenticated for r in pinned):
                    yield 5, frame.position, None
            if checks >= 6:
                other = sum(1 for r in results if r.algorithm != _PINNED)
                if other:
                    yield 6, frame.position, other
    if checks >= 8 and not valid_commits:
        yield 8, None, None
