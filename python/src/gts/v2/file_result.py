# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Typed payload and fold states of a frame (P7 1.3, P2 enumerations)."""

from dataclasses import dataclass
from typing import Literal

from .content import ContentRead, OpaqueReason
from .payload import PayloadCheck
from .reader import WireFrame


@dataclass(frozen=True, slots=True)
class UncheckedPayload:
    """The `payload_state` variant `unchecked`, carrying its P2 reason."""

    reason: Literal["unknown_codec", "exceeds_capacity"]


type PayloadState = Literal["verified", "damaged"] | UncheckedPayload


@dataclass(frozen=True, slots=True)
class OpaqueFold:
    """The `fold_state` variant `opaque`, carrying its P2 reason."""

    reason: OpaqueReason


type FoldState = Literal["folded", "not_content"] | OpaqueFold

# Both indexes, commits, parity, summaries, string indexes and P12 frames carry
# no content.
_NOT_CONTENT_TYPES = frozenset((14, 15, 16, 19, 20, 21, 22, 23, 24, 25))

# The three size reasons of a payload check are the `exceeds_capacity` reason of
# the typed result (P2-28, and the R7 findings of P7).
_CAPACITY_REASONS = frozenset(
    ("stored_size", "decoded_size", "total_decoded", "nesting_depth")
)


def payload_state(check: PayloadCheck) -> PayloadState:
    """Return the P7 `payload_state` of a payload check.

    Raise ValueError when an unchecked payload carries no reason the P2
    enumeration admits, since no state can then be stated.
    """
    match check.state:
        case "verified" | "damaged":
            return check.state
        case "unchecked":
            if check.reason == "unknown_codec":
                return UncheckedPayload("unknown_codec")
            if check.reason in _CAPACITY_REASONS:
                return UncheckedPayload("exceeds_capacity")
            raise ValueError("an unchecked payload carries no P2 reason")
        case _:
            raise ValueError("a payload check carries an unknown state")


def fold_state(read: ContentRead, segment: int, frame: WireFrame) -> FoldState:
    """Return the P7 `fold_state` of a frame of a segment of a read.

    A frame with an opaque reason is `opaque` with that reason. Otherwise a commit,
    either closing index, parity, snapshot, certification, summary or P12 frame is
    `not_content` and every other frame is `folded` (P7 section 1.3).
    """
    reason = read.opaque_reasons.get((segment, frame.position))
    if reason is not None:
        return OpaqueFold(reason)
    if frame.frame_type in _NOT_CONTENT_TYPES:
        return "not_content"
    return "folded"
