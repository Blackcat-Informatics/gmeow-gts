# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""The access of a read and the minimum capacity of P7 section 2."""

from __future__ import annotations

from enum import IntEnum
from typing import TYPE_CHECKING, Literal

if TYPE_CHECKING:
    from .content import ContentCapacity


class Access(IntEnum):
    """The `access` enumeration of `P2`: how a reader obtains the bytes of its input."""

    WHOLE = 1
    FORWARD = 2
    SPARSE = 3


class UnsupportedReadCapability(NotImplementedError):
    """The read requested a capability this engine does not provide."""

    def __init__(self, capability: Literal["sparse", "profiles"]) -> None:
        self.capability = capability
        messages = {
            "sparse": (
                "access sparse returns an answer, not a read_result (P7 3.9, P7-1): "
                "use read_by_range"
            ),
            "profiles": "the requested profile checks are not implemented (P2 9a)",
        }
        super().__init__(messages[capability])


# The minimum values of P7 section 2 that hold for every access (P7-8, P7-34, P7-35,
# P7-47).
_MINIMUM_EVERY_ACCESS = {
    "stored_bytes_per_frame": 1 << 26,
    "decoded_bytes_per_frame": 1 << 26,
    "decoded_bytes_per_read": 1 << 36,
    "items_per_read": 1 << 26,
    "formed_bytes_per_read": 1 << 37,
}

# The minimum values that bind a read with the access `whole` only (P7-33, P7-45,
# P7-48).
_MINIMUM_WHOLE_ONLY = {
    "labelled_lines": 1 << 26,
    "rebuilt_bytes_per_read": 1 << 37,
    "labelled_bytes_per_read": 1 << 37,
}


def claims_minimum_capacity(capacity: ContentCapacity) -> bool:
    """Return whether `capacity` CLAIMS THE MINIMUM CAPACITY for its access (P7 2).

    Every field for which a requirement states a minimum value must be at least that
    value. The minima of P7-8, P7-34, P7-35 and P7-47 hold for every access; those of
    P7-33, P7-45 and P7-48 bind the access `whole` only. `labelling_units`,
    `cryptographic_units` and `access` have no minimum.
    """
    minimum = dict(_MINIMUM_EVERY_ACCESS)
    if capacity.access is Access.WHOLE:
        minimum.update(_MINIMUM_WHOLE_ONLY)
    return all(getattr(capacity, name) >= value for name, value in minimum.items())
