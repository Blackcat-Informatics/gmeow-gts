# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Native snapshot envelope used by the P10 vectors (P1 §§2.4, 3.1, 4)."""

from __future__ import annotations

import cbor2

from gts.v2.frame import _identifier, _payload_digest
from gts.v2.header import Header, decode_header, reencode_header
from gts.v2.range import RangeAccumulator
from gts.v2.writer import SegmentWriter

# P2 §9b assigns the frame type. P10 §4.1 assigns its payload roles.
REGISTRY = 3
SNAPSHOT = 19
ROOT, BLOCK, AUTHORITY = 1, 2, 3
HEADER = cbor2.dumps([1, 2, REGISTRY, 1, [1], [1], [1]])


def opener() -> bytes:
    """Return the identifier of the minimal publication segment opener."""
    head = decode_header(HEADER).identifier
    assert head is not None
    return head


def snapshot_frame(predecessor: bytes, role: int, body: object) -> bytes:
    """Encode an unsigned plain native frame; P6 signs the ordinary identifier."""
    if type(role) is not int or role not in (ROOT, BLOCK, AUTHORITY):
        raise ValueError("unknown native snapshot role")
    payload = cbor2.dumps([role, body], canonical=True)
    content: list[object] = []
    fields = b"".join(
        cbor2.dumps(field)
        for field in (
            SNAPSHOT,
            False,
            False,
            content,
            len(payload),
            _payload_digest(payload),
        )
    )
    identifier = _identifier(predecessor, fields)
    return (
        b"\x8b\x02"
        + fields
        + b"\x81\x01"
        + cbor2.dumps(payload)
        + cbor2.dumps(identifier)
        + b"\x80"
    )


class HistoricalSegmentWriter(SegmentWriter):
    """Build a registry 1 segment that the corpus stores as a historical input.

    A writer opens every new segment at registry 3 (P2-15). The stored sources
    and histories of the snapshot publication set open at registry 1, so the
    generator rebuilds them here and nowhere else.
    """

    def __init__(self) -> None:
        super().__init__()
        encoded = reencode_header(Header(registry_version=1))
        identifier = decode_header(encoded).identifier
        assert identifier is not None
        self._registry_version = 1
        self._items = [encoded]
        self._opener = identifier
        self._head = identifier
        self._range = RangeAccumulator(identifier)
