# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""The claim of a snapshot locator against its publication close (P1 2.6a, P10 QD-3)."""

from collections.abc import Sequence
from typing import TYPE_CHECKING

from ._decode import WireError, _Decoder
from .frame import Frame, encode_plain_frame
from .header import DecodedHeader
from .range import RangeAccumulator

if TYPE_CHECKING:
    from .items import DamagedRegion, Item
    from .reader import WireFrame

_COMMIT = 14
_SNAPSHOT = 19
# The bytes of a publication close before its locator, and of a page it names (QD-3).
_CLOSE_LIMIT = 418
_PAGE_LIMIT = 4096


def close_holds(
    data: bytes,
    opener: object,
    items: Sequence["Item | DamagedRegion"],
    frames: Sequence["WireFrame"],
    distance: int,
) -> bool:
    """Return whether nothing contradicts the close that a placed locator ends.

    `items` are the four items of the segment. A payload that capacity withholds
    supplies no evidence; the distance, the header and the commit are judged with it.
    """
    start, locator = items[0].offset, items[3].offset
    if (
        distance != locator - start
        or distance > _CLOSE_LIMIT
        or not isinstance(opener, DecodedHeader)
        or opener.identifier is None
        or opener.header.registry_version != 3
        or opener.header.profile is not None
        or opener.header.canonical is not None
        or opener.header.lineage is not None
        or [frame.position for frame in frames] != [1, 2]
    ):
        return False
    root = frames[0]
    envelope = root.envelope
    identifier = root.link.effective_identifier
    if (
        not isinstance(envelope, Frame)
        or envelope.frame_type != _SNAPSHOT
        or root.link.state != "linked"
        or identifier is None
        or envelope.storage is not None
        or envelope.signatures
    ):
        return False
    payload = root.payload.finish()
    if payload.state == "damaged" or (
        payload.state == "verified"
        and not _root_holds(envelope.stored_payload, items[1].offset)
    ):
        return False
    covered = RangeAccumulator(opener.identifier)
    covered.append(identifier)
    commit = encode_plain_frame(identifier, _COMMIT, [1, covered.root().digest], b"")
    return data[items[2].offset : items[2].end] == commit


def _root_holds(payload: bytes | memoryview, origin: int) -> bool:
    """Return whether a payload is a role-1 root whose locations precede `origin`."""
    fields = _Decoder(payload, 0, WireError)
    try:
        fields.record(2)
        fields.uint(minimum=1, maximum=1)
        fields.record(3)
        fields.uint(minimum=1, maximum=1)
        fields.option(lambda: _check_binding(fields, origin))
        encoded, decoded = _located(fields, origin)
    except WireError:
        return False
    return max(encoded, decoded) <= _PAGE_LIMIT and fields.offset == len(payload)


def _check_binding(fields: _Decoder, origin: int) -> None:
    fields.record(4)
    fields.bytes(32)
    fields.uint(minimum=1, maximum=2)
    offset = fields.offset
    if _located(fields, origin)[1] > _PAGE_LIMIT:
        raise WireError("out_of_range", offset)
    fields.option(lambda: _located(fields, origin))


def _located(fields: _Decoder, origin: int) -> tuple[int, int]:
    """Read a location; its extent stands before `origin` in the file (P10 QD-2)."""
    fields.record(4)
    fields.bytes(32)
    offset = fields.offset
    back, encoded, decoded = fields.uint(), fields.uint(), fields.uint()
    if not 0 < encoded <= back <= origin:
        raise WireError("out_of_range", offset)
    return encoded, decoded
