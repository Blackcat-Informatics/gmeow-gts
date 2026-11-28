# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""The embedded packing of the queryable snapshot proposal carries the blocks."""

from __future__ import annotations

from pathlib import Path

import cbor2

from gts.v2.frame import decode_frame
from gts.v2.header import decode_header
from gts.v2.rebuild import unit_digest

VECTORS = (
    Path(__file__).resolve().parents[2]
    / "vectors"
    / "v2"
    / "proposals"
    / "queryable-snapshots"
)
BLOB_FRAME = 9
COMMIT_FRAME = 14
STORAGE_INLINE = 1
TRAILER_LENGTH = 33


def test_embedded_segment_carries_the_external_blocks_in_order() -> None:
    """Each blob frame holds one block of snapshot.bin under its unit digest, in order.

    The external object is its blocks followed by a trailer of `TRAILER_LENGTH` bytes,
    so the blocks are its bytes before the trailer. The embedded segment has one blob
    frame per block, then a commit. Checking the payloads in order against those bytes
    shows that the embedded packing neither drops, reorders nor alters a block.
    """
    embedded = (VECTORS / "snapshot-embedded.bin").read_bytes()
    external = (VECTORS / "snapshot.bin").read_bytes()
    blocks_end = len(external) - TRAILER_LENGTH

    offset = decode_header(embedded).next_offset
    payloads: list[bytes] = []
    frame_types: list[int] = []
    while offset < len(embedded):
        frame = decode_frame(embedded, offset, registry_version=2)
        frame_types.append(frame.frame_type)
        if frame.frame_type == BLOB_FRAME:
            digest, storage = cbor2.loads(bytes(frame.content))
            assert storage == [STORAGE_INLINE]
            payload = bytes(frame.stored_payload)
            assert digest == unit_digest(payload)
            payloads.append(payload)
        offset = frame.next_offset

    assert frame_types[-1] == COMMIT_FRAME
    assert set(frame_types[:-1]) == {BLOB_FRAME}
    assert b"".join(payloads) == external[:blocks_end]
