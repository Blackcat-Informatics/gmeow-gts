# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""The embedded packing of the queryable snapshot proposal carries the blocks."""

from __future__ import annotations

import json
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
MEDIA_TYPE_ABSENT = [1]


def test_embedded_segment_carries_each_external_block_as_one_blob_frame() -> None:
    """Each blob frame holds exactly one block of snapshot.bin, in object order.

    The `certify` case of snapshot.json records every block of the external object
    by identity, offset and length. The embedded segment must have one blob frame
    per block, then a commit, and the n-th blob frame must name the n-th block's
    identity as its unit digest and carry that block's bytes. Matching frame by
    frame, not only the joined bytes, shows that the embedded packing neither drops,
    reorders, alters, merges nor splits a block, so the block identities that the
    manifest and directory name still hold.
    """
    embedded = (VECTORS / "snapshot-embedded.bin").read_bytes()
    external = (VECTORS / "snapshot.bin").read_bytes()
    description = json.loads((VECTORS / "snapshot.json").read_text(encoding="utf-8"))
    certify = next(c for c in description["cases"] if c["label"] == "certify")
    blocks = certify["blocks"]

    offset = decode_header(embedded).next_offset
    frames: list[tuple[int, bytes, bytes]] = []
    while offset < len(embedded):
        frame = decode_frame(embedded, offset, registry_version=2)
        digest = b""
        if frame.frame_type == BLOB_FRAME:
            digest, media_type = cbor2.loads(bytes(frame.content))
            assert media_type == MEDIA_TYPE_ABSENT
        frames.append((frame.frame_type, digest, bytes(frame.stored_payload)))
        offset = frame.next_offset

    assert [t for t, _, _ in frames] == [BLOB_FRAME] * len(blocks) + [COMMIT_FRAME]
    for (_, digest, payload), block in zip(frames, blocks, strict=False):
        start, length = block["offset"], block["length"]
        assert payload == external[start : start + length]
        assert digest == bytes.fromhex(block["identity"])
        assert digest == unit_digest(payload)
