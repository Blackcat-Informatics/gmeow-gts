# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Storage level of a claimed segment: stored and canonical bytes (P7 4.4)."""

import cbor2
from zstandard import ZstdCompressor

from ._zstd import ZSTD_CODEC, compressed_payload, reference_compressor
from .frame import _COMMIT, _PARITY, Frame, _stored_check
from .header import DecodedHeader
from .items import Item, encode_locator, encode_offsets
from .parity_write import _place_parity
from .reader import WireSegment

_INDEX = 15
_FRAME_HEAD = b"\x8b\x02"
_PLAIN_STORAGE = b"\x81\x01"
_NO_SIGNATURES = b"\x80"


def storage_verified(data: bytes, segment: WireSegment) -> bool:
    """Report whether every stored form of the segment equals its canonical bytes.

    The canonical bytes are those of steps 13 to 15 of P7 4.3 over the segment's own
    frames: each frame's storage and payload by the storage choice of P7 4.2 with the
    reference encoder, the parity frames of P5, the `offsets` item and the locator.
    The identity fields and the identifier of each frame are kept as stored. The last
    `commit` frame keeps its stored `signatures` list and every other frame has an
    empty one, as steps 10 to 12 of P7 4.3 write them. A frame whose payload is not
    verified has no decoded payload to encode, so the level does not verify. The
    caller holds the reference encoder.
    """
    items = segment.items
    if not items or not all(isinstance(item, Item) for item in items):
        return False
    header = items[0]
    opener = segment.opener.value
    if (
        not isinstance(header, Item)
        or header.kind != "header"
        or not isinstance(opener, DecodedHeader)
        or opener.identifier is None
    ):
        return False
    frames = {frame.position: frame for frame in segment.frames}
    commits = [
        position
        for position, frame in frames.items()
        if isinstance(frame.envelope, Frame) and frame.envelope.frame_type == _COMMIT
    ]
    last_commit = max(commits, default=None)
    compressor = reference_compressor()
    rebuilt = [data[header.offset : header.end]]
    closing_index: int | None = None
    for position, item in enumerate(items[1:], start=1):
        if not isinstance(item, Item):
            return False
        if item.kind in ("offsets", "locator"):
            continue
        frame = frames.get(position)
        if item.kind != "frame" or frame is None:
            return False
        envelope = frame.envelope
        if not isinstance(envelope, Frame):
            return False
        if envelope.frame_type == _PARITY:
            continue
        if frame.payload.state != "verified" or frame.payload.decoded is None:
            return False
        if envelope.frame_type == _INDEX:
            closing_index = len(rebuilt)
        signatures = (
            data[item.end - envelope.encoded_signatures_size : item.end]
            if position == last_commit
            else _NO_SIGNATURES
        )
        rebuilt.append(
            _canonical_frame(
                envelope, bytes(frame.payload.decoded), signatures, compressor
            )
        )
    if closing_index is None:
        return False
    placed, index = _place_parity(
        rebuilt, opener.identifier, closing_index, opener.header.registry_version
    )
    if index is None:
        return False
    offsets = encode_offsets([len(item) for item in placed])
    locator = encode_locator(sum(map(len, placed[index:])) + len(offsets))
    canonical = b"".join([*placed, offsets, locator])
    last = items[-1]
    return isinstance(last, Item) and data[header.offset : last.end] == canonical


def _canonical_frame(
    envelope: Frame, decoded: bytes, signatures: bytes, compressor: ZstdCompressor
) -> bytes:
    """Encode one frame with the storage choice of P7 4.2 for its decoded payload."""
    compressed = compressed_payload(decoded, compressor)
    storage = (
        _PLAIN_STORAGE
        if compressed is None
        else cbor2.dumps([2, ZSTD_CODEC, _stored_check(ZSTD_CODEC, compressed)])
    )
    return b"".join(
        (
            _FRAME_HEAD,
            bytes(envelope.identity_fields),
            storage,
            cbor2.dumps(decoded if compressed is None else compressed),
            cbor2.dumps(envelope.identifier),
            signatures,
        )
    )
