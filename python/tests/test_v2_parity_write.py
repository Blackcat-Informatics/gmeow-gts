# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Reproduce P5 parity bytes and their placement over stored frames."""

from pathlib import Path

import cbor2
import pytest
import zstandard

from gts.v2 import decode_frame, decode_header
from gts.v2.index_claims import IndexStatistics
from gts.v2.items import classify_item
from gts.v2.rebuild import unit_digest
from gts.v2.writer import SegmentWriter

P5 = Path(__file__).resolve().parents[2] / "vectors" / "v2" / "P5"


def _layout(data: bytes, registry: int) -> list[tuple[str, int | None, int]]:
    assert decode_header(data).header.registry_version == registry
    layout: list[tuple[str, int | None, int]] = []
    offset = 0
    while offset < len(data):
        item = classify_item(data, offset)
        frame_type = None
        if item.kind == "frame":
            frame_type = decode_frame(
                data, offset, registry_version=registry
            ).frame_type
        layout.append((item.kind, frame_type, item.end - offset))
        offset = item.end
    return layout


@pytest.mark.parametrize(
    ("name", "accelerators"),
    [
        ("parity-placement.crossing.bin.zst", False),
        ("parity-span-4096.bin", True),
        ("tail-none.canonical-with-parity.bin", False),
    ],
)
def test_writer_places_parity_frames_as_in_registry_one_fixture(
    name: str, accelerators: bool
) -> None:
    path = P5 / name
    if path.suffix == ".zst":
        with (
            path.open("rb") as archive,
            zstandard.ZstdDecompressor().stream_reader(archive) as decoded,
        ):
            data = decoded.read()
    else:
        data = path.read_bytes()

    # The fixture is a registry 1 segment: reader input. A writer sets registry 3
    # (P2-15), so its bytes differ; parity placement is compared as the sequence
    # of item kinds, frame types and lengths.
    opener = decode_header(data)
    assert opener.header.registry_version == 1
    writer = SegmentWriter(opener.header)
    offset = opener.next_offset
    while offset < len(data) and classify_item(data, offset).kind == "frame":
        frame = decode_frame(data, offset)
        assert frame.storage is None and not frame.signatures
        if not frame.transparent:
            if frame.frame_type == 14:
                writer.commit()
            else:
                writer.append(
                    frame.frame_type,
                    cbor2.loads(frame.content),
                    bytes(frame.stored_payload),
                )
        offset = frame.next_offset

    written = writer.to_bytes(parity=True, offsets=accelerators, locator=accelerators)
    assert _layout(written, 3) == _layout(data, 1)


def test_short_span_keeps_later_tail_unprotected() -> None:
    writer = SegmentWriter(collect_index=True)
    writer.commit()
    writer.append_index(IndexStatistics(0, 0, 0), content_digest=None)
    protected = writer.to_bytes(parity=True)
    payload = b"x" * (1 << 22)
    identifier = writer.append(8, [unit_digest(payload)], payload)
    extended = writer.to_bytes(parity=True)

    assert extended.startswith(protected)
    tail = decode_frame(extended, len(protected))
    assert tail.identifier == identifier
    assert tail.next_offset == len(extended)
