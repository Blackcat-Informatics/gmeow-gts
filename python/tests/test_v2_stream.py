# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""A stream point of the access forward (P7 3.8) against its recorded digest."""

import hashlib
import json
from pathlib import Path

import cbor2

from gts.v2.access import Access
from gts.v2.content import ContentCapacity
from gts.v2.read_result import ReadDeclaration
from gts.v2.stream import StreamPoint, item_boundaries, stream_point

_VECTORS = Path(__file__).resolve().parents[2] / "vectors" / "v2" / "P7"


def test_a_stream_point_after_an_opaque_item_equals_its_recorded_result() -> None:
    # P7 3.8, THE STREAM POINT: an end-false point at an item boundary is the access
    # forward read of the bytes before that boundary, and its `result_sha256` is the
    # SHA-256 of that encoded `read_result`.
    document = json.loads((_VECTORS / "stream-field-offsets.json").read_text())
    case = next(c for c in document["cases"] if c["label"] == "opaque-after")
    point = next(sp for sp in case["stream_points"] if sp["at"] == 121)
    assert point["end"] is False
    raw = (_VECTORS / case["input_file"]).read_bytes()
    recorded = cbor2.loads(bytes.fromhex(case["read_result"]))
    declaration = ReadDeclaration(readers=recorded[0], registry_version=recorded[1])
    capacity = ContentCapacity(
        **{k: v for k, v in case["capacity"].items() if k != "access"},
        access=Access.FORWARD,
    )
    got = stream_point(
        raw,
        121,
        end=False,
        capacity=capacity,
        declaration=declaration,
        boundaries=item_boundaries(raw, capacity),
    )
    digest = hashlib.sha256(cbor2.dumps(got.read_result, canonical=True))
    assert digest.hexdigest() == point["result_sha256"]


def test_the_item_limit_keeps_the_arrivals_at_the_last_complete_boundary() -> None:
    (case,) = json.loads((_VECTORS / "stream-items-limit.json").read_text())["cases"]
    raw = (_VECTORS / case["input_file"]).read_bytes()
    capacity = ContentCapacity(
        **{k: v for k, v in case["capacity"].items() if k != "access"},
        access=Access.FORWARD,
    )
    readers, registry, *_ = cbor2.loads(bytes.fromhex(case["read_result"]))
    declaration = ReadDeclaration(readers=readers, registry_version=registry)
    for point in (p for p in case["stream_points"] if p["at"] == len(raw)):
        got = stream_point(
            raw,
            point["at"],
            end=point["end"],
            capacity=capacity,
            declaration=declaration,
        )
        assert isinstance(got, StreamPoint)
        assert got.listing == point["listing"]
