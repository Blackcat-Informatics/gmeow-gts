# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""A stream point of the access forward (P7 3.8) against its recorded digest."""

import hashlib
import json
from pathlib import Path

import cbor2
import pytest

from gts.v2.access import Access
from gts.v2.content import ContentCapacity
from gts.v2.findings import FINDING_CODES
from gts.v2.framing import item_end
from gts.v2.parity import SPAN_LENGTH
from gts.v2.read_result import ReadDeclaration, read_result
from gts.v2.resync import RESYNC_PATTERN
from gts.v2.sealed import SealingInput, SegmentKey
from gts.v2.signatures import HeldKey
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


def test_keys_arrivals_wait_only_for_an_eligible_layout_check() -> None:
    document = json.loads((_VECTORS / "stream-keys-pending.json").read_text())
    capacity = ContentCapacity(access=Access.FORWARD)
    for case in document["cases"]:
        readers, registry, *_ = cbor2.loads(bytes.fromhex(case["read_result"]))
        declaration = ReadDeclaration(readers=readers, registry_version=registry)
        raw = (_VECTORS / case["input_file"]).read_bytes()
        keys = case["read"]["sealing_input"]["segment_keys"]
        sealing = SealingInput(
            segment_keys=tuple(
                SegmentKey(bytes.fromhex(k["key_id"]), bytes.fromhex(k["segment_key"]))
                for k in keys
            )
        )
        for point in case["stream_points"]:
            result = stream_point(
                raw,
                point["at"],
                end=point["end"],
                capacity=capacity,
                declaration=declaration,
                sealing_input=sealing,
            )
            assert isinstance(result, StreamPoint)
            assert result.listing == point["listing"], (case["label"], point["at"])
            encoded = cbor2.dumps(result.read_result, canonical=True)
            assert hashlib.sha256(encoded).hexdigest() == point["result_sha256"]


@pytest.mark.parametrize(
    ("fixture", "label"),
    [
        ("stream-value-before", "forward-reference-datatype"),
        ("stream-no-resume", ""),
        ("stream-not-run", ""),
        ("resync-stream-end-declared", ""),
        ("resync-stream-undelimitable", "undelimitable"),
        ("resync-stream-prefix-bound", ""),
        ("resync-stream-prefix-bound", "below-bound"),
    ],
)
def test_forward_results_follow_prefix_recovery_and_rebuild_rules(
    fixture: str, label: str
) -> None:
    document = json.loads((_VECTORS / f"{fixture}.json").read_text())
    case = next(c for c in document["cases"] if c["label"] == label)
    readers, registry, *_ = cbor2.loads(bytes.fromhex(case["read_result"]))
    data = (_VECTORS / case["input_file"]).read_bytes()
    capacity = ContentCapacity(**(case["capacity"] | {"access": Access.FORWARD}))
    boundaries = item_boundaries(data, capacity, registry_version=registry)
    if fixture == "stream-no-resume" or label == "below-bound":
        # Only the opener and the first frame precede the torn item.
        assert boundaries == (11, 114)
    for point in case["stream_points"]:
        result = stream_point(
            data,
            point["at"],
            end=point["end"],
            capacity=capacity,
            declaration=ReadDeclaration(readers=readers, registry_version=registry),
            boundaries=boundaries,
        )
        assert isinstance(result, StreamPoint)
        assert result.listing == point["listing"]
        encoded = cbor2.dumps(result.read_result, canonical=True)
        assert hashlib.sha256(encoded).hexdigest() == point["result_sha256"]


def test_continuing_an_in_flight_frame_keeps_the_embedded_opener_as_payload() -> None:
    data = (
        _VECTORS.parent / "P1/resync-limit-torn-signature-at-opener.bin"
    ).read_bytes()
    header_end = item_end(data)
    frame_end = item_end(data, header_end)
    marker_end = item_end(data, data.index(RESYNC_PATTERN))
    capacity = ContentCapacity(access=Access.FORWARD)
    declaration = ReadDeclaration(registry_version=1)

    def point(prefix: bytes, *, end: bool = False) -> StreamPoint:
        result = stream_point(
            prefix, len(prefix), end=end, capacity=capacity, declaration=declaration
        )
        assert isinstance(result, StreamPoint)
        return result

    # A terminal projection recovers the embedded opener. Continuing the live input
    # finishes the original signature frame, with one segment and one frame arrival.
    prefix = data[:marker_end]
    before = point(data[:header_end])
    terminal = point(prefix, end=True)
    assert len(terminal.read_result[6][1]) == 2
    assert terminal.listing == before.listing
    assert point(prefix) == before
    complete = point(data[:frame_end])
    assert len(complete.read_result[6][1]) == 1
    assert complete.listing == [[8, 0, 1, 0, 1, [1]]]


def test_oversized_successor_preserves_the_original_walk_and_charge_order() -> None:
    document = json.loads((_VECTORS / "resync-stream-prefix-bound.json").read_bytes())
    for case in document["cases"]:
        if not case["label"].startswith("successor-"):
            continue
        expected = bytes.fromhex(case["read_result"])
        readers, registry, *_ = cbor2.loads(expected)
        declaration = ReadDeclaration(readers=readers, registry_version=registry)
        limits = dict(case["capacity"])
        capacity = ContentCapacity(
            access=Access[limits.pop("access").upper()], **limits
        )
        data = (_VECTORS / case["input_file"]).read_bytes()
        got = read_result(data, capacity, declaration)
        assert cbor2.dumps(got, canonical=True) == expected, case["label"]
        for point in case.get("stream_points", ()):
            observed = stream_point(
                data,
                point["at"],
                end=point["end"],
                capacity=capacity,
                declaration=declaration,
            )
            assert isinstance(observed, StreamPoint)
            assert observed.listing == point["listing"]
            encoded = cbor2.dumps(observed.read_result, canonical=True)
            assert hashlib.sha256(encoded).hexdigest() == point["result_sha256"]


@pytest.mark.parametrize("distance", [4160, 4161])
def test_impossible_successor_head_decides_the_open_stream(distance: int) -> None:
    first = (_VECTORS.parent / "P1/resync-first-item-fails.forward.bin").read_bytes()
    # The invalid simple value is not known until its argument has arrived.
    following = b"\x9f" + cbor2.dumps(bytes(distance - 6)) + b"\xf8\x00"
    assert len(following) == distance
    data = first + following + bytes(4096)
    capacity = ContentCapacity(access=Access.FORWARD, stored_bytes_per_frame=64)
    declaration = ReadDeclaration(readers=1, registry_version=1)
    expected = read_result(data, capacity, declaration)
    observed = stream_point(
        data, len(data), end=False, capacity=capacity, declaration=declaration
    )
    assert isinstance(observed, StreamPoint)
    assert observed.read_result == expected


def test_item_limit_and_later_opener_decide_keys_at_their_boundaries() -> None:
    raw = (_VECTORS / "stream-keys-pending.pending-then-decided.bin").read_bytes()
    capacity = ContentCapacity(access=Access.FORWARD)
    header, end_of_keys, *_ = item_boundaries(raw, capacity)
    keys_prefix = raw[:end_of_keys]
    following_opener = keys_prefix + raw[:header]
    declaration = ReadDeclaration(registry_version=2)
    for data, limit, delivered in (
        (keys_prefix, 3, False),
        (keys_prefix, 2, True),
        (following_opener, 4, True),
    ):
        for end in (False, True):
            result = stream_point(
                data,
                len(data),
                end=end,
                capacity=ContentCapacity(access=Access.FORWARD, items_per_read=limit),
                declaration=declaration,
            )
            assert isinstance(result, StreamPoint)
            assert result.listing == ([[8, 0, 1, 0, 1, [1]]] if delivered else [])


def test_broken_frame_arrives_when_its_recovery_run_is_decided() -> None:
    declaration = ReadDeclaration(registry_version=1)
    capacity = ContentCapacity(access=Access.FORWARD)
    handover = [8, 0, 3, 0, 1, [1]]
    for name in ("stream-heal-opaque-between", "stream-pending-header"):
        (case,) = json.loads((_VECTORS / f"{name}.json").read_text())["cases"]
        raw = (_VECTORS / case["input_file"]).read_bytes()
        for point in case["stream_points"]:
            got = stream_point(
                raw,
                point["at"],
                end=point["end"],
                capacity=capacity,
                declaration=declaration,
            )
            assert isinstance(got, StreamPoint)
            assert got.listing == point["listing"]

    raw = (_VECTORS / "stream-pending-header.bin").read_bytes()
    # End one complete item just before the scan horizon and another exactly on it.
    extended = raw[:304] + raw[:114] + cbor2.dumps(bytes(3978)) + b"\x00"
    for at, limit, delivered in (
        (304, 4, True),
        (304, 5, False),
        (315, 5, True),
        (418, 10, False),
        (4399, 10, False),
        (4400, 10, True),
    ):
        for end in (False, True):
            got = stream_point(
                extended,
                at,
                end=end,
                capacity=ContentCapacity(access=Access.FORWARD, items_per_read=limit),
                declaration=declaration,
            )
            assert isinstance(got, StreamPoint)
            assert [item for item in got.listing if item[1:3] == [0, 3]] == (
                [handover] if delivered else []
            )
            if at >= 418:
                assert [item[0] for item in got.listing if item[1] == 1] == (
                    [8, 1, 1, 1] if delivered else []
                )
                if delivered:
                    assert got.listing.index(handover) < len(got.listing) - 4


@pytest.mark.parametrize(
    "fixture",
    [
        "P7/stream-forward-and-whole",
        "PF-stream/stream-interval",
        "PF-stream/stream-interval-boundary",
    ],
)
def test_stream_profile_results_match_the_recorded_reads(fixture: str) -> None:
    document = _VECTORS.parent / f"{fixture}.json"
    for case in json.loads(document.read_bytes())["cases"]:
        raw = (document.parent / case["input_file"]).read_bytes()
        expected = bytes.fromhex(case["read_result"])
        readers, registry, profiles, _, _, (trusted, held), _ = cbor2.loads(expected)
        declaration = ReadDeclaration(
            readers=readers,
            registry_version=registry,
            profiles=tuple(map(tuple, profiles)),
            trusted_keys=trusted,
            held_keys=tuple(HeldKey(*entry) for entry in held),
        )
        limits = dict(case["capacity"])
        capacity = ContentCapacity(
            access=Access[limits.pop("access").upper()], **limits
        )
        result = read_result(raw, capacity, declaration)
        assert cbor2.dumps(result, canonical=True) == expected
        for point in case.get("stream_points", ()):
            got = stream_point(
                raw,
                point["at"],
                end=point["end"],
                capacity=capacity,
                declaration=declaration,
            )
            assert isinstance(got, StreamPoint)
            assert got.listing == point["listing"]
            assert point["end"] and point["at"] == len(raw)
            assert cbor2.dumps(got.read_result, canonical=True) == expected


def test_stream_profile_judges_due_spans_only_after_the_next_ordinary_frame() -> None:
    stream = (_VECTORS.parent / "PF-stream/stream-interval-boundary.bin").read_bytes()
    header_end = item_end(stream)
    # An opaque item reaches two full spans. The small ordinary frame following it
    # makes both spans due even if its own identity is damaged.
    prefix = stream[:header_end] + cbor2.dumps(bytes(2 * SPAN_LENGTH))
    ordinary = cbor2.loads(stream[header_end : item_end(stream, header_end)])
    # An ill-typed identity field and missing stored identifier leave the frame
    # without an effective identifier. P1 still calls it ordinary for placement.
    ordinary[4] = ordinary[9] = None
    data = prefix + cbor2.dumps(ordinary)
    capacity = ContentCapacity(access=Access.FORWARD)
    both = ReadDeclaration(profiles=((3, 2),))
    for at, declaration, findings in (
        (len(prefix), both, []),
        (len(data), ReadDeclaration(profiles=((3, 1),)), []),
        (len(data), both, [[46, [1], [2, [4, 3, [2, 2]]], [2, 1], [1], [1], [2, 2]]]),
    ):
        got = stream_point(
            data, at, end=False, capacity=capacity, declaration=declaration
        )
        assert isinstance(got, StreamPoint)
        segment_findings = got.read_result[6][1][0][-1]
        assert [
            row
            for row in segment_findings
            if row[0]
            in (
                FINDING_CODES["profile_violation"],
                FINDING_CODES["profile_not_checked"],
            )
        ] == findings
