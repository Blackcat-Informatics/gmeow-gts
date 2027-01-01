# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""The items of registry version 3 with their own claims (P1 2.6a, P5 4.7, P11 1.1)."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import cbor2
import pytest

from gts.v2._certification_wire import HEADER
from gts.v2.access import Access
from gts.v2.content import ContentCapacity, ContentRead, read_content
from gts.v2.frame import _identifier, _payload_digest, encode_plain_frame
from gts.v2.header import decode_header
from gts.v2.range import RangeAccumulator
from gts.v2.read_result import ReadDeclaration, read_result
from gts.v2.segment_result import frame_results
from gts.v2.stream import StreamPoint, item_boundaries, stream_point

_VECTORS = Path(__file__).parents[2] / "vectors/v2"
_ACCESS = pytest.mark.parametrize("access", [Access.WHOLE, Access.FORWARD])


def _read(data: bytes, access: Access) -> ContentRead:
    return read_content(data, ContentCapacity(access=access), registry_version=3)


@_ACCESS
@pytest.mark.parametrize("label", ["all-families", "signed-omissions", "admission"])
def test_a_source_index_is_admitted_and_compared(label: str, access: Access) -> None:
    vector = json.loads((_VECTORS / "P5/source-index.json").read_text())
    case = next(c for c in vector["cases"] if c["label"] == label)
    read = _read((_VECTORS / "P5" / case["input_file"]).read_bytes(), access)
    expected = case["result"]
    states = {frame.fold for frame in frame_results(read, 0) if frame.frame_type == 26}
    assert "folded" not in states and "not_content" in states
    verified = [i.position for i in read.source_indexes if i.status == "verified"]
    assert verified == expected["verified_items"]
    found = [
        [f.position, f.code, f.reason]
        for f in read.findings
        if f.code in ("malformed_value", "index_claim_failed")
    ]
    assert found == expected.get("findings_by_item", [])


@_ACCESS
def test_a_source_index_after_a_sealed_frame_is_unverified(access: Access) -> None:
    read = _read((_VECTORS / "P5/source-index.sealed.bin").read_bytes(), access)
    assert [(i.position, i.status) for i in read.source_indexes] == [(13, "unverified")]
    assert "source_index" not in [finding.reason for finding in read.findings]


@_ACCESS
@pytest.mark.parametrize(
    ("name", "before", "reason", "contradicted"),
    [
        ("source-index.omitted.bin", 1, "source_index", False),
        ("source-index.omitted.bin", 8, "source_index", True),
        ("string-index.bad.bin", 1, "string_index", False),
        ("string-index.bad.bin", 5, "string_index", True),
        ("segment-summary.false-range.bin", 3, "summary_range", False),
    ],
)
def test_a_lost_item_leaves_the_claims_about_later_frames_unverified(
    name: str, before: int, reason: str, contradicted: bool, access: Access
) -> None:
    """A claim about the frames before the item is compared (P5-23c, f, h)."""

    def claims(data: bytes) -> list[str | None]:
        found = _read(data, access).findings
        return [f.reason for f in found if f.code == "index_claim_failed"]

    data = (_VECTORS / "P5" / name).read_bytes()
    assert reason in claims(data)
    at = _read(data, access).wire.segments[0].items[before].offset
    assert (reason in claims(data[:at] + b"\x82\x09\x09" + data[at:])) == contradicted


@_ACCESS
def test_a_snapshot_locator_is_judged_against_its_close(access: Access) -> None:
    folder = _VECTORS / "P10/snapshot-publication"
    vector = json.loads((folder / "locator.json").read_text())
    prefix = (folder / vector["input_file"]).read_bytes()[: vector["prefix_length"]]
    for case in vector["cases"]:
        record = read_result(
            prefix + bytes.fromhex(case["suffix_hex"]),
            ContentCapacity(
                access=access, decoded_bytes_per_frame=case["decoded_bytes_per_frame"]
            ),
            ReadDeclaration(registry_version=3),
        )
        assert isinstance(record, list)
        segment = record[6][1][vector["segment_ordinal"]]
        root = segment[16][0]
        found = {
            "closing_item_findings": [f for f in segment[17] if f[3] != [1]],
            "root_capacity_findings": [f for f in root[10] if f[0] == 20],
            "file_framing_findings": record[6][2],
        }
        for name, findings in found.items():
            encoded = [cbor2.dumps(finding).hex() for finding in findings]
            assert encoded == case[name], (case["label"], name)


def _certified(
    edit: Callable[[list, list], None],
    *,
    trailing: bytes = b"",
    count: int = 1,
    after: Callable[[bytes], bytes] = lambda head: b"",
) -> bytes:
    """The archival carrier with its statement and evidence fields edited."""
    source = (_VECTORS / "P11/archival-1.gts").read_bytes()
    at = source.index(HEADER, 1)
    evidence = cbor2.loads(cbor2.loads(source[at + len(HEADER) :])[8])
    statement = cbor2.loads(evidence[0])
    edit(statement, evidence)
    evidence[0] = cbor2.dumps(statement) + trailing
    payload = cbor2.dumps(evidence)
    opener = decode_header(HEADER, reader_version=3).identifier
    assert opener is not None
    fields = b"".join(
        cbor2.dumps(field)
        for field in (20, False, False, [], len(payload), _payload_digest(payload))
    )
    identifier = _identifier(opener, fields)
    frame = b"\x8b\x02" + fields + b"\x81\x01" + cbor2.dumps(payload)
    frame += cbor2.dumps(identifier) + b"\x80"
    covered = RangeAccumulator(opener)
    covered.append(identifier)
    commit = encode_plain_frame(identifier, 14, [count, covered.root().digest], b"")
    head = cbor2.loads(commit)[9]
    return source[:at] + HEADER + frame + commit + after(head)


def _set(row: int, value: object) -> Callable[[list, list], None]:
    return lambda statement, evidence: statement.__setitem__(row, value)


# An edit of the archival carrier, then the reason of its finding.
_CARRIERS: dict[str, tuple[Callable[[], bytes], str | None]] = {
    "valid": (lambda: _certified(lambda s, e: None), None),
    "domain": (lambda: _certified(_set(0, "gts2 other")), "forbidden_combination"),
    "revision": (lambda: _certified(_set(1, 0)), "out_of_range"),
    "policy": (lambda: _certified(_set(2, 3)), "unregistered_value"),
    "width": (lambda: _certified(_set(3, bytes(31))), "wrong_length"),
    "prefix": (lambda: _certified(_set(7, 1)), "inconsistent_counts"),
    "role order": (
        lambda: _certified(lambda s, e: s[9].reverse()),
        "unordered_or_repeated",
    ),
    "count": (lambda: _certified(lambda s, e: e[1].pop()), "inconsistent_counts"),
    "timestamp": (
        lambda: _certified(lambda s, e: e.__setitem__(2, [1])),
        "forbidden_combination",
    ),
    "crls": (
        lambda: _certified(lambda s, e: e.__setitem__(3, [b"\0"] * 17)),
        "out_of_range",
    ),
    "trailing": (
        lambda: _certified(lambda s, e: None, trailing=b"\0"),
        "wrong_length",
    ),
    "count at commit": (
        lambda: _certified(lambda s, e: None, count=0),
        "forbidden_combination",
    ),
    "placement": (
        lambda: _certified(
            lambda s, e: None,
            after=lambda head: encode_plain_frame(head, 5, [1], b"\x81\x81\x00"),
        ),
        "forbidden_combination",
    ),
}


@_ACCESS
@pytest.mark.parametrize("name", _CARRIERS)
def test_a_certification_carrier_is_judged_without_its_evidence(
    name: str, access: Access
) -> None:
    build, reason = _CARRIERS[name]
    read = _read(build(), access)
    found = [
        f.reason
        for f in read.findings
        if f.code == "malformed_value" and f.segment == 1 and f.position == 1
    ]
    assert found == ([] if reason is None else [reason])


def test_an_open_stream_waits_for_the_commit_of_a_carrier() -> None:
    """Placement is judged at the declared end or at a contrary item (P11 1.1)."""
    data = _certified(lambda s, e: None)
    capacity = ContentCapacity(access=Access.FORWARD)
    before = item_boundaries(data, capacity, registry_version=3)[-2]
    for end, codes in ((False, []), (True, [7])):
        point = stream_point(
            data,
            before,
            end=end,
            capacity=capacity,
            declaration=ReadDeclaration(registry_version=3),
        )
        assert isinstance(point, StreamPoint)
        record = point.read_result
        assert isinstance(record, list)
        frame = record[6][1][1][16][0]
        assert [f[0] for f in frame[10] if f[0] == 7] == codes, end


def _framed(kind: int, content: list, payload: bytes) -> tuple[bytes, bytes]:
    """A segment of registry version 3 with one plain noncritical frame."""
    opener = decode_header(HEADER, reader_version=3).identifier
    assert opener is not None
    fields = b"".join(
        cbor2.dumps(field)
        for field in (
            kind,
            False,
            False,
            content,
            len(payload),
            _payload_digest(payload),
        )
    )
    identifier = _identifier(opener, fields)
    frame = b"\x8b\x02" + fields + b"\x81\x01" + cbor2.dumps(payload)
    return HEADER + frame + cbor2.dumps(identifier) + b"\x80", identifier


@_ACCESS
@pytest.mark.parametrize("kind", [21, 26])
def test_a_deep_index_payload_keeps_its_shallow_finding(
    kind: int, access: Access
) -> None:
    """The typed grammar fails before the refused item (P1 6.3a)."""
    content = [0, bytes(32)] if kind == 21 else [1, 1, 1, 0, 1]
    data, _ = _framed(kind, content, b"\x81" * 1025 + b"\x80")
    (reason,) = _read(data, access).opaque_reasons.values()
    assert reason == "malformed"


def test_a_commit_after_a_snapshot_frame_names_a_state() -> None:
    """Every frame before it is `folded` or `not_content` (P3 7.2, clause 3)."""
    data, snapshot = _framed(19, [], cbor2.dumps([1, []]))
    opener = decode_header(HEADER, reader_version=3).identifier
    assert opener is not None
    covered = RangeAccumulator(opener)
    covered.append(snapshot)
    terms = encode_plain_frame(
        snapshot, 1, [0, [[1, 1]], 2, 1], cbor2.dumps([[[1, [0], [3], b"a:b"]], []])
    )
    covered.append(cbor2.loads(terms)[9])
    commit = encode_plain_frame(
        cbor2.loads(terms)[9], 14, [2, covered.root().digest], b""
    )
    named = cbor2.loads(commit)[9]
    binding = encode_plain_frame(named, 6, [1], cbor2.dumps([[[1, 0], [3, named]]]))
    read = _read(data + terms + commit + binding, Access.WHOLE)
    assert [state.identifier for state in read.states] == [named]
