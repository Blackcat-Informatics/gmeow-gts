# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Generic P12 frame checks for current and older readers."""

import cbor2
import pytest

from gts.v2.access import Access
from gts.v2.content import ContentCapacity, read_content
from gts.v2.file_result import OpaqueFold, fold_state
from gts.v2.header import Header
from gts.v2.read_result import ReadDeclaration
from gts.v2.stream import stream_point
from gts.v2.writer import SegmentWriter

_PIN = [[1, bytes(32)], 1]
_PAGE = [1, bytes(32), _PIN, 0, 0, 9]
_DESCRIPTOR = [
    "op",
    ["code", _PIN],
    "entry",
    "unknown",
    2,
    ["def", _PIN],
    _PIN,
    _PIN,
    [],
    [],
    ["custom"],
    [],
    [],
    [],
    [0] * 5,
]


def test_inert_frames():
    writer = SegmentWriter(Header(registry_version=3), compress=True)
    head = writer.head
    writer.append(23, _PAGE, bytes(9))
    assert writer.head == head
    writer.append(24, [1], cbor2.dumps(_DESCRIPTOR))
    writer.commit()
    data = writer.to_bytes()
    result = read_content(data, registry_version=3)
    assert not result.findings
    page, operation, _ = result.wire.segments[0].frames
    assert page.transparent and not operation.transparent
    for frame in (page, operation):
        assert fold_state(result, 0, frame) == "not_content"
    earlier = read_content(data, registry_version=2)
    for frame in earlier.wire.segments[0].frames[:2]:
        assert fold_state(earlier, 0, frame) == OpaqueFold("unknown_frame_type")
    point = stream_point(
        data,
        len(data),
        end=True,
        capacity=ContentCapacity(access=Access.FORWARD),
        declaration=ReadDeclaration(registry_version=3),
    )
    assert [(row[0], row[2]) for row in point.listing if row[2] in (1, 2)] == [(8, 2)]


@pytest.mark.parametrize(
    "content,payload,reason",
    [
        (_PAGE, bytes(10), "inconsistent_counts"),
        ([1, *_PAGE[1:3], 2, 0, 9], bytes(9), "out_of_range"),
        ([2], b"", "out_of_range"),
        ([1], cbor2.dumps(_DESCRIPTOR + [1]), "wrong_length"),
        (
            [1],
            cbor2.dumps(_DESCRIPTOR[:10] + [["zz", "a"]] + _DESCRIPTOR[11:]),
            "unordered_or_repeated",
        ),
        (
            [1],
            cbor2.dumps(_DESCRIPTOR[:11] + [[[1, 4, 2], [1, 5, 1]]] + _DESCRIPTOR[12:]),
            "unordered_or_repeated",
        ),
        (
            [1],
            cbor2.dumps(
                _DESCRIPTOR[:8] + [[["x", "enum", "one", 1]]] + _DESCRIPTOR[9:]
            ),
            "forbidden_combination",
        ),
    ],
)
def test_r11_rejection(content, payload, reason):
    writer = SegmentWriter(Header(registry_version=3))
    writer.append(23 if len(content) == 6 else 24, content, payload)
    writer.commit()
    result = read_content(writer.to_bytes(), registry_version=3)
    assert [(f.code, f.reason) for f in result.findings] == [
        ("malformed_value", reason)
    ]


@pytest.mark.parametrize("source", ["clear-0", "clear-1", "private-0", "private-1"])
@pytest.mark.parametrize("access", [Access.WHOLE, Access.FORWARD])
def test_revision_two_pages(pytestconfig, source, access):
    data = (
        pytestconfig.rootpath.parent / "vectors/v2/P12" / f"{source}.gts"
    ).read_bytes()
    result = read_content(data, ContentCapacity(access=access), registry_version=3)
    assert not result.findings
    *pages, commit = result.wire.segments[1].frames
    assert len(pages) == 6
    assert commit.frame_type == 14 and result.last_commits[1] == commit.position
    for page in pages:
        assert page.transparent and page.frame_type == 23
        assert fold_state(result, 1, page) == "not_content"
