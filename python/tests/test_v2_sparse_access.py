# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""The access `sparse` of a GTS v2 file: recorded P7 3.9 cases.

Each recorded case gives a file, a query, a capacity, the ranges the procedure reads in
order, the total charged and the answer. The reader must read exactly those ranges,
charge exactly that total and return exactly that answer record.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import cbor2
import pytest
import zstandard

from gts.v2.access import Access
from gts.v2.content import ContentCapacity, read_content
from gts.v2.index_claims import IndexStatistics
from gts.v2.rows import QuadRow, encode_rows
from gts.v2.sparse import Query, encode_answer, read_by_range
from gts.v2.writer import SegmentWriter

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from _historical import REGISTRY_1, HistoricalSegmentWriter  # noqa: E402

P7 = Path(__file__).resolve().parents[2] / "vectors" / "v2" / "P7"


def _cases() -> list[object]:
    params = []
    for path in sorted(P7.glob("idx-*.json")):
        for case in json.loads(path.read_text())["cases"]:
            if "answer" in case:
                label = f"{path.stem}:{case['label']}"
                params.append(pytest.param(path, case, id=label))
    return params


def _input(path: Path, case: dict) -> bytes:
    plain = path.parent / case["input_file"]
    if plain.exists():
        return plain.read_bytes()
    with (path.parent / (case["input_file"] + ".zst")).open("rb") as stream:
        return zstandard.ZstdDecompressor().stream_reader(stream).read(-1)


def _query(case: dict) -> Query:
    query = case["query"]
    target = query["target"]
    if target[0] == "graph":
        named = ("graph", target[1])
    else:
        named = ("unit", bytes.fromhex(target[1]))
    return Query(query["segment_end"], named, query["suppression"])


@pytest.mark.parametrize(("path", "case"), _cases())
def test_sparse_read_matches_recorded_case(path: Path, case: dict) -> None:
    fields = dict(case["capacity"])
    fields["access"] = Access.SPARSE
    capacity = ContentCapacity(**fields)
    registry = case["read"]["registry_version"]
    failure = case["read"].get("read_failure")
    failure_range = None if failure is None else (failure["offset"], failure["length"])
    answer, holder = read_by_range(
        _input(path, case),
        _query(case),
        capacity,
        registry_version=registry,
        read_failure=failure_range,
    )
    assert holder.ranges == [tuple(read) for read in case["ranges"]]
    assert holder.charged == case["charged"]
    record = encode_answer(answer, _query(case), capacity, registry)
    assert cbor2.dumps(record) == bytes.fromhex(case["answer"])


@pytest.mark.parametrize(
    "target", ["default", "named", "absent", "unit", "unit-absent"]
)
def test_structural_index_answers_as_its_index_under_sparse(target: str) -> None:
    # P5-18c and P7 3.9: a sparse read of a segment closed by a structural index gives
    # the answer of the same segment closed by an index. The answer echoes the query,
    # whose segment end is the length of each file, so that field is not compared.
    cases = {
        case["label"]: case
        for case in json.loads((P7 / "idx-structural-index.json").read_text())["cases"]
        if "answer" in case
    }
    index = cbor2.loads(bytes.fromhex(cases[f"index-{target}"]["answer"]))
    structural = cbor2.loads(bytes.fromhex(cases[f"structural-{target}"]["answer"]))
    index[2][0] = structural[2][0] = None
    assert structural == index


@pytest.mark.parametrize(("kind", "reason"), [(26, "placement"), (27, "frame_type")])
def test_sparse_frame_type_precedes_placement(kind: int, reason: str) -> None:
    path = P7 / "idx-frame-type.json"
    case = next(
        row
        for row in json.loads(path.read_bytes())["cases"]
        if row["label"] == "covered-frame"
    )
    raw = bytearray(_input(path, case))
    # Replace the unassigned type in the covered frame without shifting the index.
    assert raw[116:118] == cbor2.dumps(200)
    raw[116:118] = cbor2.dumps(kind)
    capacity = ContentCapacity(**(case["capacity"] | {"access": Access.SPARSE}))
    answer, _ = read_by_range(bytes(raw), _query(case), capacity, registry_version=3)
    assert answer.reason == reason


@pytest.mark.parametrize("version", [1, 3])
def test_an_unregistered_suppression_code_fails_the_payload_check(version: int) -> None:
    """A frame that a full read leaves opaque is not verified (P7 3.9, check 4)."""
    writer = (
        SegmentWriter(collect_index=True)
        if version == 3
        else HistoricalSegmentWriter(REGISTRY_1, collect_index=True)
    )
    iri = cbor2.dumps([[[1, [0], [3], b"a:b"]], []])
    writer.append(1, [0, [[1, 1]], 2, 1], iri)
    writer.append(*encode_rows([QuadRow(0, 0, 0)]))
    writer.append(7, [1], cbor2.dumps([[9, 0]]))
    writer.commit()
    writer.append_index(IndexStatistics(1, 1, 1), content_digest=None)
    data = writer.to_bytes(offsets=True, locator=True)

    full = read_content(data, ContentCapacity(), registry_version=3)
    found = [(note.code, note.reason) for note in full.findings if note.position == 3]
    assert found == [("malformed_value", "unregistered_value")]
    assert full.opaque_reasons[0, 3] == "malformed"
    capacity = ContentCapacity(access=Access.SPARSE)
    for suppression, reason in ((False, None), (True, "payload")):
        query = Query(len(data), ("graph", None), suppression)
        answer, _ = read_by_range(data, query, capacity, registry_version=3)
        assert answer.reason == reason
