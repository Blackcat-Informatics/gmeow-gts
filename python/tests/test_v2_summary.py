# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""P5 summary grammar, R19 comparisons and P7 sparse selection."""

import json
from pathlib import Path

import cbor2
import pytest

from gts.v2.access import Access
from gts.v2.budget import WorkBudget
from gts.v2.content import ContentCapacity, ContentRead, read_content
from gts.v2.file_result import OpaqueFold, fold_state
from gts.v2.findings import finding_record
from gts.v2.header import Header
from gts.v2.read_result import ReadDeclaration
from gts.v2.rows import QuadRow
from gts.v2.sealed import SealingInput, SegmentKey
from gts.v2.signatures import HeldKey
from gts.v2.sparse import select_summary
from gts.v2.stream import stream_point
from gts.v2.writer import SegmentWriter

_FOLDER = Path(__file__).resolve().parents[2] / "vectors" / "v2" / "P5"
_CASES = json.loads((_FOLDER / "segment-summary.json").read_text())["cases"]
_FULL = [False, 0, 0, 0, [1], [1]]


def _inputs(case):
    keys = case["read"]
    return dict(
        registry_version=keys["registry_version"],
        trusted_keys=tuple(bytes.fromhex(key) for key in keys.get("trusted_keys", ())),
        held_keys=tuple(
            HeldKey(bytes.fromhex(key), alg, bytes.fromhex(value))
            for key, alg, value in keys.get("held_keys", ())
        ),
    )


@pytest.mark.parametrize("case", _CASES, ids=lambda case: case["label"])
def test_summary_corpus(case):
    data = (_FOLDER / case["input_file"]).read_bytes()
    inputs = _inputs(case)
    expected = case["result"]
    for limits in case.get("capacities_read", [case["capacity"]]):
        capacity = ContentCapacity(
            **(limits | {"access": Access[limits["access"].upper()]})
        )
        result = read_content(data, capacity, **inputs)
        assert isinstance(result, ContentRead)
        if query := case.get("selection"):
            plan = select_summary(
                data,
                result,
                0,
                3,
                query["kind"],
                query["test"],
                capacity=capacity,
                **inputs,
            )
            for option in plan[4:]:
                if option[0] == 2:
                    option[1] = option[1].hex()
            assert plan == expected["plan"]
            continue
        frame = result.wire.segments[0].frames[2]
        if "fold" in expected:
            fold = fold_state(result, 0, frame)
            assert (
                ["opaque", fold.reason] if isinstance(fold, OpaqueFold) else fold
            ) == expected["fold"]
        if "quad_ids" in expected:
            assert result.fold.lines.lines == frozenset(
                QuadRow(*ids) for ids in expected["quad_ids"]
            )
        if "range" in expected:
            (summary,) = result.summaries
            assert summary.range_status == expected["range"]
            assert summary.membership_status == expected["membership"]
        findings = [f for f in result.findings if f.position == 3]
        if "finding" in expected:
            code, reason, *subject = expected["finding"]
            assert [(f.code, f.reason) for f in findings] == [(code, reason)]
            record = finding_record(findings[0], result)
            if subject:
                assert list(record.subject) == subject[0]
            if code == "index_claim_failed":
                assert (
                    record.reason
                    == {"summary_range": 101, "summary_membership": 102}[reason]
                )
        else:
            assert not findings
        if capacity.access is Access.FORWARD:
            point = stream_point(
                data,
                len(data),
                end=True,
                capacity=capacity,
                declaration=ReadDeclaration(**inputs),
            )
            assert [row[0] for row in point.listing if row[2] == 3] == [8]


def test_exclusion_requires_current_evidence_and_a_well_formed_test():
    case = next(c for c in _CASES if c["label"] == "attested")
    data = (_FOLDER / case["input_file"]).read_bytes()
    inputs = _inputs(case)
    read = read_content(data, **inputs)
    query = case["selection"]["test"]
    assert select_summary(data + b" ", read, 0, 3, 1, query, **inputs) == _FULL
    for name in ("trusted_keys", "held_keys"):
        changed = inputs | {name: inputs[name] * 2}
        assert select_summary(data, read, 0, 3, 1, query, **changed) == _FULL
    sealing = SealingInput(segment_keys=(SegmentKey(bytes(32), bytes(32)),))
    assert (
        select_summary(data, read, 0, 3, 1, query, sealing_input=sealing, **inputs)
        == _FULL
    )
    limits = (1000000, 1000000)
    limited = read_content(data, budget=WorkBudget(*limits), **inputs)
    assert select_summary(data, limited, 0, 3, 1, query, **inputs) == _FULL
    assert select_summary(data, limited, 0, 3, 1, query, credits=limits, **inputs)[0]
    with pytest.raises(TypeError, match="immutable bytes"):
        read_content(bytearray(data), **inputs)
    assert select_summary(data, read, 0, 3, 1, query) == _FULL
    assert (
        select_summary(
            data,
            read,
            0,
            3,
            1,
            query,
            capacity=ContentCapacity(access=Access.FORWARD),
            **inputs,
        )
        == _FULL
    )
    for kind, test in [(1, ["urn:p", [2, 9], [2, 8]]), (2, [0, 1, b"label"]), (2, [3])]:
        assert select_summary(data, read, 0, 3, kind, test, **inputs) == _FULL


def test_only_successful_admission_advances_the_interval():
    writer = SegmentWriter(Header(registry_version=3))
    writer.commit()
    entry = [2, 1, [8, 1, bytes(8), bytes(1)]]
    writer.append(22, [0, 1], cbor2.dumps([entry, entry]))
    writer.append(22, [0, 1], cbor2.dumps([entry]))
    writer.append(22, [0, 1], cbor2.dumps([entry]))
    result = read_content(writer.to_bytes(), registry_version=3)
    assert [s.position for s in result.summaries] == [3]
    assert [
        (f.position, f.reason) for f in result.findings if f.code == "malformed_value"
    ] == [(2, "unordered_or_repeated"), (4, "unordered_or_repeated")]
