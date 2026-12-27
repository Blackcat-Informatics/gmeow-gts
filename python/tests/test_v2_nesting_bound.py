# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""The nesting bound of P1 6.3a: the corpus cases, the walk and the writer."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import cbor2
import pytest

from gts.v2 import ItemFramingError, item_end
from gts.v2.budget import UINT_MAX
from gts.v2.content import ContentCapacity, read_content
from gts.v2.framing import NESTING_LIMIT, depth_refusal
from gts.v2.read_encoding import encode_file
from gts.v2.reader import read_wire
from gts.v2.typed_file import file_result

_SCRIPT = (
    Path(__file__).resolve().parents[1] / "scripts" / "gen_nesting_bound_vectors.py"
)
sys.path.insert(0, str(_SCRIPT.parent))  # the script imports its sibling helper
_spec = importlib.util.spec_from_file_location("gen_nesting_bound_vectors", _SCRIPT)
assert _spec is not None and _spec.loader is not None
gen = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gen)

_ENTRIES = (
    "nesting-wire",
    "nesting-payload",
    "nesting-precedence-shallow-unsupported-version-depth-refusal",
)
_CASES = [
    (f"{entry}:{case['label']}", entry, case)
    for entry in _ENTRIES
    for case in json.loads((gen.P1 / f"{entry}.json").read_text(encoding="utf-8"))[
        "cases"
    ]
]
_FILE_END = {
    1: "at_authenticated_commit",
    2: "at_valid_commit",
    3: "after_commit",
    4: "no_commit",
    5: "torn",
    6: "undelimitable",
    7: "not_read",
}
_FINDING = {
    7: "malformed_value",
    8: "undelimitable_input",
    9: "torn_tail",
    20: "exceeds_capacity",
    22: "forward_reference",
}
_REASON = {
    5: "wrong_length",
    7: "unregistered_value",
    10: "forbidden_combination",
    100: "nesting_depth",
}


def _finding(record: list) -> list:
    code, reason, _subject, position, offset, length, count = record
    fields = {}
    for name, option in (
        ("position", position),
        ("offset", offset),
        ("length", length),
        ("count", count),
    ):
        if option[0] == 2:
            fields[name] = option[1]
    return [_FINDING[code], _REASON.get(reason[1]) if reason[0] == 2 else None, fields]


def _recorded(case: dict) -> list:
    return cbor2.loads(bytes.fromhex(case["read_result"]))


@pytest.mark.parametrize(
    "entry, case", [(e, c) for _, e, c in _CASES], ids=[i for i, _, _ in _CASES]
)
def test_a_case_is_rebuilt_and_states_its_plain_result(entry: str, case: dict) -> None:
    raw = (gen.P1 / case["input_file"]).read_bytes()
    version = case["read"]["registry_version"]
    assert gen._wrapper_hex(raw, version) == case["read_result"]
    file = _recorded(case)[-1]
    segments, findings, _digest, _visible, end, _left_out = file[1:]
    expected = case["result"]
    if "end" in expected:
        assert _FILE_END[end] == expected["end"]
    if "file" in expected:
        got = [_finding(f) for f in findings]
        # An expected finding of the file names its fields; the counts it omits are not
        # asserted.
        assert got == expected["file"]
    if "frame" in expected:
        frame = segments[0][-2][0]
        findings_of_frame = [_finding(f) for f in frame[-1]]
        wanted = expected["frame"].get("finding")
        if wanted is not None:
            code, reason, fields = findings_of_frame[0]
            assert [code, reason] == wanted[:2]
            assert fields["count"] == wanted[2]["count"] == NESTING_LIMIT + 1
            assert fields["position"] == wanted[2]["position"]
            # The offset and length are those of the frame on the wire.
            item_offset = len(gen._HEADER)
            assert fields["offset"] == item_offset
            assert item_offset + fields["length"] + len(gen._COMMIT) == len(raw)
        if expected.get("no_depth_finding"):
            assert not any(
                reason == "nesting_depth" for _, reason, _ in findings_of_frame
            )


@pytest.mark.parametrize("kind", [gen._ARRAY, gen._TAG, gen._MAP])
def test_the_greatest_accepted_depth_is_1024_and_the_first_refused_is_1025(
    kind: bytes,
) -> None:
    accepted, _ = gen.chain([kind] * (NESTING_LIMIT - 1))
    refused, offset = gen.chain([kind] * NESTING_LIMIT)
    assert item_end(accepted, 0, NESTING_LIMIT) == len(accepted)
    with pytest.raises(ItemFramingError) as error:
        item_end(refused, 0, NESTING_LIMIT)
    assert (error.value.reason, error.value.examined_end) == ("nesting_depth", offset)
    # The fragment that ends before the refused byte is torn, and the one that holds it
    # is refused.
    with pytest.raises(ItemFramingError) as torn:
        item_end(refused[:offset], 0, NESTING_LIMIT)
    assert torn.value.reason == "torn_tail"
    assert depth_refusal(refused[: offset + 1]) == offset


def test_a_refusal_is_the_same_for_every_tail_after_it() -> None:
    h = len(gen._HEADER)
    prefix = gen._HEADER + gen._ARRAY * NESTING_LIMIT + b"\x00"
    results = {
        read_wire(
            prefix + tail,
            items_per_read=10,
            stored_bytes_per_frame=1 << 20,
            decoded_bytes_per_frame=1 << 20,
            decoded_bytes_per_read=1 << 30,
            registry_version=3,
        ).depth_refusal
        for tail in (b"", b"\xff" * 9, b"\x1c", gen._COMMIT)
    }
    assert results == {h + NESTING_LIMIT}


def test_a_reader_of_registry_version_2_reads_the_refused_input() -> None:
    raw = gen._HEADER + gen._ARRAY * NESTING_LIMIT + b"\x00" + gen._COMMIT
    capacity = ContentCapacity(
        1 << 20,
        1 << 20,
        1 << 30,
        100,
        1 << 30,
        1 << 30,
        1 << 20,
        1 << 30,
        UINT_MAX,
        UINT_MAX,
    )
    read = read_content(raw, capacity, registry_version=2)
    assert read.wire.depth_refusal is None
    assert encode_file(file_result(read, raw, capacity))[2] == []


def test_every_depth_refusal_of_a_million_deep_input_is_typed_and_raises_nothing() -> (
    None
):
    raw = gen._HEADER + gen._ARRAY * 1_000_000 + b"\x00"
    capacity = ContentCapacity(
        1 << 20,
        1 << 20,
        1 << 30,
        100,
        1 << 30,
        1 << 30,
        1 << 20,
        1 << 30,
        UINT_MAX,
        UINT_MAX,
    )
    read = read_content(raw, capacity, registry_version=3)
    assert read.wire.depth_refusal == len(gen._HEADER) + NESTING_LIMIT


def test_a_writer_refuses_an_item_deeper_than_the_bound_and_writes_deepest() -> None:
    from gts.v2.writer import SegmentWriter

    # A binding payload holds its deepest item at depth 1024 with 510 nested triple
    # leaves,
    # and at depth 1025 with a blank leaf at the same nesting (see the generator).
    writer = SegmentWriter()
    writer.append(6, [1], gen._bindings(gen._leaf(510, blank=False)))
    with pytest.raises(ValueError, match="nests deeper"):
        writer.append(6, [1], gen._bindings(gen._leaf(510, blank=True)))


def test_a_binding_nested_a_hundred_thousand_deep_refuses_its_frame_at_version_3() -> (
    None
):
    document = json.loads(
        (gen.P3 / "bindings-leaf-deep.json").read_text(encoding="utf-8")
    )
    case = next(c for c in document["cases"] if c["label"] == "bounded")
    assert case["read_result"] == gen.p3_case()["read_result"]
    frame = _recorded(case)[-1][1][1][-2][1]
    code, reason, fields = _finding(frame[-1][0])
    assert (code, reason) == ("exceeds_capacity", "nesting_depth")
    assert fields["count"] == NESTING_LIMIT + 1
    # The refused frame is opaque and the read goes on to its commit.
    assert _recorded(case)[-1][-2] == 2


_PRECEDENCE = [
    (name, case)
    for name in (
        "nesting-precedence-shallow-typed-failure",
        "nesting-precedence-shallow-suppression-typed-failure",
        "nesting-precedence-shallow-rows-typed-failure",
        "nesting-precedence-shallow-terms-typed-failure",
        "nesting-precedence-shallow-index-typed-failure",
        "nesting-precedence-shallow-unregistered-typed-failure",
        "nesting-precedence-shallow-v2-later-frame-type-typed-failure",
        "nesting-precedence-shallow-v2-graph-tag-typed-failure",
        "nesting-precedence-shallow-v3-graph-tag-typed-failure",
        "nesting-precedence-shallow-v2-term-kind-typed-failure",
        "nesting-precedence-shallow-v2-frame-type-typed-failure",
        "nesting-precedence-shallow-v2-content-order-typed-failure",
    )
    for case in json.loads((gen.P1 / f"{name}.json").read_text(encoding="utf-8"))[
        "cases"
    ]
]


@pytest.mark.parametrize(
    "name,case",
    _PRECEDENCE,
    ids=[f"{name}/{case['label']}" for name, case in _PRECEDENCE],
)
def test_a_shallow_typed_failure_before_the_refusal_point_is_not_a_depth_refusal(
    name: str,
    case: dict,
) -> None:
    raw = (gen.P1 / case["input_file"]).read_bytes()
    version = case["read"]["registry_version"]
    assert gen._wrapper_hex(raw, version) == case["read_result"]
    frame = _recorded(case)[-1][1][0][-2][0]
    findings = [_finding(f) for f in frame[-1]]
    expected = case["result"]["frame"]["finding"][1]
    assert [f[:2] for f in findings] == [["malformed_value", expected]]
    assert findings[0][2]["position"] == 1
