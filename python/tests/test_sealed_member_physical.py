# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Read the physical sealed segments of GIP-sealed-member-partial-reads.md.

Each segment is read whole and forward, the forward read in pieces cut at item
boundaries, inside each sealed frame and at a fixed stride. The frames are classified
by the repository wire reader before the transitions of `P8-62` apply.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

import cbor2
import pytest

from _sealed_segment import read
from gts.v2._zstd import reference_encoder_available
from gts.v2.reader import read_wire
from test_sealed_member_partial_reads import BY_NAME as TRACES
from test_sealed_member_partial_reads import judge

ROOT = Path(__file__).resolve().parents[2]
FOLDER = ROOT / "vectors/v2/proposals/sealed-member-partial-reads"
DOC = json.loads((FOLDER / "physical/cases.json").read_bytes())
KEYS = {
    bytes.fromhex(k["key_id"]): bytes.fromhex(k["segment_key"])
    for k in DOC["sealing_input"]["segment_keys"]
}
sys.path.insert(0, str(ROOT / "python/scripts"))
import gen_sealed_member_vectors as generator  # noqa: E402


def segment_bytes(case: dict[str, Any]) -> bytes:
    spec = case["input"]
    if "file" in spec:
        data = (FOLDER / "physical" / spec["file"]).read_bytes()
    else:
        data, _, _ = generator.build(case["name"])
    assert len(data) == spec["length"]
    if "file" in spec or reference_encoder_available():
        assert hashlib.sha256(data).hexdigest() == spec["sha256"]
    return data


def schedules(case: dict[str, Any], data: bytes) -> dict[str, list[int]]:
    """Cuts at every item boundary, inside every item, and a stride on small inputs."""
    ends = [end for _start, end in case["items"]]
    inside = []
    for start, end in case["items"][1:]:  # the header is not a frame
        inside += [start + 1, (start + end) // 2, end - 1]
    found = {"items": ends[:-1], "inside": sorted({*inside, *ends[:-1]})}
    if len(data) < 4096:
        found["stride"] = list(range(1, len(data), 7))
    return found


CASES = DOC["cases"]
TRACED = [c for c in CASES if c["trace"] is not None]


def expectations(case: dict[str, Any]) -> list[dict[str, Any]]:
    """One expectation for each segment; a case of one segment states it flat."""
    expect = case["expect"]
    return expect["segments"] if "segments" in expect else [expect]


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["name"])
def test_whole_read_gives_the_expected_findings(case: dict[str, Any]) -> None:
    got = read(segment_bytes(case), DOC["capacity"], KEYS)
    expect = expectations(case)
    assert len(got) == len(expect)
    for segment, want in zip(got, expect, strict=True):
        assert segment.opening == want["opening"]
        assert segment.index == want["index"]
        assert segment.admitted == want["admitted"]
        assert segment.claims == want["claims"]


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["name"])
def test_forward_read_equals_the_whole_read_but_for_its_claims(
    case: dict[str, Any],
) -> None:
    """The forward read gives the layout findings and admissions only, never claims."""
    data = segment_bytes(case)
    expect = expectations(case)
    for name, cuts in schedules(case, data).items():
        got = read(data, DOC["capacity"], KEYS, cuts)
        assert len(got) == len(expect), name
        for segment, want in zip(got, expect, strict=True):
            assert segment.opening == want["opening"], name
            assert segment.index == want["index"], name
            assert segment.admitted == want["admitted"], name
            assert segment.claims == [], name


def logical(case: dict[str, Any]) -> list[dict[str, Any]]:
    return TRACES[case["trace"]]["frames"]


@pytest.mark.parametrize("case", TRACED, ids=lambda c: c["name"])
def test_the_logical_trace_gives_the_layout_outcome(case: dict[str, Any]) -> None:
    """The physical index findings and admissions are the trace's, by ordinal."""
    outcome = judge(logical(case))
    expect = expectations(case)
    # The trace reuses an ordinal for a transparent frame and has no keys frame at
    # ordinal 0 in its first position, so compare codes, reasons and admissions.
    assert [(f["code"], f["reason"]) for f in outcome["findings"]] == [
        (f["code"], f["reason"]) for seg in expect for f in seg["index"]
    ]
    assert len(outcome["admitted"]) == sum(len(seg["admitted"]) for seg in expect)


P8 = ROOT / "vectors/v2/P8"
EXISTING = [
    "p8-members",
    "p8-members-layout-empty",
    "p8-members-layout-misplaced",
    "p8-members-layout-missing-small",
    "p8-members-grammar",
    "p8-members-lookup",
    "p8-members-first-names-neighbour",
    "p8-members-first-below-boundary",
]
# The codes of the typed result: 7 malformed_value, 18 index_claim_failed.
REASONS = {6: "out_of_range", 8: "unordered_or_repeated", 95: "sealed_members"}


def recorded_index_findings(case: dict[str, Any]) -> list[tuple[int, str, int]]:
    """The findings of the layout and claim rules in a recorded `read_result`."""
    result = cbor2.loads(bytes.fromhex(case["read_result"]))
    found = []
    for frame in result[6][1][0][16]:
        for item in frame[10]:
            if item[0] in (7, 18) and item[1][1] in REASONS:
                found.append((item[3][1], REASONS[item[1][1]], item[0]))
    return sorted(found)


@pytest.mark.parametrize("name", EXISTING)
def test_recorded_member_index_findings_hold_under_the_adopted_rule(name: str) -> None:
    """The stored member-index vectors give their recorded layout and claim findings."""
    case = json.loads((P8 / f"{name}.json").read_bytes())["cases"][0]
    keys = {
        bytes.fromhex(k["key_id"]): bytes.fromhex(k["segment_key"])
        for k in case["read"]["sealing_input"]["segment_keys"]
    }
    (got,) = read((P8 / case["input_file"]).read_bytes(), case["capacity"], keys)
    layout = [
        (f["position"], f["reason"], 7)
        for f in got.index
        if f["reason"] in ("unordered_or_repeated", "out_of_range")
    ]
    claims = [(f["position"], f["reason"], 18) for f in got.claims]
    assert sorted(layout + claims) == recorded_index_findings(case)


@pytest.mark.parametrize("name", EXISTING)
def test_recorded_frame_extents_are_those_of_the_wire_reader(name: str) -> None:
    """Each recorded frame result stands at the offset and length of its item."""
    case = json.loads((P8 / f"{name}.json").read_bytes())["cases"][0]
    cap = case["capacity"]
    wire = read_wire(
        (P8 / case["input_file"]).read_bytes(),
        **{
            k: cap[k]
            for k in (
                "items_per_read",
                "stored_bytes_per_frame",
                "decoded_bytes_per_frame",
                "decoded_bytes_per_read",
            )
        },
    )
    items = wire.segments[0].items
    recorded = cbor2.loads(bytes.fromhex(case["read_result"]))[6][1][0][16]
    assert [(f[0], f[1], f[2]) for f in recorded] == [
        (p, items[p].offset, items[p].end - items[p].offset)
        for p in range(1, len(items))
    ]


NEW_ENTRIES = ["p8-members-first-names-neighbour", "p8-members-first-below-boundary"]


@pytest.mark.parametrize("name", NEW_ENTRIES)
def test_new_corpus_entries_read_forward_give_their_recorded_layout_findings(
    name: str,
) -> None:
    """A forward read refuses the same index as the whole read, at every cut.

    The recorded result lists the refused index with `unordered_or_repeated`, and
    only the whole read adds claims, so the forward findings are the recorded layout
    findings. The cuts are the item boundaries, three places inside every item and a
    stride of 7 bytes.
    """
    case = json.loads((P8 / f"{name}.json").read_bytes())["cases"][0]
    keys = {
        bytes.fromhex(k["key_id"]): bytes.fromhex(k["segment_key"])
        for k in case["read"]["sealing_input"]["segment_keys"]
    }
    data = (P8 / case["input_file"]).read_bytes()
    cap = case["capacity"]
    wire = read_wire(
        data,
        **{
            k: cap[k]
            for k in (
                "items_per_read",
                "stored_bytes_per_frame",
                "decoded_bytes_per_frame",
                "decoded_bytes_per_read",
            )
        },
    )
    spans = [(i.offset, i.end) for i in wire.segments[0].items]
    inside = []
    for start, end in spans[1:]:
        inside += [start + 1, (start + end) // 2, end - 1]
    schedule = {
        "items": [end for _start, end in spans[:-1]],
        "inside": sorted({*inside, *(end for _start, end in spans[:-1])}),
        "stride": list(range(1, len(data), 7)),
    }
    expected = [
        (position, reason)
        for position, reason, code in recorded_index_findings(case)
        if code == 7
    ]
    assert expected, name
    for label, cuts in schedule.items():
        (got,) = read(data, cap, keys, cuts)
        assert [(f["position"], f["reason"]) for f in got.index] == expected, label


PHYSICAL_PINNED = [
    ("unattributed-frame-loses-size-finding", "no_counter_reset_at_candidate"),
    (
        "unattributed-frame-loses-size-finding-unlisted-member",
        "no_counter_reset_at_candidate",
    ),
    ("segment-reset-at-opener", "no_reset_at_opener"),
]


@pytest.mark.parametrize(
    ("name", "mutant"), PHYSICAL_PINNED, ids=[n for n, _ in PHYSICAL_PINNED]
)
def test_physical_segment_detects_the_departure(name: str, mutant: str) -> None:
    """Each physical case fails when its judge departs from the rule it pins."""
    case = next(c for c in CASES if c["name"] == name)
    got = read(segment_bytes(case), DOC["capacity"], KEYS, mutant=mutant)
    departed = [(s.index, s.admitted) for s in got]
    assert departed != [(e["index"], e["admitted"]) for e in expectations(case)]
