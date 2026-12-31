# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Scope and boundaries of the independent ordinary locator comparison."""

import sys
from pathlib import Path

import cbor2
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
import check_v2_locator as locator  # noqa: E402


def test_recorded_jobs_and_unconfirmed_candidates():
    rows = {row["id"]: row for row in locator.comparisons()}
    assert len(rows) == 5
    for index, distance, target in [(0, 496, 144), (1, 237, 403)]:
        row = rows[f"P1/locator-last-index.json#{index}"]
        item = row["segments"][0]["items"][-1]
        assert item["span"] == [640, 651]
        assert item["distance_span"] == [642, 651]
        assert item["argument_bytes"] == 8
        assert item["distance"] == distance
        assert row["candidate"] == item["target"] == target
        assert item["selected"] == 403
        assert row["confirmed"] == (target == 403)

    torn = rows["P1/locator-lookalike-torn.json#0"]
    assert torn["candidate"] == 102
    assert torn["torn"] == [11, 227]
    assert not torn["confirmed"]
    assert torn["segments"][0]["findings"] == []

    short = rows["P1/locator-short-form.json#0"]
    assert short["candidate"] is None
    assert short["segments"][0]["items"][-1]["argument_bytes"] == 2
    assert short["segments"][0]["findings"] == [
        {"position": 2, "code": "malformed_value", "reason": "not_deterministic"}
    ]


def test_target_must_belong_to_this_segment():
    source = (locator.suite.ROOT / "P1/locator-last-index.second.bin").read_bytes()
    opener = source[:11]
    structural = b"\x8b\x02\x15" + source[406:517]
    prefix = opener + structural
    target = len(opener)
    valid = prefix + locator.encode_locator(len(prefix), target)
    assert locator.observe(valid)["confirmed"]

    prefix += opener
    other = prefix + locator.encode_locator(len(prefix), target)
    row = locator.observe(other)
    assert row["candidate"] == target
    assert not row["confirmed"]
    assert row["segments"][1]["findings"] == [
        {"position": 1, "code": "index_claim_failed", "reason": "index_locator"}
    ]


@pytest.mark.parametrize(
    "case",
    [
        "index-type-long-form",
        "wrong-kind",
        "beyond-start",
        "zero-distance",
        "short-input",
    ],
)
def test_suffix_requires_a_complete_index_and_exact_type(case):
    data = (locator.suite.ROOT / f"P1/locator-{case}.bin").read_bytes()
    assert locator.recognise(data) is None


def test_nested_candidate_requires_its_own_complete_extent():
    raw = (locator.suite.ROOT / "P1/locator-item-overruns.bin").read_bytes()
    # A complete 114-byte index sits inside the payload of another frame.
    row = locator.observe(raw)
    assert row["candidate"] == 91
    assert not row["confirmed"]
    assert row["segments"][0]["findings"][0]["reason"] == "index_locator"
    # Move the locator inside the candidate, cutting its last field.
    assert locator.recognise(raw[:204] + locator.encode_locator(204, 91)) is None


def test_comparison_rejects_a_missing_recorded_finding():
    name = "P1/locator-last-index.json"
    jobs, _ = locator.suite.plan(locator.suite.ROOT, name, verify=True)
    job, expected = jobs["P1/locator-last-index.json#0"]
    data = (locator.suite.ROOT / job["input_file"]).read_bytes()
    record = cbor2.loads(bytes.fromhex(expected["read_result"]))
    record[6][1][0][17].clear()
    suffix = locator.DESCRIPTION["jobs"][job["id"]]
    with pytest.raises(ValueError, match="locator projection"):
        locator.compare(job, data, cbor2.dumps(record).hex(), suffix)
