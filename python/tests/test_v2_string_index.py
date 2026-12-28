# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""P5 §4.6 string index grammar, R19 comparison and P7 §3.9b substring probes."""

import json
from pathlib import Path

import pytest

from gts.v2.access import Access
from gts.v2.blobs import decode_blob_content
from gts.v2.content import ContentCapacity, ContentRead, read_content
from gts.v2.file_result import OpaqueFold, fold_state
from gts.v2.findings import FINDING_CODES, REASON_CODES, finding_record, frame_findings
from gts.v2.signatures import HeldKey
from gts.v2.sparse import select_string_index
from gts.v2.string_index import unit_keys

_FOLDER = Path(__file__).resolve().parents[2] / "vectors" / "v2" / "P5"
_CASES = json.loads((_FOLDER / "string-index.json").read_text())["cases"]
_READS = [case for case in _CASES if "read" in case]
_KEYS = [case for case in _CASES if "input" in case]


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


def _target(plan):
    position, member, (algorithm, digest), length = plan
    return [position, member, [algorithm, bytes.fromhex(digest)], length]


def _hexed(value):
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, list):
        return [_hexed(item) for item in value]
    return value


def _unit(read, target):
    """Return the exact decoded bytes of a target occurrence, for the scans."""
    frames = [f for f in read.wire.segments[0].frames if not f.transparent]
    frame = frames[target[0]]
    unit = decode_blob_content(
        frame.envelope, frame.payload.decoded, registry_version=3
    )
    if target[1][0] == 2:
        unit = unit[target[1][1]]
    return bytes(unit.body)


def _claims(read):
    """List `[position, code, reason]` of index claims and malformed values."""
    names = {code: name for name, code in FINDING_CODES.items()}
    reasons = {code: name for name, code in REASON_CODES.items()}
    rows = {
        (f.position, f.code, f.reason)
        for f in read.findings
        if f.code in ("index_claim_failed", "malformed_value")
    }
    for frame in read.wire.segments[0].frames:
        for record in frame_findings(read, 0, frame):
            if names[record.code] == "malformed_value":
                rows.add((record.position, "malformed_value", reasons[record.reason]))
    return [list(row) for row in sorted(rows)]


def _scan(data, literal):
    return [i for i in range(len(data)) if data.startswith(literal, i)]


@pytest.mark.parametrize("case", _READS, ids=lambda case: case["label"])
def test_string_index_corpus(case):
    data = (_FOLDER / case["input_file"]).read_bytes()
    evidence_data = (
        _FOLDER / case.get("evidence_file", case["input_file"])
    ).read_bytes()
    inputs = _inputs(case)
    expected = case["result"]
    for limits in case.get("capacities_read", [case["capacity"]]):
        capacity = ContentCapacity(
            **(limits | {"access": Access[limits["access"].upper()]})
        )
        read = read_content(data, capacity, **inputs)
        assert isinstance(read, ContentRead)
        evidence = read_content(evidence_data, capacity, **inputs)
        label = f"{case['label']}/{limits['access']}"
        if "item" in expected:
            item = expected["item"]
            frame = next(f for f in read.wire.segments[0].frames if f.position == item)
            index = next((i for i in read.string_indexes if i.position == item), None)
            if "claim" in expected:
                assert index is not None and index.status == expected["claim"], label
            if "fold" in expected:
                fold = fold_state(read, 0, frame)
                assert (
                    ["opaque", fold.reason] if isinstance(fold, OpaqueFold) else fold
                ) == expected["fold"], label
            if "signature" in expected:
                (results,) = (
                    r for p, r in read.authentication[0].signatures if p == item
                )
                assert results[0].outcome.status == expected["signature"], label
            findings = [
                f
                for f in read.findings
                if f.position == item and f.code != "uncommitted_tail"
            ]
            if "finding" in expected:
                code, reason, *subject = expected["finding"]
                if not findings:
                    # A size refusal is a wire check of the frame (P1 §5.4).
                    (record,) = frame_findings(read, 0, frame)
                    assert (record.code, record.reason) == (
                        FINDING_CODES[code],
                        REASON_CODES[reason],
                    ), label
                else:
                    assert [(f.code, f.reason) for f in findings] == [(code, reason)]
                    if subject:
                        record = finding_record(findings[0], read)
                        assert list(record.subject) == subject[0]
                    if code == "index_claim_failed":
                        assert finding_record(findings[0], read).reason == 104
            else:
                assert not findings, label
        if expected.get("continue_fold"):
            assert read.fold is not None
            assert not any(f.code == "unsupported_critical" for f in read.findings)
        if "verified_items" in expected:
            assert [
                i.position for i in read.string_indexes if i.status == "verified"
            ] == expected["verified_items"], label
        if "findings_by_item" in expected:
            assert _claims(read) == expected["findings_by_item"], label
        scans = []
        for number, row in enumerate(expected.get("plans", ())):
            literal = bytes.fromhex(row["literal_hex"])
            target = _target(row["plan"][1])
            plan = select_string_index(
                data,
                evidence,
                0,
                target,
                literal,
                row["probe_limit"],
                capacity=capacity,
                **inputs,
            )
            assert _hexed(plan) == row["plan"], f"{label} plan {number}"
            if "scan_offsets" in expected:
                scans.append(_scan(_unit(read, target), literal))
        assert scans == expected.get("scan_offsets", []), label
        if "stream_order" in expected:
            literal = bytes.fromhex(expected["plans"][0]["literal_hex"])
            joined = b"".join(
                _unit(read, _target(expected["plans"][i]["plan"][1]))
                for i in expected["stream_order"]
            )
            assert _scan(joined, literal) == expected["stream_match_offsets"], label


@pytest.mark.parametrize("case", _KEYS, ids=lambda case: case["label"])
def test_unit_keys(case):
    keys = unit_keys(bytes.fromhex(case["input"]["bytes_hex"]))
    assert [f"{key:016x}" for key in keys] == case["result"]["keys"]


def test_probe_needs_the_exact_evidence_inputs_and_a_well_formed_target():
    case = next(c for c in _READS if c["label"] == "plain")
    data = (_FOLDER / case["input_file"]).read_bytes()
    inputs = _inputs(case)
    read = read_content(data, **inputs)
    row = case["result"]["plans"][0]
    target = _target(row["plan"][1])
    literal = bytes.fromhex(row["literal_hex"])
    assert select_string_index(data, read, 0, target, literal, 1, **inputs)[0] == (
        "exclude"
    )
    for name in ("trusted_keys", "held_keys"):
        changed = inputs | {name: inputs[name] * 2}
        plan = select_string_index(data, read, 0, target, literal, 1, **changed)
        assert plan == ["unknown", target, [1], [1]]
    assert (
        select_string_index(data + b" ", read, 0, target, literal, 1, **inputs)[0]
        == "unknown"
    )
    other = [*target[:3], target[3] + 1]
    assert select_string_index(data, read, 0, other, literal, 1, **inputs)[0] == (
        "unknown"
    )
    with pytest.raises(ValueError, match="target tuple"):
        select_string_index(data, read, 0, [0, [1]], literal, 1, **inputs)


def test_zero_body_exclusion_names_the_plain_row():
    """Plan 0 of the plain case is a valid exclusion with an empty exhaustive scan.

    The decision is exclude with a named signer (not the absent option), and the scan
    of the target unit has no occurrence of the literal.
    """
    case = next(c for c in _READS if c["label"] == "plain")
    data = (_FOLDER / case["input_file"]).read_bytes()
    inputs = _inputs(case)
    capacity = ContentCapacity(
        **(case["capacity"] | {"access": Access[case["capacity"]["access"].upper()]})
    )
    read = read_content(data, capacity, **inputs)
    row = case["result"]["plans"][0]
    assert row["plan"][0] == "exclude"
    literal = bytes.fromhex(row["literal_hex"])
    target = _target(row["plan"][1])
    plan = select_string_index(
        data, read, 0, target, literal, row["probe_limit"], capacity=capacity, **inputs
    )
    assert plan[0] == "exclude"
    assert plan[3] != [1]
    assert _scan(_unit(read, target), literal) == []
