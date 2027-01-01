# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""P1 §3.1a same-segment payload references against the shared cases."""

import hashlib
import json
from pathlib import Path

import cbor2
import pytest

from gts.v2.access import Access
from gts.v2.content import ContentCapacity, ContentRead, read_content
from gts.v2.file_result import OpaqueFold, UncheckedPayload, fold_state, payload_state
from gts.v2.findings import FINDING_CODES, REASON_CODES, frame_findings
from gts.v2.segment_result import segment_results

_FOLDER = Path(__file__).resolve().parents[2] / "vectors" / "v2" / "P1"
_PARITY = 16
_CASES = json.loads((_FOLDER / "payload-reference.json").read_text())["cases"]


def _capacity(limits: dict) -> ContentCapacity:
    return ContentCapacity(**(limits | {"access": Access[limits["access"].upper()]}))


def _read(data: bytes, limits: dict, version: int) -> ContentRead:
    read = read_content(data, _capacity(limits), registry_version=version)
    assert isinstance(read, ContentRead)
    return read


def _frame(read: ContentRead, segment: int, item: int):
    frames = read.wire.segments[segment].frames
    return next(f for f in frames if f.position == item)


def _check_payload(state, want) -> None:
    if isinstance(want, list):
        assert isinstance(state, UncheckedPayload)
        assert ["unchecked", state.reason] == want
    else:
        assert state == want


@pytest.mark.parametrize("case", _CASES, ids=lambda case: case["label"])
def test_payload_reference_cases(case):
    data = (_FOLDER / case["input_file"]).read_bytes()
    expected = case["result"]
    version = case["read"]["registry_version"]
    segment = expected.get("segment", 0)
    item = expected.get("item", 2)
    for limits in case.get("capacities_read", [case["capacity"]]):
        read = _read(data, limits, version)
        frames = read.wire.segments[segment].frames
        frame = _frame(read, segment, item)
        _check_payload(payload_state(frame.payload), expected["payload"])
        if "decoded_hex" in expected:
            assert bytes(frame.payload.decoded).hex() == expected["decoded_hex"]
        if "finding" in expected:
            code, reason, *_ = expected["finding"]
            assert any(
                (r.code, r.reason) == (FINDING_CODES[code], REASON_CODES[reason])
                for r in frame_findings(read, segment, frame)
            )
        if "stored" in expected:
            assert expected["stored"] == "absent"
            assert frame.envelope.check_storage() is None
        if "identifiers" in expected:
            assert [
                f.link.effective_identifier.hex()
                for f in frames
                if f.link.effective_identifier is not None
            ] == expected["identifiers"]
        if "commit_root" in expected or "committed_frames" in expected:
            commit = _frame(read, segment, read.last_commits[segment])
            _, root = cbor2.loads(bytes(commit.envelope.content))
            assert root.hex() == expected["commit_root"]
            result = segment_results(read, data, _capacity(limits))[segment]
            assert result.committed_frames == expected["committed_frames"]
        if "span" in expected:
            parity = next(f for f in frames if f.frame_type == _PARITY)
            _, first, end, *_ = cbor2.loads(bytes(parity.envelope.content))
            assert [first, end] == expected["span"]
        if "parity_mismatch" in expected:
            codes = {f.code for f in read.wire.segments[segment].parity.findings}
            assert ("parity_mismatch" in codes) == expected["parity_mismatch"]
            assert not any(f.code == "parity_mismatch" for f in read.findings)
        if "fold" in expected:
            state = fold_state(read, segment, frame)
            assert isinstance(state, OpaqueFold)
            assert ["opaque", state.reason] == expected["fold"]
        if "complete" in expected:
            # P1-40c: complete decoding needs every payload verified.
            states = [payload_state(f.payload) for f in frames]
            assert expected["complete"] == all(s == "verified" for s in states)
        if "charged_through_item" in expected:
            # The decoded total through the reference is the capacity that
            # verifies it, and one byte less leaves it unchecked.
            charged = expected["charged_through_item"]
            assert limits["decoded_bytes_per_read"] == charged
            short = limits | {"decoded_bytes_per_read": charged - 1}
            refused = _frame(_read(data, short, version), segment, item)
            assert payload_state(refused.payload) == UncheckedPayload(
                "exceeds_capacity"
            )


@pytest.mark.parametrize(
    "case",
    [c for c in _CASES if c["label"] == "repair"],
    ids=lambda case: case["label"],
)
def test_reference_repair_replaces_the_damaged_target(case):
    expected = case["result"]
    data = (_FOLDER / case["input_file"]).read_bytes()
    read = _read(data, case["capacity"], case["read"]["registry_version"])
    assert payload_state(_frame(read, 0, 1).payload) == expected["target_payload"]
    repaired = read.repaired_copy
    assert repaired is not None
    assert hashlib.sha256(repaired).hexdigest() == expected["repaired_sha256"]
    fresh = _read(repaired, case["capacity"], case["read"]["registry_version"])
    assert payload_state(_frame(fresh, 0, 2).payload) == expected["fresh_payload"]


@pytest.mark.parametrize("access", ["whole", "forward"])
def test_a_reference_beside_another_fault_is_looked_up(access):
    """A fault of the flags leaves the payload check to its own steps (P1-65)."""
    case = next(c for c in _CASES if c["label"] == "reference-whole-and-forward")
    limits = case["capacity"] | {"access": access}
    data = bytearray((_FOLDER / case["input_file"]).read_bytes())
    storage = data.index(b"\x82\x03\x00\x40")
    critical = data.rindex(b"\x8b\x02\x08\xf5\xf4", 0, storage) + 3
    data[critical] = 0xF4
    malformed = (
        FINDING_CODES["malformed_value"],
        REASON_CODES["forbidden_combination"],
    )
    unresolved = (FINDING_CODES["damaged_frame"], REASON_CODES["reference_target"])
    for target, state, damage in ((0, "verified", []), (9, "damaged", [unresolved])):
        data[storage + 2] = target
        read = _read(bytes(data), limits, 3)
        frame = _frame(read, 0, 2)
        assert payload_state(frame.payload) == state
        found = [(r.code, r.reason) for r in frame_findings(read, 0, frame)]
        assert found == [malformed, *damage]


@pytest.mark.parametrize("access", ["whole", "forward"])
def test_a_reference_to_a_refused_target_repeats_no_finding(access):
    """The finding of the target identifies the refusal (P1-40c, item 2)."""
    case = next(c for c in _CASES if c["label"] == "reference-whole-and-forward")
    limits = case["capacity"] | {"access": access, "stored_bytes_per_frame": 100}
    read = _read((_FOLDER / case["input_file"]).read_bytes(), limits, 3)
    refusal = (FINDING_CODES["exceeds_capacity"], REASON_CODES["stored_size"])
    for item, expected in ((1, [refusal]), (2, [])):
        frame = _frame(read, 0, item)
        assert payload_state(frame.payload) == UncheckedPayload("exceeds_capacity")
        found = [(r.code, r.reason) for r in frame_findings(read, 0, frame)]
        assert found == expected


@pytest.mark.parametrize("version", [1, 2])
def test_reference_storage_under_an_older_opener_is_forbidden(version):
    """A reader that knows tag 3 reports it forbidden below version 3 (P1-40b)."""
    case = next(c for c in _CASES if c["label"] == "reference-whole-and-forward")
    data = bytearray((_FOLDER / case["input_file"]).read_bytes())
    assert data[3] == 3
    data[3] = version
    read = _read(bytes(data), case["capacity"], 3)
    frame = _frame(read, 0, 2)
    assert payload_state(frame.payload) == "damaged"
    assert (
        FINDING_CODES["malformed_value"],
        REASON_CODES["forbidden_combination"],
    ) in {(r.code, r.reason) for r in frame_findings(read, 0, frame)}
