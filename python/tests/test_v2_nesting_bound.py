# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""The nesting bound of P1 6.3a: the corpus cases, the walk and the writer."""

from __future__ import annotations

import importlib.util
import json
import sys
from dataclasses import replace
from pathlib import Path

import cbor2
import pytest

from gts.v2 import ItemFramingError, item_end
from gts.v2.budget import UINT_MAX
from gts.v2.content import ContentCapacity, ContentRead, read_content
from gts.v2.findings import frame_findings
from gts.v2.frame import Frame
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
    6: "unsupported_critical",
    7: "malformed_value",
    8: "undelimitable_input",
    9: "torn_tail",
    11: "chain_break",
    20: "exceeds_capacity",
    22: "forward_reference",
    13: "damaged_frame",
}
_REASON = {
    4: "wrong_type",
    5: "wrong_length",
    7: "unregistered_value",
    9: "inconsistent_counts",
    10: "forbidden_combination",
    12: "payload_digest",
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


@pytest.mark.parametrize("reader_version", [1, 2])
def test_the_bound_applies_in_a_segment_of_version_1_at_every_reader_version(
    reader_version: int,
) -> None:
    # The segment declares registry version 1; neither its version nor the reader's
    # declared version switches the bound off (P1 6.3a).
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
    read = read_content(raw, capacity, registry_version=reader_version)
    assert read.wire.depth_refusal == len(gen._HEADER) + NESTING_LIMIT
    ((code, reason, *_),) = encode_file(file_result(read, raw, capacity))[2]
    assert (code, reason) == (20, [2, 100])
    # A decoded payload of the same segment version is refused with its frame.
    payload = (gen.P1 / "nesting-payload.plain-1025-refused.bin").read_bytes()
    wire = read_wire(
        payload,
        items_per_read=10,
        stored_bytes_per_frame=1 << 20,
        decoded_bytes_per_frame=1 << 20,
        decoded_bytes_per_read=1 << 30,
        registry_version=reader_version,
    )
    check = wire.segments[0].frames[0].payload
    assert (check.state, check.reason) == ("unchecked", "nesting_depth")


def test_the_sealed_cases_are_rebuilt_and_state_their_plain_results() -> None:
    # `sealed_entry` compares each read with the fields stated from P8 7.2: the depth
    # refusal of the inner record, that of the inner payload and the typed failures
    # that stand before the refusal point.
    entry, files = gen.sealed_entry()
    path = gen.P8 / "p8-nesting-depth.json"
    assert entry == json.loads(path.read_text(encoding="utf-8"))
    for name, raw in files.items():
        assert (gen.P8 / name).read_bytes() == raw


@pytest.mark.parametrize(
    "label, expected",
    [
        ("record-1025-refused", ("exceeds_capacity", "nesting_depth")),
        ("payload-1025-refused", ("exceeds_capacity", "nesting_depth")),
        ("payload-1025-refused-version-2", ("exceeds_capacity", "nesting_depth")),
        ("record-shallow-typed-failure", ("malformed_value", "wrong_type")),
        ("payload-shallow-typed-failure", ("malformed_value", "wrong_length")),
    ],
)
def test_a_reader_of_version_2_bounds_both_sealed_roots(
    label: str, expected: tuple[str, str]
) -> None:
    read = read_content(
        (gen.P8 / f"p8-nesting-depth.{label}.bin").read_bytes(),
        registry_version=2,
        sealing_input=gen.SealingInput((gen._SEAL_KEY,), ()),
    )
    found = [(f.code, f.reason) for f in read.findings if f.position == 3]
    assert found == [expected]


def _sealed_findings(inner: bytes, segment_version: int) -> list[tuple[str, str]]:
    raw, _, _ = gen._sealed_segment(segment_version, inner)
    read = read_content(
        raw, registry_version=3, sealing_input=gen.SealingInput((gen._SEAL_KEY,), ())
    )
    return [(f.code, f.reason) for f in read.findings if f.position == 3]


def test_a_step_9_failure_of_a_deep_inner_payload_stands() -> None:
    payload = gen._bindings(gen._leaf(510, blank=True))
    inner = gen._inner_record(6, b"\x81\x01", payload)
    digest = gen._payload_digest(payload)
    assert _sealed_findings(inner.replace(digest, bytes(32)), 3) == [
        ("damaged_frame", "payload_digest")
    ]


def test_a_sealed_frame_refused_at_step_9_leaves_the_segment_intact_unchecked() -> None:
    # P7 1.3, INTEGRITY: the payload state of an ordinary frame is `unchecked`.
    # The inner decoded_length alone is above each limit.
    fields = [6, [1], 5000, bytes(32), [1], b""]
    raw, _, _ = gen._sealed_segment(3, cbor2.dumps(fields))
    for limits, reason in (
        ({"decoded_bytes_per_frame": 4000}, "decoded_size"),
        ({"decoded_bytes_per_read": 4000}, "total_decoded"),
    ):
        capacity = replace(gen._CAPACITY, **limits)
        read = read_content(
            raw,
            capacity,
            registry_version=3,
            sealing_input=gen.SealingInput((gen._SEAL_KEY,), ()),
        )
        found = [f.reason for f in read.findings if f.position == 3]
        assert found == [reason]
        assert encode_file(file_result(read, raw, capacity))[1][0][8] == 2


@pytest.mark.parametrize("label", gen.sealed_payloads())
def test_a_sealed_payload_has_the_finding_of_its_clear_frame(label: str) -> None:
    # P8 7.2, DEPTH: the same type, content record and payload in a clear frame.
    version, frame_type, content, payload = gen.sealed_payloads()[label]
    segment = gen._Segment(gen._SEAL_KEY, gen._SEAL_CONTEXT, version)
    terms = [gen.IriTerm(name) for name in (b"urn:a", b"urn:b", b"urn:c")]
    segment.put(1, *gen.encode_terms(terms, restart_group=1))
    segment.put(frame_type, cbor2.loads(content), payload)
    clear = read_content(bytes(segment.data), registry_version=3)
    found = [(f.code, f.reason) for f in clear.findings if f.position == 2]
    if clear.wire.segments[0].frames[1].payload.reason == "nesting_depth":
        found.append(("exceeds_capacity", "nesting_depth"))
    sealed = _sealed_findings(gen._inner_record(frame_type, content, payload), version)
    assert len(found) == 1
    assert found == sealed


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


@pytest.mark.parametrize(
    "name",
    [
        "nesting-precedence-shallow-broken-link-typed-failure-depth-refusal",
        "nesting-precedence-shallow-broken-link-content-value-depth-refusal",
        "nesting-precedence-shallow-stopped-fold-typed-failure-depth-refusal",
        "nesting-precedence-shallow-malformed-envelope-depth-refusal",
        "nesting-precedence-shallow-v4-newer-payload-value-depth-refusal",
        "nesting-precedence-shallow-v2-later-type-depth-refusal",
    ],
)
def test_a_refusal_stands_where_no_typed_finding_precedes_it(
    name: str,
) -> None:
    (case,) = json.loads((gen.P1 / f"{name}.json").read_text(encoding="utf-8"))["cases"]
    raw = (gen.P1 / case["input_file"]).read_bytes()
    assert gen._wrapper_hex(raw, 3) == case["read_result"]
    segment = _recorded(case)[-1][1][0]
    wanted = case["result"]["frame"]
    frame = next(f for f in segment[16] if f[0] == wanted["position"])
    assert [_finding(f) for f in frame[-1]] == wanted["findings"]
    assert frame[5] == [3, 2]  # unchecked, exceeds_capacity
    assert frame[8] == [
        3,
        {"malformed": 2, "stopped": 5, "chain_break": 6, "exceeds_capacity": 7}[
            wanted["opaque"]
        ],
    ]
    assert (
        segment[8] == {"intact_unchecked": 2, "damaged": 3}[case["result"]["integrity"]]
    )


def _encoded(
    version: int, frames: list[tuple[int, list, bytes]], **last: object
) -> bytes:
    """A segment of `frames`; `last` sets fields of the envelope of the last one."""
    writer = gen._segment_writer(version)
    data, head = bytearray(writer.to_bytes()), writer._head
    for at, (kind, content, payload) in enumerate(frames):
        given = last if at == len(frames) - 1 else {}
        fields = b"".join(
            cbor2.dumps(field)
            for field in (
                kind,
                given.get("critical", kind < 14 or kind == 18),
                kind in (16, 23),
                content,
                len(payload),
                gen._payload_digest(payload),
            )
        )
        head = gen._identifier(given.get("previous", head), fields)
        stored = b"" if "target" in given else payload
        storage = [3, given["target"]] if "target" in given else [1]
        data += b"\x8b\x02" + fields
        data += b"".join(cbor2.dumps(v) for v in (storage, stored, head, []))
    return bytes(data)


_CBOR_TYPES = {1, 2, 3, 4, 5, 6, 7, 10, 11, 13, 15, 17, 19, 20, 21, 22, 24, 25, 26}
_DIGEST = bytes(32)
_CONTENTS: dict[int, list] = {
    1: [0, [[1, 1]], 1, 1],
    2: [1, 1],
    3: [1, 1],
    4: [1, 1],
    5: [1],
    6: [1],
    7: [1],
    8: [_DIGEST],
    9: [_DIGEST, [1]],
    10: [_DIGEST, 5, [1], 2],
    11: [_DIGEST, 5, 1],
    12: [[1, _DIGEST], 5, [1]],
    13: [1, 1],
    14: [0, _DIGEST],
    15: [0, _DIGEST],
    16: [1, 0, 1, _DIGEST, _DIGEST],
    17: [1, 0],
    18: [0, _DIGEST],
    19: [],
    20: [],
    21: [0, _DIGEST],
    22: [0, 1],
    23: [1, _DIGEST, [[1, _DIGEST], 1], 0, 0, 1],
    24: [1],
    25: [0, [1], [1, _DIGEST], 1, 1, 1],
    26: [1, 1, 1, 0, 1],
    27: [],
}


@pytest.mark.parametrize("reader", (1, 2, 3))
@pytest.mark.parametrize("kind", _CONTENTS)
def test_a_deep_payload_of_any_frame_type_is_read_at_every_reader_version(
    kind: int, reader: int
) -> None:
    # The first item of the payload is no record of any type, so an interpreted frame
    # fails its grammar first; a frame with a broken link is judged by no grammar.
    payload = gen.full_array(NESTING_LIMIT)
    held = kind <= {1: 16, 2: 18, 3: 26}[reader]
    for version in (1, 2, 3, 4):
        frames = [(kind, _CONTENTS[kind], payload)]
        for previous in (None, _DIGEST):
            given = {} if previous is None else {"previous": previous}
            raw = _encoded(version, frames, **given)
            read = read_content(raw, registry_version=reader)
            (frame,) = read.wire.segments[0].frames
            refused = frame.payload.reason == "nesting_depth"
            unjudged = previous is not None or not isinstance(frame.envelope, Frame)
            assert refused == (held and kind in _CBOR_TYPES and unjudged), version


_KEYS_ENTRY = [_DIGEST, 1, b""]


def _keys_payload(cipher: int) -> bytes:
    """One key entry whose context is a chain that puts an item at depth 1025."""
    chain = b"\x81" * (NESTING_LIMIT - 3) + b"\x00"
    entry = cbor2.dumps(_DIGEST) + cbor2.dumps(cipher) + chain
    return b"\x82\x81\x83" + entry + b"\x80"


# Each holds a value that a reader of version 3 does not know, or a snapshot body.
_NEST = b"\x81" * NESTING_LIMIT + b"\x00"
_DEEP_INDEX = b"\x86\x81\x82\x18\x63\x00" + _NEST + b"\x80" * 4
_DEEP_SUMMARY = b"\x81\x83\x09" + _NEST + b"\x80"
_DEEP_SNAPSHOT = b"\x82\x01" + _NEST


@pytest.mark.parametrize(
    "frames,payload,opaque,findings",
    [
        # P8-28: a closing index of a segment that holds a `keys` frame.
        (
            [
                (17, [1, 0], cbor2.dumps([[_KEYS_ENTRY], []])),
                (15, [1, _DIGEST], _DEEP_INDEX),
            ],
            "verified",
            "malformed",
            [(7, 10)],
        ),
        (
            [(15, [0, _DIGEST], _DEEP_INDEX)],
            "unchecked",
            "exceeds_capacity",
            [(20, 100)],
        ),
        # P5-23b: the interval of a summary.
        ([(22, [0, 1], _DEEP_SUMMARY)], "verified", "malformed", [(7, 6)]),
        (
            [(1, [0, [[1, 1]], 1, 5], b""), (22, [0, 1], _DEEP_SUMMARY)],
            "unchecked",
            "exceeds_capacity",
            [(20, 100)],
        ),
        # P8-59: the sum of the counts, the payload past an unknown code, the counts
        # against the lists, then the layout of a `keys` frame.
        ([(17, [0, 0], _keys_payload(9))], "verified", "malformed", [(7, 6)]),
        (
            [(17, [2, 0], _keys_payload(9)), (18, [0, _DIGEST], b"")],
            "verified",
            "malformed",
            [(7, 4)],
        ),
        # The shape of a content record is a field rule of P1 3.1.
        (
            [(19, [1], _DEEP_SNAPSHOT)],
            "unchecked",
            "malformed",
            [(7, 5), (20, 100)],
        ),
    ],
)
def test_a_finding_made_in_the_content_phase_stands_before_the_refusal(
    frames: list, payload: str, opaque: str, findings: list
) -> None:
    read = read_content(_encoded(4, frames), registry_version=3)
    at = next(i for i, frame in enumerate(frames) if len(frame[2]) > NESTING_LIMIT)
    frame = read.wire.segments[0].frames[at]
    assert frame.payload.state == payload
    assert read.opaque_reasons[0, frame.position] == opaque
    found = [(f.code, f.reason) for f in frame_findings(read, 0, frame)]
    # The segment has no commit, so its last frame is an uncommitted tail.
    assert [f for f in found if f[0] != 17] == findings


def test_a_keys_frame_with_a_broken_link_is_opaque_for_its_link() -> None:
    # P7 1.3, FOLD: the frame carries no `malformed_value`.
    keys = (17, [1, 0], cbor2.dumps([[_KEYS_ENTRY], []]))
    read = read_content(_encoded(3, [keys], previous=_DIGEST), registry_version=3)
    assert read.opaque_reasons[0, 1] == "chain_break"


@pytest.mark.parametrize("version", (3, 4))
@pytest.mark.parametrize("role", (0, 4, 9))
def test_an_unregistered_snapshot_role_stands_before_the_refusal(
    role: int, version: int
) -> None:
    # P10 4.1: the rule holds in a segment of any registry version.
    for body in (b"\x00", _NEST):
        payload = b"\x82" + bytes([role]) + body
        read = read_content(_encoded(version, [(19, [], payload)]), registry_version=3)
        (frame,) = read.wire.segments[0].frames
        assert frame.payload.state == "verified"
        assert [(f.code, f.reason) for f in frame_findings(read, 0, frame)][0] == (7, 7)


@pytest.mark.parametrize(
    "name,payload",
    [
        ("nesting-precedence-damaged-payload", [2]),
        ("nesting-precedence-trailing-chain", [1]),
        ("nesting-precedence-shallow-v4-unknown-cipher-typed-failure", [1]),
        ("nesting-precedence-shallow-v4-unknown-suite-typed-failure", [1]),
    ],
)
def test_a_finding_leaves_no_depth_refusal_beside_it(
    name: str, payload: list[int]
) -> None:
    (case,) = json.loads((gen.P1 / f"{name}.json").read_text(encoding="utf-8"))["cases"]
    raw = (gen.P1 / case["input_file"]).read_bytes()
    assert gen._wrapper_hex(raw, 3) == case["read_result"]
    segment = _recorded(case)[-1][1][0]
    frame = next(f for f in segment[16] if f[0] == 1)
    wanted = case["result"]["frame"]
    assert [_finding(f) for f in frame[-1]] == wanted["findings"]
    assert frame[5] == payload
    assert frame[8] == [3, {"damaged": 1, "malformed": 2}[wanted["opaque"]]]
    assert segment[8] == 3  # damaged


_BAD_STATISTICS = b"\x80" * 4


@pytest.mark.parametrize(
    "kind,payload,state,findings",
    [
        # An unknown value of a type run or of a graph ends the judging, so the wrong
        # statistics or root after it give no finding.
        (15, b"\x86\x81\x82\x18\x63\x00\x80" + _BAD_STATISTICS, "verified", [(5, 2)]),
        (15, b"\x86\x80\x81\x82\x81\x09\x80" + _BAD_STATISTICS, "verified", [(5, 2)]),
        (21, b"\x84\x81\x82\x18\x63\x00\x80\x80\x80", "verified", [(5, 2)]),
        # The refusal of a later item stands.
        (
            15,
            b"\x86\x82\x82\x18\x63\x00\x80" + _NEST + b"\x80" * 4,
            "unchecked",
            [(20, 100)],
        ),
        (
            21,
            b"\x84\x82\x82\x18\x63\x00\x80" + _NEST + b"\x80" * 2,
            "unchecked",
            [(20, 100)],
        ),
        # A typed failure before any unknown value.
        (15, b"\x86\x81\x80\x80" + _BAD_STATISTICS, "verified", [(7, 5)]),
    ],
)
def test_an_index_after_a_stop_is_judged_like_any_other_index(
    kind: int, payload: bytes, state: str, findings: list
) -> None:
    # P5 4.3: the stop never changes the judging of the payload. The unknown value has
    # its finding only where the fold has not stopped, as `P5/index-after-stop` states.
    _, _, rows = gen.encode_rows([gen.QuadRow(0, 0, 0)])
    reasons = []
    unknown = findings == [(5, 2)]
    for stop in ([], [(2, [9, 1], rows)]):
        raw = _encoded(4, [*stop, (kind, [len(stop), _DIGEST], payload)])
        read = read_content(raw, registry_version=3)
        frame = read.wire.segments[0].frames[-1]
        assert frame.payload.state == state
        found = [(f.code, f.reason) for f in frame_findings(read, 0, frame)]
        expected = [] if stop and unknown else findings
        assert [f for f in found if f[0] != 17] == expected
        reasons.append(read.opaque_reasons[0, frame.position])
    # P2-30: `stopped` stands before every reason but `malformed` and `chain_break`.
    malformed = findings == [(7, 5)]
    assert reasons[1] == ("malformed" if malformed else "stopped")
    assert reasons[0] != "stopped"


_UNKNOWN_GRAPH = b"\x81\x82\x81\x09\x01"


@pytest.mark.parametrize("reader", (1, 2, 3))
@pytest.mark.parametrize(
    "kind,payload",
    [
        (1, b"\x82\x81\x82\x09" + _NEST),
        (2, b"\x84" + _UNKNOWN_GRAPH + _NEST + b"\x80" * 2),
        (3, b"\x83" + _UNKNOWN_GRAPH + _NEST + b"\x80"),
        (4, b"\x85" + _UNKNOWN_GRAPH + _NEST + b"\x80" * 3),
        (6, b"\x81\x82\x82\x09\x00" + _NEST),
        (7, b"\x81\x82\x09" + _NEST),
        (13, b"\x82\x81\x83\x09" + _NEST + b"\x00\x40"),
    ],
)
def test_a_refusal_stands_after_an_unknown_payload_value_at_every_reader_version(
    kind: int, payload: bytes, reader: int
) -> None:
    # P1 6.3a: the segment is above the reader, so the value is no typed failure.
    raw = _encoded(reader + 1, [(kind, _CONTENTS[kind], payload)])
    read = read_content(raw, registry_version=reader)
    assert _refusals(read) == [(1, "nesting_depth", 1)]
    assert read.opaque_reasons[0, 1] == "exceeds_capacity"


def test_an_index_names_the_unknown_frame_type_that_stopped_the_fold() -> None:
    # A reader of version 1 in a segment of version 2: the code 99 is unknown, and the
    # index that names it truthfully gives no finding (P1 3.3, P5 4.3).
    path = gen.CORPUS / "P5" / "index-after-stop.json"
    for case in json.loads(path.read_text(encoding="utf-8"))["cases"]:
        raw = (path.parent / case["input_file"]).read_bytes()
        read = read_content(raw, registry_version=1)
        frame = read.wire.segments[0].frames[-1]
        recorded = _recorded(case)[-1][1][0][16][-1]
        found = [(f.code, f.reason) for f in frame_findings(read, 0, frame)]
        assert found == [(f[0], f[1][1]) for f in recorded[-1]]
        assert read.opaque_reasons[0, frame.position] == "stopped"


def _refusals(read: ContentRead) -> list[tuple[int, str | None, int]]:
    """Each frame's position, payload reason and number of depth findings."""
    return [
        (
            frame.position,
            frame.payload.reason,
            sum(f.reason == 100 for f in frame_findings(read, 0, frame)),
        )
        for frame in read.wire.segments[0].frames
    ]


def test_a_reference_to_a_refused_target_repeats_no_finding() -> None:
    # P1-40c, item 2: the finding of the target identifies the refusal.
    refused = gen._bindings(gen._leaf(510, blank=True))
    raw = _encoded(3, [(6, [1], refused), (6, [1], refused)], target=0)
    read = read_content(raw, registry_version=3)
    assert _refusals(read) == [(1, "nesting_depth", 1), (2, "nesting_depth", 0)]
    assert read.opaque_reasons[0, 2] == "exceeds_capacity"


def test_a_reference_resolves_to_the_decided_payload_of_its_target() -> None:
    # A content value decides the target, whose payload is then verified: the reference
    # runs its own content rules and has its own refusal.
    rows = [(2, [1, 0], gen._DEEP_ROWS), (2, [1, 1], gen._DEEP_ROWS)]
    read = read_content(_encoded(4, rows, target=0), registry_version=3)
    assert _refusals(read) == [(1, None, 0), (2, "nesting_depth", 1)]
    # After a stop no typed failure is made, so the target is refused.
    _, _, folded = gen.encode_rows([gen.QuadRow(1, 2, 1)])
    shallow = (2, [1, 1], gen._SHALLOW_ROWS)
    read = read_content(
        _encoded(4, [(2, [9, 1], folded), shallow, shallow], target=1),
        registry_version=3,
    )
    assert _refusals(read) == [
        (1, None, 0),
        (2, "nesting_depth", 1),
        (3, "nesting_depth", 0),
    ]


def test_the_deepest_leaf_that_the_bound_admits_is_built_and_folded() -> None:
    document = json.loads((gen.P3 / "bindings-leaf-deep.json").read_text())
    case = next(c for c in document["cases"] if c["label"] == "leaf-1024-folded")
    raw = (gen.P3 / case["input_file"]).read_bytes()
    assert gen._wrapper_hex(raw, 3) == case["read_result"]
    read = read_content(raw, registry_version=3)
    assert not read.findings and not read.opaque_reasons
    assert read.fold is not None
    (binding,) = read.fold.records.bindings
    # The entry names the quad by the same nested leaf, and hides it.
    assert len(read.fold.records.suppression) == 1
    assert len(read.fold.records.hidden_lines) == 1
    assert len(read.fold.lines.lines) == 1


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
        "nesting-precedence-shallow-v4-id-base-typed-failure",
        "nesting-precedence-shallow-v4-newer-content-order-unsupported-critical",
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
def test_a_finding_decided_before_the_refusal_point_is_not_a_depth_refusal(
    name: str,
    case: dict,
) -> None:
    raw = (gen.P1 / case["input_file"]).read_bytes()
    version = case["read"]["registry_version"]
    assert gen._wrapper_hex(raw, version) == case["read_result"]
    frame = _recorded(case)[-1][1][0][-2][0]
    findings = [_finding(f) for f in frame[-1]]
    expected = case["result"]["frame"]
    assert [f[:2] for f in findings] == [expected["finding"][:2]]
    # The payload is verified, and the frame is opaque with the finding's reason.
    assert frame[5] == [1]
    assert frame[8] == [3, gen._OPAQUE[expected["opaque"]]]
    assert findings[0][2]["position"] == 1
