# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Build the conformance vectors of the nesting bound (P1 6.3a).

The bound is `NESTING_LIMIT` = 1024: the first item at depth 1025 is refused. This
script writes
the entries `nesting-wire` and `nesting-payload` of `vectors/v2/P1`, adds the cases of a
reader
that declares registry version 3 to the entries whose inputs nest a million deep, and
updates
`INDEX.md` and `SHA256SUMS` of the corpus. The expected offsets of the refusals come
from the
closed formulas of `first_refused`, which count depth without the reader under test; the
typed
`read_result` is the output of the Python reader, and the test of this script compares
both.

Usage, from `python/`:

    uv run python scripts/gen_nesting_bound_vectors.py          # write
    uv run python scripts/gen_nesting_bound_vectors.py --check  # write nothing; exit 1
    if stale
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

import cbor2

from _historical import REGISTRY_1, HistoricalSegmentWriter, historical_opener
from gts.v2.budget import UINT_MAX
from gts.v2.content import ContentCapacity, _read_content_raising
from gts.v2.framing import depth_refusal
from gts.v2.header import Header
from gts.v2.read_encoding import encode_file
from gts.v2.rebuild import unit_digest
from gts.v2.typed_file import file_result
from gts.v2.writer import SegmentWriter

CORPUS = Path(__file__).resolve().parents[2] / "vectors" / "v2"
P1 = CORPUS / "P1"
P3 = CORPUS / "P3"
LIMIT = 1024
_READ = {"readers": "second_only", "registry_version": 3}
_COUNTS = {
    "stored_bytes_per_frame": 67108864,
    "decoded_bytes_per_frame": 67108864,
    "labelling_units": UINT_MAX,
    "cryptographic_units": UINT_MAX,
    "labelled_lines": 67108864,
    "decoded_bytes_per_read": 68719476736,
    "items_per_read": 67108864,
    "rebuilt_bytes_per_read": 137438953472,
    "formed_bytes_per_read": 137438953472,
    "labelled_bytes_per_read": 137438953472,
}
_BLOCK: dict[str, int | str] = {**_COUNTS, "access": "whole"}
_CAPACITY = ContentCapacity(
    _COUNTS["stored_bytes_per_frame"],
    _COUNTS["decoded_bytes_per_frame"],
    _COUNTS["decoded_bytes_per_read"],
    _COUNTS["items_per_read"],
    _COUNTS["rebuilt_bytes_per_read"],
    _COUNTS["formed_bytes_per_read"],
    _COUNTS["labelled_lines"],
    _COUNTS["labelled_bytes_per_read"],
    _COUNTS["labelling_units"],
    _COUNTS["cryptographic_units"],
)
_CAPACITY_RECORD = [*_COUNTS.values(), 1]
# Every segment here except the version-specific ones declares registry version 1.
_HEADER = historical_opener(REGISTRY_1)
_ARRAY, _TAG, _MAP = b"\x81", b"\xc1", b"\xa1\x00"
_BREAK_OPEN = b"\x9f"


def chain(kinds: list[bytes], leaf: bytes = b"\x00") -> tuple[bytes, int | None]:
    """Return nested enclosures and the offset of the first item at depth 1025.

    Each element of `kinds` opens one enclosure around the next: an array of one
    element, a tag,
    or a map of one pair whose key is `00` and whose value is the next item. The first
    item at
    depth `LIMIT + 1` is the first byte after the enclosures, which are `LIMIT` deep, or
    the key
    of the last map. The offset is relative to the start of the chain, `None` when no
    item is
    that deep. The count of depth here is the specification's, with no reader involved.
    """
    out = b""
    depth = 1  # the depth of the next item
    refused: int | None = None
    for kind in kinds:
        if depth > LIMIT and refused is None:
            refused = len(out)
        out += kind[:1]
        depth += 1
        if kind == _MAP:
            if depth > LIMIT and refused is None:
                refused = len(out)
            out += kind[1:]
    if depth > LIMIT and refused is None:
        refused = len(out)
    return out + leaf, refused


def _commit_after_header() -> bytes:
    writer = HistoricalSegmentWriter(REGISTRY_1)
    writer.commit()
    return writer.to_bytes()[len(_HEADER) :]


_COMMIT = _commit_after_header()


def _wrapper_hex(raw: bytes, registry_version: int) -> str:
    read = _read_content_raising(
        raw, _CAPACITY, first_and_second=False, registry_version=registry_version
    )
    file = encode_file(file_result(read, raw, _CAPACITY))
    record = [1, registry_version, [], _CAPACITY_RECORD, [1], [[], []], file]
    return cbor2.dumps(record, canonical=True).hex()


_P3_NOTE = (
    "; a reader that declares registry version 3 refuses the frame for its depth "
    "(P1 6.3a), the payload standing deeper than 1024"
)


def p3_case() -> dict:
    """The case of registry version 3 for the binding whose leaf nests 100000 deep."""
    path = P3 / "bindings-leaf-deep.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    recorded = next(
        c for c in document["cases"] if "registry_version" not in c.get("read", {})
    )
    counts = recorded["capacity"]
    capacity = ContentCapacity(
        counts["stored_bytes_per_frame"],
        counts["decoded_bytes_per_frame"],
        counts["decoded_bytes_per_read"],
        counts["items_per_read"],
        counts["rebuilt_bytes_per_read"],
        counts["formed_bytes_per_read"],
        counts["labelled_lines"],
        counts["labelled_bytes_per_read"],
        counts["labelling_units"],
        counts["cryptographic_units"],
    )
    raw = (P3 / recorded["input_file"]).read_bytes()
    read = _read_content_raising(
        raw, capacity, first_and_second=False, registry_version=3
    )
    file = encode_file(file_result(read, raw, capacity))
    wrapper = cbor2.loads(bytes.fromhex(recorded["read_result"]))
    wrapper[1], wrapper[-1] = 3, file
    item = read.wire.segments[1].items[2]  # the bindings frame of the second segment
    return {
        "label": "bounded",
        "input_file": recorded["input_file"],
        "read": dict(_READ),
        "capacity": dict(counts),
        "read_result": cbor2.dumps(wrapper, canonical=True).hex(),
        "result": {
            "frame": {
                "segment": 1,
                "position": 2,
                "opaque": "exceeds_capacity",
                "payload_state": "unchecked",
                "finding": [
                    "exceeds_capacity",
                    "nesting_depth",
                    {
                        "position": 2,
                        "offset": item.offset,
                        "length": item.end - item.offset,
                        "count": LIMIT + 1,
                    },
                ],
            },
            "end": "at_valid_commit",
        },
    }


def _case(label: str, raw: bytes, result: dict, version: int = 3) -> dict:
    return {
        "label": label,
        "input_file": f"nesting-WIRE.{label}.bin",
        "read": {"readers": "second_only", "registry_version": version},
        "capacity": dict(_BLOCK),
        "read_result": _wrapper_hex(raw, version),
        "result": result,
    }


def _refused(offset: int) -> dict:
    return {
        "file": [
            [
                "exceeds_capacity",
                "nesting_depth",
                {"offset": offset, "length": 1, "count": LIMIT + 1},
            ]
        ],
        "end": "not_read",
    }


def _torn(offset: int, length: int) -> dict:
    return {
        "file": [["torn_tail", None, {"offset": offset, "length": length}]],
        "end": "torn",
    }


def wire_entry() -> tuple[dict, dict[str, bytes]]:
    files: dict[str, bytes] = {}
    cases: list[dict] = []
    h = len(_HEADER)

    def add(label: str, raw: bytes, result: dict, version: int = 3) -> None:
        case = _case(label, raw, result, version)
        case["input_file"] = f"nesting-wire.{label}.bin"
        files[case["input_file"]] = raw
        cases.append(case)

    kinds = {"array": _ARRAY, "tag": _TAG, "map": _MAP}
    for name, kind in kinds.items():
        accepted, refused = chain([kind] * (LIMIT - 1))
        assert refused is None
        add(
            f"{name}-1024-accepted",
            _HEADER + accepted + _COMMIT,
            {"file": [], "greatest_depth": LIMIT, "end": "at_valid_commit"},
        )
        full, refused = chain([kind] * LIMIT)
        assert refused is not None
        offset = h + refused
        add(
            f"{name}-1025-refused-with-tail", _HEADER + full + _COMMIT, _refused(offset)
        )
        add(f"{name}-1025-fragment-before", _HEADER + full[:refused], _torn(h, refused))
        add(
            f"{name}-1025-fragment-with",
            _HEADER + full[: refused + 1],
            _refused(offset),
        )
    mixed_kinds = [(_ARRAY, _TAG, _MAP)[i % 3] for i in range(LIMIT)]
    full, refused = chain(mixed_kinds)
    assert refused is not None
    add("mixed-1025-refused", _HEADER + full + _COMMIT, _refused(h + refused))
    accepted, refused = chain(mixed_kinds[: LIMIT - 1])
    assert refused is None
    add(
        "mixed-1024-accepted",
        _HEADER + accepted + _COMMIT,
        {"file": [], "greatest_depth": LIMIT, "end": "at_valid_commit"},
    )
    # An indefinite-length array holds its elements one level down, and its break is no
    # item.
    open_n = _BREAK_OPEN * LIMIT
    add(
        "indefinite-1024-accepted",
        _HEADER + open_n + b"\xff" * LIMIT + _COMMIT,
        {"file": [], "greatest_depth": LIMIT, "end": "at_valid_commit"},
    )
    add(
        "indefinite-1025-refused",
        _HEADER + open_n + _BREAK_OPEN + b"\xff" * (LIMIT + 1) + _COMMIT,
        _refused(h + LIMIT),
    )
    # A malformed item at depth 1025 is refused for its depth and gets no grammar
    # finding.
    prefix = _ARRAY * LIMIT
    add(
        "malformed-at-1025-reserved-byte",
        _HEADER + prefix + b"\x1c" + _COMMIT,
        _refused(h + LIMIT),
    )
    add(
        "malformed-at-1025-empty-map",
        _HEADER + prefix + b"\xa0" + _COMMIT,
        _refused(h + LIMIT),
    )
    # Bytes that cannot be delimited before the refusal point stop the read as
    # undelimitable.
    deep = _ARRAY * 5 + b"\x1c" + _ARRAY * (LIMIT + 100) + b"\x00"
    add(
        "undelimitable-before-refusal",
        _HEADER + deep,
        {
            "file": [["undelimitable_input", None, {"offset": h, "length": len(deep)}]],
            "end": "undelimitable",
        },
    )
    # The first item of the input is refused: no segment, no header.
    first, refused = chain([_ARRAY] * LIMIT)
    assert refused is not None
    add("first-item-refused", first + _COMMIT, _refused(refused))
    # A commit before the top-level item that holds the refusal is decided in full.
    add(
        "commit-before-refusal",
        _HEADER + _COMMIT + full_array(LIMIT) + _COMMIT,
        _refused(h + len(_COMMIT) + LIMIT),
    )
    # A reader of registry version 2 has no bound: the same input reads as an item.
    refused_input, _ = chain([_ARRAY] * LIMIT)
    add(
        "array-1025-reader-version-2",
        _HEADER + refused_input + _COMMIT,
        {"file": [], "end": "at_valid_commit", "note": "no refusal"},
        version=2,
    )
    entry = {
        "name": "nesting-wire",
        "section": "6.3a",
        "status": "built and matches",
        "note": (
            "items nested by arrays, tags, maps and indefinite-length arrays inside "
            "the wire framing of a header-led segment, "
            "read by a reader that declares registry version 3: the item at depth 1024"
            " is read, the first item at depth 1025 ends "
            "the read at its first byte with length 1 and count 1025, a fragment that "
            "ends before that byte is torn_tail, and "
            "the refusal does not depend on the bytes after it; the one case of "
            "registry version 2 reads the same input without a bound"
        ),
        "cases": cases,
    }
    return entry, files


def full_array(depth: int) -> bytes:
    return chain([_ARRAY] * depth)[0]


def _leaf(nest: int, blank: bool) -> bytes:
    """A binding leaf of kind triple nested `nest` deep in its object.

    The innermost leaf is a term, or a blank when `blank` is true.
    """
    inner = cbor2.dumps([2, [bytes(32), b"b"]]) if blank else cbor2.dumps([1, 0])
    term = cbor2.dumps([1, 0])
    out = inner
    for _ in range(nest):
        out = b"\x82\x03\x83" + term + term + out
    return out


def _bindings(leaf: bytes) -> bytes:
    referent = cbor2.dumps([2, bytes(32)])
    return b"\x81\x82" + leaf + referent


def payload_entry() -> tuple[dict, dict[str, bytes]]:
    files: dict[str, bytes] = {}
    cases: list[dict] = []

    def add(label: str, raw: bytes, result: dict) -> None:
        case = _case(label, raw, result)
        case["input_file"] = f"nesting-payload.{label}.bin"
        files[case["input_file"]] = raw
        cases.append(case)

    def segment(
        frame_type: int, content: list, payload: bytes, *, compress: bool = False
    ) -> bytes:
        writer = HistoricalSegmentWriter(REGISTRY_1, compress=compress)
        # The refused payloads are inputs under test: they bypass the writer check.
        writer._append(frame_type, content, payload)
        writer.commit()
        return writer.to_bytes()

    # The deepest item of a binding payload: the list is depth 1, the binding 2, the
    # leaf 3, and each
    # nested triple leaf adds two levels. The innermost term leaf `[1, 0]` puts its
    # integers at 4 + 2n.
    greatest = _bindings(_leaf(510, blank=False))
    refused = _bindings(_leaf(510, blank=True))
    shallower = _bindings(_leaf(509, blank=True))
    offsets = {}
    for name, payload in (
        ("greatest", greatest),
        ("refused", refused),
        ("shallower", shallower),
    ):
        offsets[name] = payload
    accepted = {
        "frame": {"position": 1, "payload_state": "verified"},
        "greatest_depth": LIMIT,
    }
    refusal = {
        "frame": {
            "position": 1,
            "opaque": "exceeds_capacity",
            "payload_state": "unchecked",
            "finding": [
                "exceeds_capacity",
                "nesting_depth",
                {"position": 1, "count": LIMIT + 1},
            ],
        },
        "end": "at_valid_commit",
    }
    plain_greatest = segment(6, [1], greatest)
    plain_refused = segment(6, [1], refused)
    add("plain-1024-accepted", plain_greatest, accepted)
    add("plain-1025-refused", plain_refused, refusal)
    add(
        "plain-1023-accepted",
        segment(6, [1], shallower),
        {**accepted, "greatest_depth": LIMIT - 1},
    )
    add("compressed-1024-accepted", segment(6, [1], greatest, compress=True), accepted)
    add("compressed-1025-refused", segment(6, [1], refused, compress=True), refusal)
    # A binary blob nested like CBOR is no root: nothing walks it and no depth is
    # reported.
    binary = b"\x81" * (LIMIT + 100) + b"\x00"
    writer = HistoricalSegmentWriter(REGISTRY_1)
    writer.append(9, [unit_digest(binary), [1]], binary)
    writer.commit()
    add(
        "binary-blob-no-walk",
        writer.to_bytes(),
        {
            "frame": {"position": 1, "payload_state": "verified"},
            "no_depth_finding": True,
        },
    )
    entry = {
        "name": "nesting-payload",
        "section": "6.3a",
        "status": "built and matches",
        "note": (
            "a bindings frame whose decoded payload is a root of its own, read by a "
            "reader that declares registry version 3: "
            "the list is depth 1 and each nested triple leaf adds two levels, so the "
            "payload with its deepest item at depth 1024 "
            "is read and the one with an item at depth 1025 is a frame opaque with "
            "exceeds_capacity, payload unchecked, and the "
            "finding nesting_depth with the offset and length of the frame on the wire"
            " and count 1025, after which the read "
            "continues and the commit is valid; a compressed payload is measured after"
            " decompression; a blob of binary bytes "
            "nested like CBOR is walked by no reader"
        ),
        "cases": cases,
    }
    return entry, files


def precedence_entry() -> tuple[dict, dict[str, bytes]]:
    """A shallow typed failure before the first item at depth 1025 keeps its finding.

    The decoded payload of a bindings frame is an array of two, an empty first binding
    (`wrong_length` at payload byte 1) and a second binding that holds a chain of
    unary arrays whose scalar stands at depth 1025. A reader of registry version 2 has
    no bound, and a reader of version 3 gives the same finding and no refusal.
    """
    payload = b"\x82\x80" + _ARRAY * (LIMIT - 1) + b"\x00"
    assert depth_refusal(payload) == len(payload) - 1
    writer = HistoricalSegmentWriter(REGISTRY_1)
    # The payload is an input under test: it bypasses the writer check.
    writer._append(6, [2], payload)
    writer.commit()
    raw = writer.to_bytes()
    name = "nesting-precedence-shallow-typed-failure"
    result = {
        "frame": {
            "position": 1,
            "opaque": "malformed",
            "payload_state": "verified",
            "finding": ["malformed_value", "wrong_length", {"position": 1}],
            "no_depth_finding": True,
        },
        "end": "at_valid_commit",
    }
    cases = []
    for version in (2, 3):
        case = _case(f"reader-{version}", raw, result, version)
        case["input_file"] = f"{name}.bin"
        cases.append(case)
    entry = {
        "name": name,
        "section": "6.3a",
        "status": "built and matches",
        "note": (
            "a bindings frame whose decoded payload holds an empty first binding "
            "(`wrong_length` at payload byte 1) before a chain of arrays that puts an "
            "item at depth 1025: a reader of registry version 2 and a reader of "
            "registry version 3 give the same `malformed_value` `wrong_length` at "
            "position 1, the frame opaque with `malformed`, and no `nesting_depth` "
            "refusal, since a typed failure decided before the refusal point stands "
            "(P1 6.3a, shallow findings)"
        ),
        "cases": cases,
    }
    return entry, {f"{name}.bin": raw}


def suppression_precedence_entry() -> tuple[dict, dict[str, bytes]]:
    """A typed failure of a suppression payload keeps its finding before the bound.

    The decoded payload of a suppression frame is the same array of two as the
    bindings vector: an empty first entry (`wrong_length` at payload byte 1, the
    head of the entry that the grammar reads first) before a chain of unary arrays
    that puts an item at depth 1025. A reader of registry version 2 and one of
    version 3 both give the finding and no `nesting_depth` refusal.
    """
    payload = b"\x82\x80" + _ARRAY * (LIMIT - 1) + b"\x00"
    assert depth_refusal(payload) == len(payload) - 1
    writer = HistoricalSegmentWriter(REGISTRY_1)
    # The payload is an input under test: it bypasses the writer check.
    writer._append(7, [2], payload)
    writer.commit()
    raw = writer.to_bytes()
    name = "nesting-precedence-shallow-suppression-typed-failure"
    result = {
        "frame": {
            "position": 1,
            "opaque": "malformed",
            "payload_state": "verified",
            "finding": ["malformed_value", "wrong_length", {"position": 1}],
            "no_depth_finding": True,
        },
        "end": "at_valid_commit",
    }
    cases = []
    for version in (2, 3):
        case = _case(f"reader-{version}", raw, result, version)
        case["input_file"] = f"{name}.bin"
        cases.append(case)
    entry = {
        "name": name,
        "section": "6.3a",
        "status": "built and matches",
        "note": (
            "a suppression frame whose decoded payload holds an empty first entry "
            "(`wrong_length` at payload byte 1) before a chain of arrays that puts an "
            "item at depth 1025: a reader of registry version 2 and a reader of "
            "registry "
            "version 3 give the same `malformed_value` `wrong_length` at position 1, "
            "the frame opaque with `malformed`, and no `nesting_depth` refusal, since "
            "a typed failure decided before the refusal point stands (P1 6.3a, shallow "
            "findings)"
        ),
        "cases": cases,
    }
    return entry, {f"{name}.bin": raw}


def _segment_writer(registry_version: int) -> SegmentWriter:
    """A writer of a segment whose header declares `registry_version`.

    A segment of registry version 3 is current writer output; any other version
    is a stored reader input that the fixture writer rebuilds.
    """
    if registry_version == 3:
        return SegmentWriter()
    return HistoricalSegmentWriter(Header(registry_version=registry_version))


def _typed_precedence_entry(
    name: str,
    frame_type: int,
    content: list,
    payload: bytes,
    noun: str,
    why: str,
    reason: str = "wrong_length",
    at: int | None = 2,
    subject: str = "decoded payload",
    segment_version: int = 1,
    reasons: dict[int, str] | None = None,
    readers: tuple[int, ...] = (2, 3),
) -> tuple[dict, dict[str, bytes]]:
    """A typed failure at payload byte `at` before the first item at depth 1025 stands.

    The payload of every entry made here is a record whose first field fails the
    grammar of its frame type at payload byte `at` and whose later field is a chain of
    unary arrays that puts a scalar at depth 1025. A reader of registry version 2
    has no bound, and a reader of version 3 gives the same finding and no refusal.
    `reasons` gives the reason of each reader's version when it differs (P1 2.7).
    """
    assert depth_refusal(payload) is not None
    writer = _segment_writer(segment_version)
    # The payload is an input under test: it bypasses the writer check.
    writer._append(frame_type, content, payload)
    writer.commit()
    raw = writer.to_bytes()
    where = "in the content record" if at is None else f"at payload byte {at}"
    found = f"the same `malformed_value` `{reason}` at position 1"
    if reasons:
        found = (
            "`malformed_value` at position 1 with `"
            + f"{reasons[2]}` for version 2 and `{reasons[3]}` for version 3"
        )
    cases = []
    for version in readers:
        result = {
            "frame": {
                "position": 1,
                "opaque": "malformed",
                "payload_state": "verified",
                "finding": [
                    "malformed_value",
                    (reasons or {}).get(version, reason),
                    {"position": 1},
                ],
                "no_depth_finding": True,
            },
            "end": "at_valid_commit",
        }
        case = _case(f"reader-{version}", raw, result, version)
        case["input_file"] = f"{name}.bin"
        cases.append(case)
    entry = {
        "name": name,
        "section": "6.3a",
        "status": "built and matches",
        "note": (
            f"{noun} whose {subject} {why} (`{reason}` {where}) "
            "before a chain of arrays that puts an item at depth 1025: a reader of "
            + ("registry version 2 and a reader of " if 2 in readers else "")
            + "registry version 3 give "
            f"{found}, the frame opaque with "
            "`malformed`, and no `nesting_depth` refusal, since a typed failure "
            "decided before the refusal point stands (P1 6.3a, shallow findings)"
        ),
        "cases": cases,
    }
    return entry, {f"{name}.bin": raw}


_CHAIN = _ARRAY * (LIMIT - 1) + b"\x00"


def rows_precedence_entry() -> tuple[dict, dict[str, bytes]]:
    """A quads frame whose first run is an empty array, then a chain."""
    return _typed_precedence_entry(
        "nesting-precedence-shallow-rows-typed-failure",
        2,
        [1, 1],
        b"\x84\x81\x80" + _CHAIN + b"\x80\x80",
        "a quads frame",
        "holds a graph run that is an empty array",
    )


def terms_precedence_entry() -> tuple[dict, dict[str, bytes]]:
    """A terms frame whose first block is an empty array, then a chain."""
    return _typed_precedence_entry(
        "nesting-precedence-shallow-terms-typed-failure",
        1,
        [0, [[1, 1]], 1, 1],
        b"\x82\x81\x80" + _CHAIN,
        "a terms frame",
        "holds a block that is an empty array",
    )


def index_precedence_entry() -> tuple[dict, dict[str, bytes]]:
    """An index frame whose first type run is an empty array, then a chain."""
    return _typed_precedence_entry(
        "nesting-precedence-shallow-index-typed-failure",
        15,
        [0, bytes(32)],
        b"\x86\x81\x80" + _CHAIN + b"\x80" * 4,
        "an index frame",
        "holds a type run that is an empty array",
    )


def unregistered_precedence_entry() -> tuple[dict, dict[str, bytes]]:
    """A quads frame whose graph tag is no code of any version, then a chain.

    The segment is of registry version 1, so the tag 3 (the last graph tag is 2) is
    `unregistered_value` by P2-57 at payload byte 4, before the chain.
    """
    return _typed_precedence_entry(
        "nesting-precedence-shallow-unregistered-typed-failure",
        2,
        [1, 1],
        b"\x84\x81\x82\x81\x03" + _CHAIN + b"\x80\x80",
        "a quads frame in a segment of registry version 1",
        "holds a graph tag that no registry version registers",
        reason="unregistered_value",
        at=4,
    )


def later_version_precedence_entry() -> tuple[dict, dict[str, bytes]]:
    """An index frame of a version 2 segment whose type run names a version 3 code.

    The frame type 19 (`snapshot`) is added by registry version 3, so a segment of
    version 2 does not hold it. A reader of version 3 knows it from a later version
    and finds `forbidden_combination` (P1 2.7(a)); a reader of version 2 knows it from
    none and finds `unregistered_value`. The finding stands before the chain.
    """
    return _typed_precedence_entry(
        "nesting-precedence-shallow-v2-later-frame-type-typed-failure",
        15,
        [0, bytes(32)],
        b"\x86\x81\x82\x13\x00" + _CHAIN + b"\x80" * 4,
        "an index frame in a segment of registry version 2",
        "holds a type run whose frame type 19 only registry version 3 adds",
        reason="forbidden_combination",
        at=3,
        segment_version=2,
        reasons={2: "unregistered_value", 3: "forbidden_combination"},
    )


def v2_graph_tag_entry() -> tuple[dict, dict[str, bytes]]:
    """A quads frame of a version 2 segment whose graph tag 3 no version registers."""
    return _typed_precedence_entry(
        "nesting-precedence-shallow-v2-graph-tag-typed-failure",
        2,
        [1, 1],
        b"\x84\x81\x82\x81\x03" + _CHAIN + b"\x80\x80",
        "a quads frame in a segment of registry version 2",
        "holds a graph tag that no registry version registers",
        reason="unregistered_value",
        at=4,
        segment_version=2,
    )


def v3_graph_tag_entry() -> tuple[dict, dict[str, bytes]]:
    """A quads frame of a version 3 segment whose graph tag 3 no version registers.

    Only a reader of registry version 3 reads a segment of version 3 as its own.
    """
    return _typed_precedence_entry(
        "nesting-precedence-shallow-v3-graph-tag-typed-failure",
        2,
        [1, 1],
        b"\x84\x81\x82\x81\x03" + _CHAIN + b"\x80\x80",
        "a quads frame in a segment of registry version 3",
        "holds a graph tag that no registry version registers",
        reason="unregistered_value",
        at=4,
        segment_version=3,
        readers=(3,),
    )


def v2_term_kind_entry() -> tuple[dict, dict[str, bytes]]:
    """A terms frame of a version 2 segment whose block kind 8 no version registers."""
    return _typed_precedence_entry(
        "nesting-precedence-shallow-v2-term-kind-typed-failure",
        1,
        [0, [[1, 1]], 1, 1],
        b"\x82\x81\x82\x08" + _CHAIN,
        "a terms frame in a segment of registry version 2",
        "holds a block kind that no registry version registers",
        reason="unregistered_value",
        at=3,
        segment_version=2,
    )


def v2_frame_type_entry() -> tuple[dict, dict[str, bytes]]:
    """An index in a version 2 segment with certification type 20 from version 3."""
    return _typed_precedence_entry(
        "nesting-precedence-shallow-v2-frame-type-typed-failure",
        15,
        [0, bytes(32)],
        b"\x86\x81\x82\x14\x00" + _CHAIN + b"\x80" * 4,
        "an index frame in a segment of registry version 2",
        "holds certification type 20, registered in version 3",
        reason="unregistered_value",
        at=3,
        segment_version=2,
        reasons={2: "unregistered_value", 3: "forbidden_combination"},
    )


def v2_content_order_entry() -> tuple[dict, dict[str, bytes]]:
    """A quads frame of a version 2 segment with content order 3, in no version."""
    return _typed_precedence_entry(
        "nesting-precedence-shallow-v2-content-order-typed-failure",
        2,
        [3, 1],
        b"\x84\x81\x82\x81\x01" + _CHAIN + b"\x80\x80",
        "a quads frame in a segment of registry version 2",
        "holds an order code that no registry version registers",
        reason="unregistered_value",
        at=None,
        subject="content record",
        segment_version=2,
    )


def unsupported_version_entry() -> tuple[dict, dict[str, bytes]]:
    """A quads frame of a segment above the reader's version keeps its depth refusal.

    The segment declares registry version 4 and the reader version 3, so the graph tag
    3 is a value the reader does not know and nothing is malformed for being unknown
    (P1 2.7(b)). It is no typed failure, so it does not stand before the refusal: the
    frame is refused for the depth of its payload (P1 6.3a).
    """
    name = "nesting-precedence-shallow-unsupported-version-depth-refusal"
    payload = b"\x84\x81\x82\x81\x03" + _CHAIN + b"\x80\x80"
    assert depth_refusal(payload) is not None
    writer = _segment_writer(4)
    # The payload is an input under test: it bypasses the writer check.
    writer._append(2, [1, 1], payload)
    writer.commit()
    raw = writer.to_bytes()
    item = (
        _read_content_raising(
            raw, _CAPACITY, first_and_second=False, registry_version=3
        )
        .wire.segments[0]
        .items[1]
    )
    result = {
        "frame": {
            "position": 1,
            "opaque": "exceeds_capacity",
            "payload_state": "unchecked",
            "finding": [
                "exceeds_capacity",
                "nesting_depth",
                {
                    "position": 1,
                    "offset": item.offset,
                    "length": item.end - item.offset,
                    "count": LIMIT + 1,
                },
            ],
        },
        "end": "at_valid_commit",
    }
    case = _case("reader-3", raw, result, 3)
    case["input_file"] = f"{name}.bin"
    entry = {
        "name": name,
        "section": "6.3a",
        "status": "built and matches",
        "note": (
            "a quads frame in a segment of registry version 4 whose decoded payload "
            "holds a graph tag that the reader of registry version 3 does not know "
            "(tag 3) before a chain of arrays that puts an item at depth 1025: a "
            "segment above the reader's version has no malformed value for being "
            "unknown (P1 2.7(b)), so the value is no typed failure and the frame is "
            "refused for its depth with `exceeds_capacity` `nesting_depth` at "
            "position 1 (P1 6.3a, shallow findings)"
        ),
        "cases": [case],
    }
    return entry, {f"{name}.bin": raw}


def deep_cases() -> dict[str, list[dict]]:
    """The cases of registry version 3 for the vectors that nest a million deep."""
    out: dict[str, list[dict]] = {}
    for name, labels in (
        ("ser-deep-list", ("array-00", "array-a0")),
        ("torn-deep", ("",)),
        ("delimited-deep", ("array", "tag", "map")),
        ("undelimitable-deep", ("",)),
    ):
        document = json.loads((P1 / f"{name}.json").read_text(encoding="utf-8"))
        cases = []
        for case in document["cases"]:
            if (
                case["label"] not in labels
                or case.get("read", {}).get("registry_version") == 3
            ):
                continue
            raw = _load(P1 / case["input_file"])
            new = {
                "label": f"{case['label']}-bounded" if case["label"] else "bounded",
                "input_file": case["input_file"],
                "read": dict(_READ),
                "capacity": dict(case.get("capacity", _BLOCK)),
            }
            read = _read_content_raising(
                raw, _CAPACITY, first_and_second=False, registry_version=3
            )
            refused = read.wire.depth_refusal
            assert refused is not None, case["input_file"]
            if "read_result" in case:
                new["read_result"] = _wrapper_hex(raw, 3)
            new["result"] = _refused(refused)
            cases.append(new)
        out[name] = cases
    return out


def _load(path: Path) -> bytes:
    if path.is_file():
        return path.read_bytes()
    import zstandard

    return zstandard.ZstdDecompressor().decompress(
        path.with_suffix(".bin.zst").read_bytes(), max_output_size=1 << 32
    )


_NOTES = {
    "ser-deep-list": (
        "1000000 heads 81 in the content of a frame of type 99 (critical false), "
        "registry_version 2, reader 1; "
        "a reader that declares registry version 1 or 2 gives the same result at every"
        " depth, and a reader that declares "
        "registry version 3 refuses the item at depth 1025 (P1 6.3a)"
    ),
    "torn-deep": (
        "a reader that declares registry version 1 or 2 finds the item torn; a "
        "reader that declares registry version 3 refuses it at depth 1025 (P1 "
        "6.3a)"
    ),
    "delimited-deep": (
        "a reader that declares registry version 1 or 2 delimits the item at "
        "any depth; a reader that declares registry version 3 refuses it at "
        "depth 1025 (P1 6.3a)"
    ),
    "undelimitable-deep": (
        "a reader that declares registry version 1 or 2 reaches the byte that "
        "cannot be delimited; a reader that declares registry version 3 refuses"
        " the item at depth 1025 first (P1 6.3a)"
    ),
}


def _dump(document: dict) -> str:
    return json.dumps(document, indent=1, ensure_ascii=False) + "\n"


def build() -> tuple[dict[Path, bytes], list[str]]:
    """Return every file to write, and the INDEX rows of the new entries."""
    out: dict[Path, bytes] = {}
    rows: list[str] = []
    for entry_factory in (
        wire_entry,
        payload_entry,
        precedence_entry,
        suppression_precedence_entry,
        rows_precedence_entry,
        terms_precedence_entry,
        index_precedence_entry,
        unregistered_precedence_entry,
        later_version_precedence_entry,
        v2_graph_tag_entry,
        v3_graph_tag_entry,
        v2_term_kind_entry,
        v2_frame_type_entry,
        v2_content_order_entry,
        unsupported_version_entry,
    ):
        entry, files = entry_factory()
        for name, raw in files.items():
            out[P1 / name] = raw
        out[P1 / f"{entry['name']}.json"] = _dump(entry).encode()
        rows.append(f"| `{entry['name']}` | {entry['status']} | {entry['note']} |")
    for name, cases in deep_cases().items():
        path = P1 / f"{name}.json"
        document = json.loads(path.read_text(encoding="utf-8"))
        document["cases"] = [
            c
            for c in document["cases"]
            if c.get("read", {}).get("registry_version") != 3
        ]
        document["cases"].extend(cases)
        document["note"] = _NOTES[name]
        out[path] = _dump(document).encode()
    path = P3 / "bindings-leaf-deep.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    document["cases"] = [
        c for c in document["cases"] if c.get("read", {}).get("registry_version") != 3
    ]
    document["cases"].append(p3_case())
    if _P3_NOTE not in document["note"]:
        document["note"] += _P3_NOTE
    out[path] = _dump(document).encode()
    return out, rows


def _sums(changed: dict[Path, bytes]) -> bytes:
    path = CORPUS / "SHA256SUMS"
    entries = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        digest, name = line.split("  ", 1)
        entries[name] = digest
    for file, raw in changed.items():
        entries[file.relative_to(CORPUS).as_posix()] = hashlib.sha256(raw).hexdigest()
    # A shallow-nesting vector that is no longer built is retired with its checksum.
    built = {file.relative_to(CORPUS).as_posix() for file in changed}
    for name in [
        name
        for name in entries
        if name.startswith("P1/nesting-precedence-shallow-") and name not in built
    ]:
        del entries[name]
    return "".join(f"{entries[name]}  {name}\n" for name in sorted(entries)).encode()


def _index(rows: list[str]) -> bytes:
    path = P1 / "INDEX.md"
    lines = path.read_text(encoding="utf-8").splitlines()
    kept = [
        line
        for line in lines
        if not line.startswith(
            (
                "| `nesting-wire`",
                "| `nesting-payload`",
                # The generator owns every row of this family: a retired name goes.
                "| `nesting-precedence-shallow-",
                "Totals:",
            )
        )
    ]
    deep = {
        "ser-deep-list": "ser-deep-list",
        "torn-deep": "torn-deep",
        "delimited-deep": "delimited-deep",
        "undelimitable-deep": "undelimitable-deep",
    }
    rebuilt = []
    for line in kept:
        for name in deep:
            if line.startswith(f"| `{name}` |"):
                line = f"| `{name}` | built and matches | {_NOTES[name]} |"
        rebuilt.append(line)
    while rebuilt and not rebuilt[-1]:
        rebuilt.pop()
    rebuilt.extend(rows)
    built = sum(
        1
        for line in rebuilt
        if line.startswith("| `") and "| built and matches |" in line
    )
    derived = sum(
        1
        for line in rebuilt
        if line.startswith("| `") and "| derived from the text |" in line
    )
    rebuilt.extend(
        [
            "",
            f"Totals: built and matches: {built}; derived from the text: {derived} "
            f"({built + derived} entries).",
        ]
    )
    return ("\n".join(rebuilt) + "\n").encode()


def _p3_index() -> bytes:
    path = P3 / "INDEX.md"
    lines = path.read_text(encoding="utf-8").splitlines()
    out = []
    for line in lines:
        if line.startswith("| `bindings-leaf-deep` |") and _P3_NOTE not in line:
            line = line.rstrip(" |") + _P3_NOTE + " |"
        out.append(line)
    return ("\n".join(out) + "\n").encode()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--check", action="store_true", help="write nothing; exit 1 if a file is stale"
    )
    args = parser.parse_args(argv)
    files, rows = build()
    files[P1 / "INDEX.md"] = _index(rows)
    files[P3 / "INDEX.md"] = _p3_index()
    files[CORPUS / "SHA256SUMS"] = _sums(
        {p: b for p, b in files.items() if p.name != "SHA256SUMS"}
    )
    stale = [p for p, raw in files.items() if not p.is_file() or p.read_bytes() != raw]
    if args.check:
        for path in stale:
            print("stale:", path.relative_to(CORPUS))
        return 1 if stale else 0
    for path in stale:
        path.write_bytes(files[path])
        print("wrote:", path.relative_to(CORPUS))
    return 0


if __name__ == "__main__":
    sys.exit(main())
