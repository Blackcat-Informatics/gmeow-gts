# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Build the conformance vectors of the nesting bound (P1 6.3a).

The bound is `NESTING_LIMIT` = 1024: the first item at depth 1025 is refused, in a
segment of any declared registry version. This script writes the entries
`nesting-wire`, `nesting-payload` and `nesting-precedence-*` of `vectors/v2/P1` and the
entry `p8-nesting-depth` of `vectors/v2/P8` (the two roots of a sealed frame), writes
the cases of a reader that declares registry version 3 for the entries whose inputs
nest a million deep and for `P3/bindings-leaf-deep`, and updates `INDEX.md` and
`SHA256SUMS` of the corpus. The expected offsets of the refusals come
from the
closed formulas of `first_refused`, which count depth without the reader under test; the
typed
`read_result` is the output of the Python reader, and the test of this script compares
both. The sealed cases state every expected field from P8 7.2 and P1 6.3a, and the
script refuses to write a `read_result` that differs from it.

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
from gts.v2.frame import _identifier, _payload_digest
from gts.v2.framing import depth_refusal
from gts.v2.header import Header
from gts.v2.read_encoding import encode_file
from gts.v2.rebuild import unit_digest
from gts.v2.rows import QuadRow, encode_rows
from gts.v2.sealed import SealingInput, SegmentKey
from gts.v2.terms import (
    BlankTerm,
    IriTerm,
    LiteralTerm,
    TripleTerm,
    encode_terms,
)
from gts.v2.typed_file import file_result
from gts.v2.writer import SegmentWriter
from state_release import _Segment

CORPUS = Path(__file__).resolve().parents[2] / "vectors" / "v2"
P1 = CORPUS / "P1"
P3 = CORPUS / "P3"
P8 = CORPUS / "P8"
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
    "two segments that declare registry version 1, the first holding the blank "
    "term b, the second a binding whose leaf is of kind triple nested 100000 deep "
    "in its object, the innermost leaf the subject of kind blank naming b, read "
    "with labelled_bytes_per_read 1000: a reader refuses the bindings frame for "
    "its depth (P1 6.3a), the payload standing deeper than 1024, whatever version "
    "the segment declares, and the read continues to the valid commit; and two "
    "segments of registry version 3, the first holding a quad whose object is a triple "
    "term nested 509 deep around the blank term b, the second a binding whose leaf "
    "names that triple term and a suppression entry of kind quad that names that quad, "
    "each innermost leaf of kind blank naming b: the deepest item stands at depth 1023 "
    "in the binding, where every leaf of kind triple holds a blank leaf and so the "
    "deepest item is at an odd depth, and at depth 1024 in the entry; both frames are "
    "folded with no finding, the binding resolves and the entry hides the quad"
)
_LEAF_NEST = 509


def _folded_leaf_segments() -> tuple[bytes, bytes, bytes]:
    """The file of the leaves at the bound, and its binding and suppression payloads."""
    first = SegmentWriter()
    terms: list[IriTerm | LiteralTerm | BlankTerm | TripleTerm]
    terms = [IriTerm(b"urn:a"), BlankTerm(b"b")]
    terms += [TripleTerm(0, 0, 1 + n) for n in range(_LEAF_NEST)]
    named = first.append(1, *encode_terms(terms))
    first.append(*encode_rows([QuadRow(0, 0, 1 + _LEAF_NEST)]))
    first.commit()
    leaf = cbor2.dumps([2, [named, b"b"]])
    term = cbor2.dumps([1, 0])
    for _ in range(_LEAF_NEST):
        leaf = b"\x82\x03\x83" + term + term + leaf
    # list 1, binding 2, leaf 3; a quad entry puts its object leaf one level deeper.
    binding = b"\x81\x82" + leaf + cbor2.dumps([2, named])
    entry = b"\x81\x82\x02\x84" + term + term + leaf + b"\x81\x01"
    second = SegmentWriter()
    second.append(1, *encode_terms(terms[:1]))
    second.append(6, [1], binding)
    second.append(7, [1], entry)
    second.commit()
    return first.to_bytes() + second.to_bytes(), binding, entry


def p3_folded_case() -> tuple[dict, bytes]:
    """The deepest leaves of a binding and of an entry that the bound admits."""
    raw, binding, entry = _folded_leaf_segments()
    assert depth_refusal(binding, LIMIT - 1) is None
    assert depth_refusal(binding, LIMIT - 2) is not None
    assert depth_refusal(entry) is None
    assert depth_refusal(entry, LIMIT - 1) is not None
    folded: dict[str, object] = {
        "opaque": None,
        "payload_state": "verified",
        "findings": [],
    }
    result = {
        "frames": [
            {"segment": 1, "position": 2, **folded, "greatest_depth": LIMIT - 1},
            {"segment": 1, "position": 3, **folded, "greatest_depth": LIMIT},
        ],
        # The entry hides the one RDF line, so no `suppression_unmatched` is made.
        "visible_rdf_lines": 0,
        "end": "at_valid_commit",
    }
    case = _case("leaf-1024-folded", raw, result, 3)
    case["input_file"] = "bindings-leaf-deep.leaf-1024-folded.bin"
    return case, raw


def p3_case() -> dict:
    """The case for the binding whose leaf nests 100000 deep, read at version 3.

    Its input declares registry version 1, and the reader refuses the frame for its
    depth as in a segment of version 3 (P1 6.3a).
    """
    path = P3 / "bindings-leaf-deep.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    recorded = next(c for c in document["cases"] if c["label"] == "bounded")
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

    def add(label: str, raw: bytes, result: dict) -> None:
        case = _case(label, raw, result)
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
    # The same refusal in a segment that declares registry version 3.
    current = SegmentWriter()
    opener = current.to_bytes()
    current.commit()
    commit = current.to_bytes()[len(opener) :]
    add(
        "array-1025-refused-version-3",
        opener + full_array(LIMIT) + commit,
        _refused(len(opener) + LIMIT),
    )
    entry = {
        "name": "nesting-wire",
        "section": "6.3a",
        "status": "built and matches",
        "note": (
            "items nested by arrays, tags, maps and indefinite-length arrays inside "
            "the wire framing of a header-led segment that declares registry version "
            "1, or 3 in the case named for it, read by a reader that declares "
            "registry version 3: the item at depth "
            "1024 is read, the first item at depth 1025 ends "
            "the read at its first byte with length 1 and count 1025, a fragment that "
            "ends before that byte is torn_tail, and "
            "the refusal does not depend on the bytes after it or on the declared "
            "version of the segment"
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
    # The record `[1, body]` stands at depth 1 and its body at depth 2.
    snapshot = b"\x82\x01" + full_array(LIMIT - 1)
    assert depth_refusal(snapshot) == len(snapshot) - 1
    current = SegmentWriter()
    current._append(19, [], snapshot)
    current.commit()
    add("snapshot-1025-refused", current.to_bytes(), refusal)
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
            " decompression; a snapshot frame of a version 3 segment, whose body nests "
            "to the bound and no deeper, is refused in the same way; a blob of binary "
            "bytes nested like CBOR is walked by no reader"
        ),
        "cases": cases,
    }
    return entry, files


def precedence_entry() -> tuple[dict, dict[str, bytes]]:
    """A shallow typed failure before the first item at depth 1025 keeps its finding.

    The decoded payload of a bindings frame is an array of two, an empty first binding
    (`wrong_length` at payload byte 1) and a second binding that holds a chain of
    unary arrays whose scalar stands at depth 1025. A reader of registry version 2 and
    one of version 3 give the same finding and no refusal.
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
    and one of version 3 give the same finding and no refusal.
    `reasons` gives the reason of each reader's version when it differs (P1 2.7).
    """
    assert depth_refusal(payload) is not None
    writer = _segment_writer(segment_version)
    # The payload is an input under test: it bypasses the writer check.
    writer._append(frame_type, content, payload)
    writer.commit()
    raw = writer.to_bytes()
    where = "in the content record" if at is None else f"at payload byte {at}"
    # One reader gives its finding; two readers give the same one.
    verb = "give" if len(readers) > 1 else "gives"
    same = "the same " if len(readers) > 1 else ""
    found = f"{same}`malformed_value` `{reason}` at position 1"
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
            + f"registry version 3 {verb} "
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


# A block tag that no registry version registers, then a chain: in a segment above
# the reader's version the tag is no typed failure, so the payload alone is refused
# for depth.
_DEEP_TERMS = b"\x82\x81\x82\x18\x63" + _CHAIN
# The same for the graph tag 3 of a row payload.
_DEEP_ROWS = b"\x84\x81\x82\x81\x03" + _CHAIN + b"\x80\x80"


def v4_id_base_entry() -> tuple[dict, dict[str, bytes]]:
    """A terms frame whose `id_base` is wrong, then a payload refused for its depth.

    `id_base` is a value of the content record, which P3 1.4 judges in step 1, before
    the payload of step 2. The frame is the first of its segment, so the base is 0.
    """
    return _typed_precedence_entry(
        "nesting-precedence-shallow-v4-id-base-typed-failure",
        1,
        [7, [[1, 1]], 1, 1],
        _DEEP_TERMS,
        "a terms frame in a segment of registry version 4",
        "states the `id_base` 7 where the segment holds no term",
        reason="inconsistent_counts",
        at=None,
        subject="content record",
        segment_version=4,
        readers=(3,),
    )


def v4_newer_content_order_entry() -> tuple[dict, dict[str, bytes]]:
    """A quads frame whose content order the reader does not hold, then a deep payload.

    The segment declares registry version 4 and the reader version 3, so the order 9 is
    a value of a newer version. P3 1.4 judges it at the place of its field in step 1,
    with the outcome of P2-62, before the payload of step 2.
    """
    name = "nesting-precedence-shallow-v4-newer-content-order-unsupported-critical"
    assert depth_refusal(_DEEP_ROWS) is not None
    writer = _segment_writer(4)
    # The content and the payload are inputs under test: they bypass the writer check.
    writer._append(2, [9, 1], _DEEP_ROWS)
    writer.commit()
    raw = writer.to_bytes()
    result = {
        "frame": {
            "position": 1,
            "opaque": "unsupported_critical",
            "payload_state": "verified",
            "finding": [
                "unsupported_critical",
                None,
                {"subject": [2, 2], "position": 1},
            ],
            "no_depth_finding": True,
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
            "a quads frame in a segment of registry version 4 whose content record "
            "holds the order 9, which the reader of registry version 3 does not know, "
            "before a chain of arrays that puts an item of the payload at depth 1025: "
            "the value is judged at the place of its field, before the payload "
            "(P3 1.4, step 1), so the frame gives `unsupported_critical` at position "
            "1, is opaque with `unsupported_critical`, and has no `nesting_depth` "
            "refusal"
        ),
        "cases": [case],
    }
    return entry, {f"{name}.bin": raw}


# A graph run that is an empty array fails the grammar of a row payload, then a chain.
_SHALLOW_ROWS = b"\x84\x81\x80" + _CHAIN + b"\x80\x80"


def _uninterpreted_entry(
    name: str,
    segment_version: int,
    frames: list[tuple[list, bytes]],
    broken: bool,
    note: str,
) -> tuple[dict, dict[str, bytes]]:
    """A quads frame whose content is not interpreted keeps its depth refusal.

    No rule of the part is judged for a frame whose link is broken or that stands
    after a stop, so no typed finding stands before the refusal (P1 6.3a, SHALLOW
    FINDINGS). The refused frame is the last of `frames`; when `broken` is set it is
    linked to a predecessor that the segment does not hold.
    """
    writer = _segment_writer(segment_version)
    for content, payload in frames[:-1]:
        writer._append(2, content, payload)
    if broken:
        writer._head = bytes(32)
    content, payload = frames[-1]
    assert depth_refusal(payload) is not None
    writer._append(2, content, payload)
    writer.commit()
    raw = writer.to_bytes()
    position = len(frames)
    read = _read_content_raising(
        raw, _CAPACITY, first_and_second=False, registry_version=3
    )
    item = read.wire.segments[0].items[position]
    span = {
        "position": position,
        "offset": item.offset,
        "length": item.end - item.offset,
    }
    depth = ["exceeds_capacity", "nesting_depth", {**span, "count": LIMIT + 1}]
    result = {
        "frame": {
            "position": position,
            # P2-30: `chain_break` and `stopped` stand before `exceeds_capacity`.
            "opaque": "chain_break" if broken else "stopped",
            "link": "broken" if broken else "linked",
            "payload_state": "unchecked",
            "findings": [["chain_break", None, span], depth] if broken else [depth],
        },
        # P7 1.3, INTEGRITY: a broken link damages the segment, and an unchecked
        # payload alone does not.
        "integrity": "damaged" if broken else "intact_unchecked",
        "end": "at_valid_commit",
    }
    case = _case("reader-3", raw, result, 3)
    case["input_file"] = f"{name}.bin"
    entry = {
        "name": name,
        "section": "6.3a",
        "status": "built and matches",
        "note": note,
        "cases": [case],
    }
    return entry, {f"{name}.bin": raw}


def broken_link_payload_entry() -> tuple[dict, dict[str, bytes]]:
    """A broken quads frame whose payload fails its grammar before the deep item."""
    return _uninterpreted_entry(
        "nesting-precedence-shallow-broken-link-typed-failure-depth-refusal",
        3,
        [([1, 1], _SHALLOW_ROWS)],
        True,
        "a quads frame with a broken link in a segment of registry version 3 whose "
        "payload holds a graph run that is an empty array before a chain of arrays "
        "that puts an item at depth 1025: the content of the frame is not "
        "interpreted, so no typed finding is made and the refusal stands (P1 6.3a, "
        "shallow findings): `chain_break` and `exceeds_capacity` `nesting_depth` at "
        "position 1, the payload `unchecked`, the frame opaque with `chain_break`",
    )


def broken_link_content_entry() -> tuple[dict, dict[str, bytes]]:
    """A broken quads frame whose `row_count` is 0, with a deep payload."""
    return _uninterpreted_entry(
        "nesting-precedence-shallow-broken-link-content-value-depth-refusal",
        4,
        [([1, 0], _DEEP_ROWS)],
        True,
        "a quads frame with a broken link in a segment of registry version 4 whose "
        "content record has the `row_count` 0 and whose payload holds an item at "
        "depth 1025 after a graph tag that the reader of registry version 3 does not "
        "know: no value of the content record is judged for the frame, so the "
        "refusal stands (P1 6.3a, shallow findings): `chain_break` and "
        "`exceeds_capacity` `nesting_depth` at position 1, the payload `unchecked`, "
        "the frame opaque with `chain_break`",
    )


def stopped_fold_entry() -> tuple[dict, dict[str, bytes]]:
    """A quads frame after a stopped fold whose payload fails before the deep item."""
    _, _, rows = encode_rows([QuadRow(1, 2, 1)])
    return _uninterpreted_entry(
        "nesting-precedence-shallow-stopped-fold-typed-failure-depth-refusal",
        4,
        [([9, 1], rows), ([1, 1], _SHALLOW_ROWS)],
        False,
        "a segment of registry version 4 whose first quads frame has the content "
        "order 9, which the reader of registry version 3 does not know, so the fold "
        "stops with `unsupported_critical`; the payload of the second quads frame "
        "holds a graph run that is an empty array before a chain of arrays that puts "
        "an item at depth 1025: the content of a frame after the stop is not "
        "interpreted, so the refusal stands (P1 6.3a, shallow findings): "
        "`exceeds_capacity` `nesting_depth` at position 2, the payload `unchecked`, "
        "the frame opaque with `stopped`",
    )


def malformed_envelope_entry() -> tuple[dict, dict[str, bytes]]:
    """A quads frame with a wrong `critical` whose payload holds an item at depth 1025.

    A field rule of P1 3.1 gives the frame its `malformed_value`, so no rule of the
    part is judged for it and the depth refusal stands beside that finding.
    """
    name = "nesting-precedence-shallow-malformed-envelope-depth-refusal"
    writer = SegmentWriter()
    fields = b"".join(
        cbor2.dumps(field)
        for field in (
            2,
            False,
            False,
            [1, 1],
            len(_SHALLOW_ROWS),
            _payload_digest(_SHALLOW_ROWS),
        )
    )
    identifier = _identifier(writer._head, fields)
    frame = (
        b"\x8b\x02"
        + fields
        + b"".join(cbor2.dumps(v) for v in ([1], _SHALLOW_ROWS, identifier, []))
    )
    offset = len(writer.to_bytes())
    writer._range.append(identifier)
    writer._head = identifier
    writer._items.append(frame)
    writer.commit()
    raw = writer.to_bytes()
    span = {"position": 1, "offset": offset, "length": len(frame)}
    result = {
        "frame": {
            "position": 1,
            # P2-30: `malformed` stands before `exceeds_capacity`.
            "opaque": "malformed",
            "link": "linked",
            "payload_state": "unchecked",
            "findings": [
                ["malformed_value", "forbidden_combination", span],
                ["exceeds_capacity", "nesting_depth", {**span, "count": LIMIT + 1}],
            ],
        },
        # P7 1.3, INTEGRITY: an item that carries `malformed_value` damages the segment.
        "integrity": "damaged",
        "end": "at_valid_commit",
    }
    case = _case("reader-3", raw, result, 3)
    case["input_file"] = f"{name}.bin"
    entry = {
        "name": name,
        "section": "6.3a",
        "status": "built and matches",
        "note": (
            "a quads frame of a version 3 segment whose `critical` is false, against "
            "the registry column of its type, and whose payload holds a graph run that "
            "is an empty array before a chain of arrays that puts an item at depth "
            "1025: the field rule gives the frame `malformed_value` "
            "`forbidden_combination`, so no rule of the part is judged for it and the "
            "refusal stands beside that finding (P1 6.3a, shallow findings): "
            "`exceeds_capacity` `nesting_depth` at position 1, the payload "
            "`unchecked`, the frame opaque with `malformed`"
        ),
        "cases": [case],
    }
    return entry, {f"{name}.bin": raw}


def newer_payload_value_entry() -> tuple[dict, dict[str, bytes]]:
    """A quads payload with an unknown graph tag, a typed failure and a deep item.

    The segment declares registry version 4 and the reader version 3, so the graph tag
    9 is no typed failure (P1 2.7). No typed finding is made for an item that follows
    it, and the refusal of the later item at depth 1025 stands.
    """
    name = "nesting-precedence-shallow-v4-newer-payload-value-depth-refusal"
    payload = b"\x84\x81\x82\x81\x09\x80" + _CHAIN + b"\x80\x80"
    assert depth_refusal(payload) is not None
    writer = _segment_writer(4)
    offset = len(writer.to_bytes())
    # The payload is an input under test: it bypasses the writer check.
    writer._append(2, [1, 1], payload)
    length = len(writer.to_bytes()) - offset
    writer.commit()
    raw = writer.to_bytes()
    span = {"position": 1, "offset": offset, "length": length}
    depth = ["exceeds_capacity", "nesting_depth", {**span, "count": LIMIT + 1}]
    result = {
        "frame": {
            "position": 1,
            "opaque": "exceeds_capacity",
            "link": "linked",
            "payload_state": "unchecked",
            "findings": [depth],
        },
        "integrity": "intact_unchecked",
        "end": "at_valid_commit",
    }
    case = _case("reader-3", raw, result, 3)
    case["input_file"] = f"{name}.bin"
    entry = {
        "name": name,
        "section": "6.3a",
        "status": "built and matches",
        "note": (
            "a quads frame in a segment of registry version 4 whose payload holds the "
            "graph tag 9, which the reader of registry version 3 does not know, then "
            "an empty array where the row count of the run stands, then a chain of "
            "arrays that puts an item at depth 1025: the tag is no typed failure, no "
            "typed finding is made for an item that follows it, and the refusal stands "
            "(P1 6.3a, shallow findings): `exceeds_capacity` `nesting_depth` at "
            "position 1, the payload `unchecked`, the frame opaque with "
            "`exceeds_capacity`"
        ),
        "cases": [case],
    }
    return entry, {f"{name}.bin": raw}


def later_type_entry() -> tuple[dict, dict[str, bytes]]:
    """A `summary` frame of a version 2 segment whose payload nests too deep.

    Registry version 3 adds the type 22. A reader of version 3 holds it, so the payload
    is a CBOR root whatever version the segment declares, and the type itself is
    `malformed_value` `forbidden_combination` (P1 2.7, case (a)).
    """
    name = "nesting-precedence-shallow-v2-later-type-depth-refusal"
    payload = b"\x81\x83\x01\x01" + _CHAIN
    assert depth_refusal(payload) is not None
    writer = _segment_writer(2)
    fields = b"".join(
        cbor2.dumps(field)
        for field in (
            22,
            False,
            False,
            [0, 1],
            len(payload),
            _payload_digest(payload),
        )
    )
    identifier = _identifier(writer._head, fields)
    frame = (
        b"\x8b\x02"
        + fields
        + b"".join(cbor2.dumps(v) for v in ([1], payload, identifier, []))
    )
    offset = len(writer.to_bytes())
    writer._range.append(identifier)
    writer._head = identifier
    writer._items.append(frame)
    writer.commit()
    raw = writer.to_bytes()
    span = {"position": 1, "offset": offset, "length": len(frame)}
    result = {
        "frame": {
            "position": 1,
            # P2-30: `malformed` stands before `exceeds_capacity`.
            "opaque": "malformed",
            "link": "linked",
            "payload_state": "unchecked",
            "findings": [
                ["malformed_value", "forbidden_combination", span],
                ["exceeds_capacity", "nesting_depth", {**span, "count": LIMIT + 1}],
            ],
        },
        # P7 1.3, INTEGRITY: an item that carries `malformed_value` damages the segment.
        "integrity": "damaged",
        "end": "at_valid_commit",
    }
    case = _case("reader-3", raw, result, 3)
    case["input_file"] = f"{name}.bin"
    entry = {
        "name": name,
        "section": "6.3a",
        "status": "built and matches",
        "note": (
            "a frame of type 22 (`summary`), which registry version 3 adds, in a "
            "segment of registry version 2, whose payload holds an item at depth 1025: "
            "the reader of registry version 3 holds the type, so the payload is a CBOR "
            "root whatever version the segment declares (P1 6.3a, roots and depth); "
            "the type gives `malformed_value` `forbidden_combination` at position 1, "
            "no rule of the part is judged and the refusal stands beside that finding: "
            "`exceeds_capacity` `nesting_depth`, the payload `unchecked`, the frame "
            "opaque with `malformed`"
        ),
        "cases": [case],
    }
    return entry, {f"{name}.bin": raw}


def _settled_frame_entry(
    name: str,
    writer: SegmentWriter,
    frame: bytes,
    opaque: str,
    state: str,
    finding: list,
    note: str,
) -> tuple[dict, dict[str, bytes]]:
    """A frame at position 1 whose one finding leaves no depth refusal beside it."""
    writer.commit()
    raw = writer.to_bytes()
    offset = raw.index(frame)
    span = {"position": 1, "offset": offset, "length": len(frame)}
    result = {
        "frame": {
            "position": 1,
            "opaque": opaque,
            "link": "linked",
            "payload_state": state,
            "findings": [[*finding, span]],
            "no_depth_finding": True,
        },
        "integrity": "damaged",
        "end": "at_valid_commit",
    }
    case = _case("reader-3", raw, result, 3)
    case["input_file"] = f"{name}.bin"
    entry = {
        "name": name,
        "section": "6.3a",
        "status": "built and matches",
        "note": note,
        "cases": [case],
    }
    return entry, {f"{name}.bin": raw}


def damaged_payload_entry() -> tuple[dict, dict[str, bytes]]:
    """A bindings frame whose damaged payload holds an item at depth 1025.

    The payload check finds the digest wrong, so no depth is measured (P1 6.3a).
    """
    payload = _bindings(_leaf(510, blank=True))
    assert depth_refusal(payload) is not None
    writer = SegmentWriter()
    fields = b"".join(
        cbor2.dumps(field)
        for field in (6, True, False, [1], len(payload), _payload_digest(b""))
    )
    identifier = _identifier(writer._head, fields)
    frame = (
        b"\x8b\x02"
        + fields
        + b"".join(cbor2.dumps(v) for v in ([1], payload, identifier, []))
    )
    writer._range.append(identifier)
    writer._head = identifier
    writer._items.append(frame)
    return _settled_frame_entry(
        "nesting-precedence-damaged-payload",
        writer,
        frame,
        "damaged",
        "damaged",
        ["damaged_frame", "payload_digest"],
        "a bindings frame of a version 3 segment whose payload holds an item at depth "
        "1025 and whose `payload_digest` is the digest of other bytes: the payload "
        "check gives `damaged_frame` `payload_digest` at position 1 and the payload "
        "state `damaged`, no depth is measured in a damaged payload (P1 6.3a, shallow "
        "findings), and the frame is opaque with `damaged` and has no `nesting_depth` "
        "refusal",
    )


def trailing_chain_entry() -> tuple[dict, dict[str, bytes]]:
    """A complete quads payload and then a chain of 1024 arrays around a scalar.

    The bytes after the one item of a payload are no items of its root, so they have no
    depth and are judged at (3) of the order of the field checks (P1 3.1, 6.3a).
    """
    _, content, rows = encode_rows([QuadRow(0, 0, 0)])
    chain = _ARRAY * LIMIT + b"\x00"
    assert depth_refusal(chain) is not None
    writer = SegmentWriter()
    start = len(writer.to_bytes())
    # The payload is an input under test: it bypasses the writer check.
    writer._append(2, content, rows + chain)
    frame = writer.to_bytes()[start:]
    return _settled_frame_entry(
        "nesting-precedence-trailing-chain",
        writer,
        frame,
        "malformed",
        "verified",
        ["malformed_value", "wrong_length"],
        "a quads frame of a version 3 segment whose payload is one complete item, then "
        "1024 nested arrays around a scalar: the bytes after the one item are no items "
        "of the root and have no depth (P1 6.3a, shallow findings), so they are judged "
        "as bytes that remain after the item (P1 3.1, order of the field checks): "
        "`malformed_value` `wrong_length` at position 1, the payload `verified`, the "
        "frame opaque with `malformed`, and no `nesting_depth` refusal",
    )


def _unknown_keys_code_entry(
    code: str, content: list, payload: bytes, holder: str, field: str
) -> tuple[dict, dict[str, bytes]]:
    """A `keys` frame with an unknown code before an array that nests too deep.

    P8-59 judges the payload past a `cipher` or a `suite` that the reader does not hold,
    so the array in the place of a `bytes` fails before the refusal point. No sealed
    frame follows, and the layout is judged after the payload (P8-61).
    """
    assert depth_refusal(payload) is not None
    writer = _segment_writer(4)
    start = len(writer.to_bytes())
    # The payload is an input under test: it bypasses the writer check.
    writer._append(17, content, payload)
    frame = writer.to_bytes()[start:]
    return _settled_frame_entry(
        f"nesting-precedence-shallow-v4-unknown-{code}-typed-failure",
        writer,
        frame,
        "malformed",
        "verified",
        ["malformed_value", "wrong_type"],
        f"a keys frame in a segment of registry version 4 whose one {holder} holds the "
        f"{code} 9, which the reader of registry version 3 does not hold, and then a "
        f"chain of arrays in the place of the `{field}` that puts an item at depth "
        f"1025: the judging continues past the {code} (P8-59), so the array is no "
        "`bytes` and gives `malformed_value` `wrong_type` at position 1 before the "
        "refusal point (P1 6.3a, shallow findings) and before the layout of the frame, "
        "which no sealed frame follows; the payload is `verified`, the frame opaque "
        "with `malformed`, and there is no `nesting_depth` refusal",
    )


def unknown_cipher_entry() -> tuple[dict, dict[str, bytes]]:
    """The array stands in the place of the `context` of a key entry."""
    payload = b"\x82\x81\x83" + cbor2.dumps(bytes(32)) + b"\x09" + _CHAIN + b"\x80"
    return _unknown_keys_code_entry("cipher", [1, 0], payload, "key entry", "context")


def unknown_suite_entry() -> tuple[dict, dict[str, bytes]]:
    """The array stands in the place of the `recipient_key_id` of a recipient entry."""
    fields = cbor2.dumps(bytes(32)) + b"\x40\x40"
    payload = b"\x82\x80\x81\x85\x09" + _CHAIN + fields
    return _unknown_keys_code_entry(
        "suite", [0, 1], payload, "recipient entry", "recipient_key_id"
    )


_SEALED = "p8-nesting-depth"
_SEAL_KEY = SegmentKey(b"\x11" * 32, bytes(range(32)))
_SEAL_CONTEXT = b""
_CODES = {
    "malformed_value": 7,
    "unsupported_critical": 6,
    "exceeds_capacity": 20,
}
_REASONS = {
    "wrong_type": 4,
    "wrong_length": 5,
    "out_of_range": 6,
    "inconsistent_counts": 9,
    "forbidden_combination": 10,
    "nesting_depth": 100,
}
_OPAQUE = {
    "malformed": 2,
    "unsupported_critical": 4,
    "exceeds_capacity": 7,
}


def _sealed_segment(version: int, inner: bytes) -> tuple[bytes, int, int]:
    """A segment of terms, keys, one sealed frame, quads and a commit.

    `inner` is the encoded inner record. Return the bytes and the offset and length of
    the sealed frame, which stands at position 3.
    """
    segment = _Segment(_SEAL_KEY, _SEAL_CONTEXT, version)
    terms = [IriTerm(b"urn:a"), IriTerm(b"urn:b"), IriTerm(b"urn:c")]
    segment.put(1, *encode_terms(terms, restart_group=1))
    segment.put(17, [1, 0], cbor2.dumps([[[_SEAL_KEY.key_id, 1, _SEAL_CONTEXT]], []]))
    offset = len(segment.data)
    segment.seal_encoded(inner)
    length = len(segment.data) - offset
    segment.put(*encode_rows([QuadRow(1, 2, 1)]))
    segment.put(14, [segment.ordinal, segment.range.root().digest], b"")
    return bytes(segment.data), offset, length


def sealed_payloads() -> dict[str, tuple[int, int, bytes, bytes]]:
    """The payload cases whose inner type is a frame type of the same number.

    Each label gives the segment's registry version, the type, the encoded content
    record and the decoded payload. A clear frame of the same three has the same
    outcome (P8 7.2, DEPTH).
    """
    refused = _bindings(_leaf(510, blank=True))
    return {
        "payload-1024-accepted": (
            3,
            6,
            b"\x81\x01",
            _bindings(_leaf(510, blank=False)),
        ),
        "payload-1025-refused": (3, 6, b"\x81\x01", refused),
        "payload-1025-refused-version-2": (2, 6, b"\x81\x01", refused),
        "payload-shallow-typed-failure": (3, 6, b"\x81\x02", b"\x82\x80" + _CHAIN),
        "payload-1025-after-content-value": (4, 2, b"\x82\x01\x00", _DEEP_ROWS),
        "payload-1025-after-id-base": (
            4,
            1,
            cbor2.dumps([7, [[1, 1]], 1, 1]),
            _DEEP_TERMS,
        ),
        "payload-1025-after-newer-content-value": (4, 2, b"\x82\x09\x01", _DEEP_ROWS),
    }


def _inner_record(inner_type: int, content: bytes, payload: bytes) -> bytes:
    """The deterministic encoding of a `sealed_inner` that is stored plain (P8 6.6)."""
    return (
        b"\x86"
        + cbor2.dumps(inner_type)
        + content
        + b"".join(
            cbor2.dumps(field)
            for field in (len(payload), _payload_digest(payload), [1], payload)
        )
    )


def _check_sealed(file: list, result: dict) -> None:
    """Compare the encoded read with every field that the plain result states."""
    segment, wanted = file[1][0], result["frame"]
    integrity = {"intact": 1, "intact_unchecked": 2, "damaged": 3}
    assert segment[8] == integrity[result["integrity"]], segment[8]
    frame = next(f for f in segment[16] if f[0] == wanted["position"])
    assert (frame[1], frame[2]) == (wanted["offset"], wanted["length"])
    assert (frame[5] == [1]) == (wanted["payload_state"] == "verified"), frame
    if wanted["opaque"] is None:
        assert frame[8] == [1], frame
    else:
        assert frame[8] == [3, _OPAQUE[wanted["opaque"]]], frame
    found = []
    for code, reason, subject, position, offset, length, count in frame[10]:
        fields = {
            name: option[1]
            for name, option in (
                ("subject", subject),
                ("position", position),
                ("offset", offset),
                ("length", length),
                ("count", count),
            )
            if option[0] == 2
        }
        found.append([code, reason[1] if reason[0] == 2 else None, fields])
    if wanted["finding"] is None:
        assert all(reason != _REASONS["nesting_depth"] for _, reason, _ in found)
    else:
        code, reason, fields = wanted["finding"]
        assert found == [[_CODES[code], reason and _REASONS[reason], fields]], found
    later = next(f for f in segment[16] if f[0] == wanted["position"] + 1)
    assert (later[8] == [1]) == (result["later_frame"] == "folded"), later
    assert file[4] == [2, 0, result["unopened_sealed"], 0] or (
        file[4] == [1, 0] and not result["unopened_sealed"]
    ), file[4]
    assert (file[5] == 2) == (result["end"] == "at_valid_commit"), file[5]


def sealed_entry() -> tuple[dict, dict[str, bytes]]:
    """The two roots of a sealed frame at and past the bound (P8 7.2, DEPTH).

    The inner record is a root: its fields stand at depth 2. A content record of a known
    inner type names every one of its fields, so an item at depth 1025 in it follows a
    field of the wrong type or an unregistered `media_type` tag, which step 10 judges.
    Only the content of an inner type that the reader does not know, in a segment above
    its version, reaches the bound with no failure at all before it. The decoded inner
    payload is a root of its own.
    """
    files: dict[str, bytes] = {}
    cases: list[dict] = []

    def add(
        label: str,
        version: int,
        inner: bytes,
        opaque: str | None,
        finding: tuple[str, str | None] | None,
        note: str,
    ) -> None:
        raw, offset, length = _sealed_segment(version, inner)
        fields: dict[str, object] = {
            "position": 3,
            "offset": offset,
            "length": length,
        }
        if finding == ("exceeds_capacity", "nesting_depth"):
            fields["count"] = LIMIT + 1
        if finding == ("unsupported_critical", None):
            # P2, section 5: this code states the subject and the position alone.
            fields = {"subject": [2, 18], "position": 3}
        refused = opaque == "exceeds_capacity"
        result = {
            "frame": {
                "position": 3,
                "offset": offset,
                "length": length,
                "opaque": opaque,
                "payload_state": "unchecked" if refused else "verified",
                "finding": None if finding is None else [*finding, fields],
            },
            "later_frame": "stopped" if opaque == "unsupported_critical" else "folded",
            "unopened_sealed": int(opaque is not None),
            # P7 1.3, INTEGRITY: a malformed value damages the segment, and an
            # ordinary frame with an unchecked payload leaves it intact_unchecked.
            "integrity": "intact_unchecked"
            if refused
            else "damaged"
            if opaque == "malformed"
            else "intact",
            "end": "at_valid_commit",
        }
        read = _read_content_raising(
            raw,
            _CAPACITY,
            first_and_second=False,
            registry_version=3,
            sealing_input=SealingInput((_SEAL_KEY,), ()),
        )
        file = encode_file(file_result(read, raw, _CAPACITY))
        _check_sealed(file, result)
        record = [1, 3, [], _CAPACITY_RECORD, [1], [[], []], file]
        name = f"{_SEALED}.{label}.bin"
        files[name] = raw
        cases.append(
            {
                "label": label,
                "note": note,
                "input_file": name,
                "read": {
                    **_READ,
                    "sealing_input": {
                        "segment_keys": [
                            {
                                "key_id": _SEAL_KEY.key_id.hex(),
                                "segment_key": _SEAL_KEY.segment_key.hex(),
                            }
                        ],
                        "recipient_keys": [],
                    },
                },
                "capacity": dict(_BLOCK),
                "read_result": cbor2.dumps(record, canonical=True).hex(),
                "result": result,
            }
        )

    depth = ("exceeds_capacity", "nesting_depth")
    # The content stands at depth 2, so `n` arrays put their scalar at depth 2 + n.
    add(
        "record-1024-accepted",
        4,
        _inner_record(12, full_array(LIMIT - 2), b"\x80"),
        "unsupported_critical",
        ("unsupported_critical", None),
        "a segment of registry version 4 whose inner type 12 the reader does not "
        "know; the deepest item of the inner record stands at depth 1024, so steps 8 "
        "and 9 pass and step 10 gives unsupported_critical (P8-33)",
    )
    record = _inner_record(12, full_array(LIMIT - 1), b"\x80")
    assert depth_refusal(record) == 2 + (LIMIT - 1)
    add(
        "record-1025-refused",
        4,
        record,
        "exceeds_capacity",
        depth,
        "the same record with one more array: its content holds an item at depth 1025 "
        "and no typed failure stands before it, so the frame is refused for depth at "
        "step 8 and step 10 does not run; the fold continues after the frame",
    )
    payloads = sealed_payloads()
    for label, (*_, payload) in payloads.items():
        assert (depth_refusal(payload) is None) == (label == "payload-1024-accepted")
    add(
        "payload-1024-accepted",
        payloads["payload-1024-accepted"][0],
        _inner_record(*payloads["payload-1024-accepted"][1:]),
        "malformed",
        ("malformed_value", "forbidden_combination"),
        "an inner bindings payload whose deepest item stands at depth 1024, inside the "
        "bound: its grammar judges it, and its triple leaf names no blank node, which "
        "P3 refuses at step 10; no depth refusal is made",
    )
    for label in ("payload-1025-refused", "payload-1025-refused-version-2"):
        version = payloads[label][0]
        add(
            label,
            version,
            _inner_record(*payloads[label][1:]),
            "exceeds_capacity",
            depth,
            f"a segment of registry version {version} whose inner bindings payload "
            "holds an item at depth 1025: the sealed frame is refused for depth",
        )
    record = _inner_record(6, b"\x81" + full_array(LIMIT), b"\x80")
    assert depth_refusal(record) is not None
    add(
        "record-shallow-typed-failure",
        3,
        record,
        "malformed",
        ("malformed_value", "wrong_type"),
        "an inner bindings record whose entry_count is an array, the first of a chain "
        "that puts an item at depth 1025: the type of the field is decided before the "
        "refusal point, so the typed failure of step 8 stands",
    )
    add(
        "payload-shallow-typed-failure",
        payloads["payload-shallow-typed-failure"][0],
        _inner_record(*payloads["payload-shallow-typed-failure"][1:]),
        "malformed",
        ("malformed_value", "wrong_length"),
        "an inner bindings payload whose first binding is an empty array before a "
        "chain that puts an item at depth 1025: the typed failure of step 10 stands",
    )
    add(
        "members-payload-shallow-typed-failure",
        3,
        _inner_record(10, b"\x82\x00\x01", b"\x81" + full_array(LIMIT)),
        "malformed",
        ("malformed_value", "wrong_length"),
        "a sealed member index whose one entry is an array of one element, the first "
        "of a chain that puts an item at depth 1025: the length of the entry is "
        "decided before the refusal point, so the typed failure of step 10 stands",
    )
    # The media type stands at depth 3 and its second element at depth 4.
    media_type = b"\x82\x03" + full_array(LIMIT - 3)
    record = _inner_record(
        8, b"\x83" + cbor2.dumps([1, bytes(32)]) + b"\x05" + media_type, b""
    )
    assert depth_refusal(record) is not None
    add(
        "record-1025-after-content-value",
        3,
        record,
        "exceeds_capacity",
        depth,
        "an inner external content whose media_type has the unregistered option tag 3 "
        "before an item at depth 1025: the tag is a value that step 10 judges, and the "
        "depth refusal is the result of step 8, so step 10 is not reached",
    )
    add(
        "payload-1025-after-content-value",
        payloads["payload-1025-after-content-value"][0],
        _inner_record(*payloads["payload-1025-after-content-value"][1:]),
        "malformed",
        ("malformed_value", "out_of_range"),
        "a segment of registry version 4 whose inner quads content has row_count 0 "
        "and whose payload holds an item at depth 1025 with no typed failure before "
        "it: step 10 judges the content value before the grammar of the payload, so "
        "the value failure stands",
    )
    add(
        "payload-1025-after-id-base",
        payloads["payload-1025-after-id-base"][0],
        _inner_record(*payloads["payload-1025-after-id-base"][1:]),
        "malformed",
        ("malformed_value", "inconsistent_counts"),
        "a segment of registry version 4 whose inner terms content has id_base 7 where "
        "the segment holds 3 terms, and whose payload holds an item at depth 1025 with "
        "no typed failure before it: id_base is a value of the content record, judged "
        "before the payload (P3 1.4, step 1), so its failure stands",
    )
    add(
        "payload-1025-after-newer-content-value",
        payloads["payload-1025-after-newer-content-value"][0],
        _inner_record(*payloads["payload-1025-after-newer-content-value"][1:]),
        "unsupported_critical",
        ("unsupported_critical", None),
        "a segment of registry version 4 whose inner quads content has the order 9, "
        "which the reader does not know, and whose payload holds an item at depth "
        "1025: the value is judged at the place of its field, before the payload (P3 "
        "1.4, step 1), so the frame gives unsupported_critical and the fold stops",
    )
    entry = {
        "name": _SEALED,
        "section": "7.2",
        "status": "derived from the text",
        "note": (
            "a sealed frame that opens under the held segment key, with the inner "
            "record and the decoded inner payload each a root of its own (P8 7.2, "
            "DEPTH): an item at depth 1024 is inside the bound; an item at depth 1025 "
            "in either makes the sealed frame opaque with exceeds_capacity, its "
            "payload unchecked, with the finding nesting_depth at the offset and "
            "length of the sealed frame and count 1025, and the read continues; a "
            "typed failure decided before that item stands and no depth refusal is "
            "made (P1 6.3a, shallow findings); the refusal of the inner record is the "
            "result of step 8, before every rule of step 10, and after step 9 the "
            "frame has the outcome of a clear frame of its inner type with the same "
            "content record and payload"
        ),
        "cases": cases,
    }
    return entry, files


_DEEP = (
    ("ser-deep-list", ("array-00", "array-a0")),
    ("torn-deep", ("",)),
    ("delimited-deep", ("array", "tag", "map")),
    ("undelimitable-deep", ("",)),
)


def deep_cases() -> dict[str, list[dict]]:
    """The cases of the vectors that nest a million deep, read at registry version 3.

    Each input declares registry version 1 or 2 in its header, and the reader refuses
    the first item at depth 1025 in it as in a segment of version 3 (P1 6.3a). The
    entry holds no other case: a reading at a lower reader version compares only a
    historical reader.
    """
    out: dict[str, list[dict]] = {}
    for name, labels in _DEEP:
        document = json.loads((P1 / f"{name}.json").read_text(encoding="utf-8"))
        recorded = {case["label"]: case for case in document["cases"]}
        cases = []
        for label in labels:
            bounded = f"{label}-bounded" if label else "bounded"
            case = recorded[bounded]
            raw = _load(P1 / case["input_file"])
            new = {
                "label": bounded,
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
        "in a segment that declares registry version 2; a reader refuses the item "
        "at depth 1025 (P1 6.3a), whatever version the segment declares"
    ),
    "torn-deep": (
        "an item nested 1000000 deep and cut short, in a segment that declares "
        "registry version 1; a reader refuses the item at depth 1025 (P1 6.3a) "
        "before the end of the input, so the item is not torn"
    ),
    "delimited-deep": (
        "an item nested 1000000 deep by arrays, tags or maps, in a segment that "
        "declares registry version 1; a reader refuses the item at depth 1025 "
        "(P1 6.3a) and does not delimit the deep item"
    ),
    "undelimitable-deep": (
        "an item nested 1000000 deep that holds a byte that cannot be delimited, "
        "in a segment that declares registry version 1; a reader refuses the item "
        "at depth 1025 (P1 6.3a) before it reaches that byte"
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
        v4_id_base_entry,
        v4_newer_content_order_entry,
        broken_link_payload_entry,
        broken_link_content_entry,
        stopped_fold_entry,
        malformed_envelope_entry,
        newer_payload_value_entry,
        later_type_entry,
        damaged_payload_entry,
        trailing_chain_entry,
        unknown_cipher_entry,
        unknown_suite_entry,
    ):
        entry, files = entry_factory()
        for name, raw in files.items():
            out[P1 / name] = raw
        out[P1 / f"{entry['name']}.json"] = _dump(entry).encode()
        rows.append(f"| `{entry['name']}` | {entry['status']} | {entry['note']} |")
    entry, files = sealed_entry()
    for name, raw in files.items():
        out[P8 / name] = raw
    out[P8 / f"{_SEALED}.json"] = _dump(entry).encode()
    for name, cases in deep_cases().items():
        path = P1 / f"{name}.json"
        document = json.loads(path.read_text(encoding="utf-8"))
        document["cases"] = cases
        document["note"] = _NOTES[name]
        out[path] = _dump(document).encode()
    path = P3 / "bindings-leaf-deep.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    folded, raw = p3_folded_case()
    document["cases"] = [p3_case(), folded]
    out[P3 / folded["input_file"]] = raw
    document["note"] = _P3_NOTE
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
    # A file of an entry this script owns that it no longer builds is retired with its
    # checksum.
    built = {file.relative_to(CORPUS).as_posix() for file in changed}
    owned = (
        "P1/nesting-precedence-shallow-",
        "P1/nesting-wire.",
        "P1/nesting-payload.",
        f"P8/{_SEALED}.",
    )
    for name in [
        name for name in entries if name.startswith(owned) and name not in built
    ]:
        del entries[name]
    return "".join(f"{entries[name]}  {name}\n" for name in sorted(entries)).encode()


def _index(rows: list[str]) -> bytes:
    path = P1 / "INDEX.md"
    lines = path.read_text(encoding="utf-8").splitlines()
    # The generator owns every row of these families: a retired name goes, and the
    # rows it builds stand where the first of them stood, or last when none stood.
    owned = ("| `nesting-wire` |", "| `nesting-payload` |", "| `nesting-precedence-")
    at = next((i for i, line in enumerate(lines) if line.startswith(owned)), None)
    rebuilt: list[str] = []
    for i, line in enumerate(lines):
        if i == at:
            rebuilt.extend(rows)
        if line.startswith((*owned, "Of ", "Totals:")):
            continue
        for name in _NOTES:
            if line.startswith(f"| `{name}` |"):
                line = f"| `{name}` | built and matches | {_NOTES[name]} |"
        rebuilt.append(line)
    while rebuilt and not rebuilt[-1]:
        rebuilt.pop()
    if at is None:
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
            f"Of {built + derived} entries, {built} are built and match and "
            f"{derived} are derived from the text.",
        ]
    )
    return ("\n".join(rebuilt) + "\n").encode()


def _p3_index() -> bytes:
    path = P3 / "INDEX.md"
    lines = path.read_text(encoding="utf-8").splitlines()
    out = []
    for line in lines:
        if line.startswith("| `bindings-leaf-deep` |"):
            line = f"| `bindings-leaf-deep` | built and matches | {_P3_NOTE} |"
        out.append(line)
    return ("\n".join(out) + "\n").encode()


def _p8_index(entry: dict) -> bytes:
    """The index of P8 with the row of the sealed entry last in its table."""
    path = P8 / "INDEX.md"
    lines = path.read_text(encoding="utf-8").splitlines()
    row = f"| `{_SEALED}` | {entry['status']} | {entry['note']} |"
    lines = [line for line in lines if not line.startswith(f"| `{_SEALED}` |")]
    at = max(i for i, line in enumerate(lines) if line.startswith("| `")) + 1
    lines.insert(at, row)
    rows = [line for line in lines if line.startswith("| `")]
    built = sum("| built and matches |" in line for line in rows)
    derived = sum("| derived from the text |" in line for line in rows)
    total = next(
        i for i, line in enumerate(lines) if line.startswith("The table lists")
    )
    lines[total] = (
        f"The table lists {built + derived} entries. Of these, {built} were built and "
        f"matched and {derived} were derived from the text."
    )
    return ("\n".join(lines) + "\n").encode()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--check", action="store_true", help="write nothing; exit 1 if a file is stale"
    )
    args = parser.parse_args(argv)
    files, rows = build()
    files[P1 / "INDEX.md"] = _index(rows)
    files[P3 / "INDEX.md"] = _p3_index()
    files[P8 / "INDEX.md"] = _p8_index(json.loads(files[P8 / f"{_SEALED}.json"]))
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
