# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Check the native proposal's physical indexes against the public source oracle."""

import json
from bisect import bisect_right
from pathlib import Path
from typing import Any

import cbor2
import pytest

from gts.v2._decode import WireError, _Decoder
from gts.v2.frame import Frame, decode_frame
from gts.v2.framing import item_end
from gts.v2.header import decode_header

with pytest.MonkeyPatch.context() as patch:
    patch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "scripts"))
    from _snapshot_frames import BLOCK
    from _snapshot_publication import DiscoveryError, Location
    from gen_snapshot_publication import holder

VECTORS = (
    Path(__file__).resolve().parents[2] / "vectors/v2/proposals/snapshot-native-layout"
)
CASES = json.loads((VECTORS / "cases.json").read_bytes())


def frames(data: bytes) -> dict[int, Frame]:
    offset = item_end(data, 0)
    header = decode_header(data[:offset])
    assert header.header.registry_version == 3
    previous = header.identifier
    result = {}
    while offset < len(data):
        frame = decode_frame(data, offset, registry_version=3)
        assert (
            previous is not None
            and frame.computed_identifier(previous) == frame.identifier
        )
        assert frame.frame_type == 19 and not frame.critical and not frame.transparent
        assert frame.check_decoded_payload(frame.stored_payload)
        result[offset] = frame
        previous = frame.identifier
        offset = frame.next_offset
    assert offset == len(data)
    return result


def body(frame: Frame) -> list[Any]:
    raw = bytes(frame.stored_payload)
    role, value = cbor2.loads(raw)
    assert role == 2 and cbor2.dumps([role, value], canonical=True) == raw
    return list(value)


def expanded(
    blocks: dict[int, Frame], offset: int, family: int, count: int, reference: list[Any]
) -> tuple[list[Any], dict[str, list[Any]]]:
    """Check every referenced frame, fence and ordinal against the decoded rows."""
    leaves: dict[str, list[Any]] = {}

    def node(loc: list[Any], parent: int, level: int | None, first: int) -> list[Any]:
        digest, distance, length, decoded = loc
        assert 0 < length <= distance <= parent
        start = parent - distance
        frame = blocks[start]
        assert (
            frame.payload_digest,
            frame.next_offset - start,
            frame.decoded_length,
        ) == (digest, length, decoded)
        block = body(frame)
        if block[0] == 3:
            _, actual, records = block
            assert actual == family and level in (None, 0)
            if family >= 2 and records:
                rows = [records[0]]
                for width, *suffix in records[1:]:
                    assert (
                        0 <= width < 4
                        and len(suffix) == 4 - width
                        and suffix[0] > rows[-1][width]
                    )
                    rows.append(rows[-1][:width] + suffix)
                records = rows
            leaves[digest.hex()] = records
            return list(records)
        tag, actual, height, children = block
        assert (tag, actual) == (2, family) and 1 <= height <= 64 and children
        assert level is None or level == height
        result: list[Any] = []
        for ordinal, key, child in children:
            assert ordinal == first + len(result)
            entries = node(child, start, height - 1, ordinal)
            assert key == (entries[0][0] if family == 1 else entries[0])
            result.extend(entries)
        return result

    all_rows = node(reference, offset, None, 0)
    assert len(all_rows) == count
    return all_rows, leaves


def test_each_advertised_order_carries_the_certified_projection() -> None:
    indices = {
        2: (0, 1, 2, 3),
        3: (1, 2, 0, 3),
        4: (2, 0, 1, 3),
        5: (3, 0, 1, 2),
        6: (0, 2, 1, 3),
        7: (1, 0, 2, 3),
        8: (2, 1, 0, 3),
        9: (3, 1, 2, 0),
        10: (3, 2, 0, 1),
    }
    cases = [
        *CASES["certification"],
        ["graph-scoped.bin", CASES["graph_scoped"]["manifest"], "certified"],
    ]
    for name, pin, grade in cases:
        frames_by_pos = frames((VECTORS / name).read_bytes())
        offset = max(frames_by_pos)
        frame = frames_by_pos[offset]
        assert frame.payload_digest.hex() == pin
        kind, revision, dataset, n_terms, n_quads, n_graphs, families = body(frame)
        assert (kind, revision, dataset.hex(), n_quads) == (
            0,
            1,
            CASES["dataset_digest"],
            len(CASES["quads_spog"]),
        )
        expected_families = (
            [*range(6), 9, 10] if name == "graph-scoped.bin" else list(range(9))
        )
        assert [k for k, _ in families] == expected_families
        roots = dict(families)
        dictionary, _ = expanded(frames_by_pos, offset, 0, n_terms, roots[0])
        terms: list[list[Any]] = []
        for record in dictionary:
            if record[0] == 4:
                _, depth, *children = record
                assert all(0 < c <= len(terms) for c in children)
                assert depth == 1 + max(
                    dictionary[c - 1][1] if dictionary[c - 1][0] == 4 else 0
                    for c in children
                )
                record = [4, *(terms[c - 1] for c in children)]
            terms.append(record)
        assert [[i, cbor2.dumps(t).hex()] for i, t in enumerate(terms, 1)] == CASES[
            "dictionary"
        ]
        graphs, graph_leaves = expanded(frames_by_pos, offset, 1, n_graphs, roots[1])
        assert graphs == CASES["graphs"] and len(graph_leaves) > 1
        disagreement = []
        for family, permutation in indices.items():
            if family not in roots:
                continue
            code = family - 1
            rows, leaves = expanded(
                frames_by_pos, offset, family, n_quads, roots[family]
            )
            expected = sorted(
                [[r[i] for i in permutation] for r in CASES["quads_spog"]]
            )
            if rows != expected:
                disagreement.append(code)
            if grade == "certified" and name == "snapshot.bin":
                for case in (q for q in CASES["queries"] if q["order"] == code):
                    blocked = leaves[case["withheld"]] if "withheld" in case else []
                    keys = [
                        k
                        for k in rows
                        if k[: len(case["prefix"])] == case["prefix"]
                        and k not in blocked
                    ]
                    canonical = [
                        [k[permutation.index(i)] for i in range(4)] for k in keys
                    ]
                    result = [
                        r for r in canonical if not case.get("named_only") or r[3] != 0
                    ]
                    assert result == case["rows"]
        assert disagreement == ([] if grade == "certified" else [3])


def test_two_slot_graph_prefixes_require_their_continuation_pages() -> None:
    data = (VECTORS / "graph-scoped.bin").read_bytes()
    case = CASES["graph_scoped"]
    root = Location(
        bytes.fromhex(case["manifest"]), case["start"], case["encoded"], case["decoded"]
    )

    def scan(query: dict[str, Any], withhold: bool) -> tuple[list[Any], list[str]]:
        source = holder(data)
        manifest = root.read(source, BLOCK)
        families = dict(cbor2.loads(manifest.data[manifest.offset :])[6])
        order = query["order"]
        family = order + 1
        permutation = [3, 1, 2, 0] if order == 8 else [3, 2, 0, 1]
        lower = [*query["prefix"], 0, 0]
        upper = [*query["prefix"], (1 << 64) - 1, (1 << 64) - 1]
        observed = []
        missing = []

        def descend(parent: int, raw: list[Any], inherited: list[int] | None) -> None:
            loc = Location.parse(_Decoder(cbor2.dumps(raw), 0, WireError), parent)
            if withhold and loc.digest.hex() == query["withheld"]:
                missing.append(loc.digest.hex())
                return
            dec = loc.read(source, BLOCK)
            block = cbor2.loads(dec.data[dec.offset :])
            assert block[1] == family
            if block[0] == 2:
                entries = block[3]
                for i, (_, first, child) in enumerate(entries):
                    end = entries[i + 1][1] if i + 1 < len(entries) else inherited
                    if first <= upper and (end is None or lower < end):
                        descend(loc.start, child, end)
                return
            assert block[0] == 3
            previous: list[int] = []
            for i, record in enumerate(block[2]):
                row = record if i == 0 else previous[: record[0]] + record[1:]
                if lower <= row <= upper:
                    observed.append([row[permutation.index(slot)] for slot in range(4)])
                previous = row

        descend(root.start, families[family], None)
        assert source.physical_bytes < len(data)
        return observed, missing

    for query in case["queries"]:
        complete = scan(query, False)
        partial = scan(query, True)
        assert complete == (query["rows"], [])
        assert partial == (query["partial"], [query["withheld"]])


def deciding_inventory(
    data: bytes, case: dict[str, Any], dataset: bytes, withheld: str | None
) -> tuple[list[Any] | None, list[str]]:
    evidence: list[str] = []

    def read(digest: str, start: int, encoded: int, decoded: int) -> list[Any] | None:
        if digest == withheld:
            return None
        frame = decode_frame(data[start : start + encoded], registry_version=3)
        assert frame.next_offset == encoded and frame.decoded_length == decoded
        assert frame.payload_digest.hex() == digest
        assert frame.check_decoded_payload(frame.stored_payload)
        evidence.append(digest)
        return body(frame)

    assert case["decoded_length"] <= 4096
    root = read(
        case["manifest"], case["start"], case["encoded_length"], case["decoded_length"]
    )
    if root is None:
        return None, evidence
    assert root[:6] == [0, 1, dataset, 4, 1, 1]
    home = dict(root[6])[1]
    if len(home) == 2:
        assert home[0] == 3
        return home[1], evidence
    digest, distance, encoded, decoded = home
    assert 0 < encoded <= distance <= case["start"]
    page = read(digest.hex(), case["start"] - distance, encoded, decoded)
    if page is None:
        return None, evidence
    assert page[:2] == [3, 1]
    return page[2], evidence


def test_inline_and_located_inventory_decide_the_same_empty_graph() -> None:
    tiny = CASES["tiny_packings"]
    dataset = bytes.fromhex(tiny["dataset_digest"])
    for packing in ("inline", "located"):
        case = tiny[packing]
        data = (VECTORS / case["file"]).read_bytes()
        oracle = case["empty_graph"]
        assert deciding_inventory(data, case, dataset, None) == (
            [[tiny["graph_id"], 0]],
            oracle["evidence"],
        )
        assert deciding_inventory(data, case, dataset, oracle["withheld"]) == (
            None,
            oracle["evidence"][:-1],
        )


def test_dictionary_search_descends_by_authenticated_fences_and_ordinals() -> None:
    data = (VECTORS / "snapshot.bin").read_bytes()
    ref = CASES["manifest"]
    manifest = Location(
        bytes.fromhex(CASES["certification"][0][1]),
        ref["start"],
        ref["encoded_length"],
        ref["decoded_length"],
    )

    def located(parent: int, raw: list[Any]) -> Location:
        return Location.parse(_Decoder(cbor2.dumps(raw), 0, WireError), parent)

    def exercise(case: dict[str, Any]) -> None:
        source = holder(data)
        dec = manifest.read(source, BLOCK)
        root = cbor2.loads(dec.data[dec.offset :])
        dictionary_root = located(manifest.start, dict(root[6])[0])

        def search(selector: int | list[Any]) -> tuple[int, list[Any]] | None:
            by_rank = isinstance(selector, int)
            node = dictionary_root
            first = 0
            while True:
                payload = node.read(source, BLOCK)
                page = cbor2.loads(payload.data[payload.offset :])
                if page[0] == 3:
                    assert page[1] == 0
                    for i, record in enumerate(page[2], first + 1):
                        if (i if by_rank else record) == selector:
                            return i, record
                    return None
                assert page[:2] == [2, 0]
                options = page[3]
                fences = [e[0] + 1 if by_rank else e[1] for e in options]
                i = bisect_right(fences, selector) - 1
                if i < 0:
                    return None
                first, _, link = options[i]
                node = located(node.start, link)

        def lookup(term: list[Any]) -> tuple[int, int] | None:
            compact = term
            depth = 0
            if term[0] == 4:
                children = []
                for child in term[1:]:
                    found = lookup(child)
                    if found is None:
                        return None
                    children.append(found)
                depth = 1 + max(d for _, d in children)
                compact = [4, depth, *(n for n, _ in children)]
            result = search(compact)
            return None if result is None else (result[0], depth)

        def resolve(rank: int) -> list[Any]:
            result = search(rank)
            assert result is not None
            record = result[1]
            return [4, *(resolve(n) for n in record[2:])] if record[0] == 4 else record

        term = cbor2.loads(bytes.fromhex(case["term"]))
        if case["op"] == "resolve":
            actual = resolve(case["id"])
            assert actual == term
        else:
            result = lookup(term)
            assert (None if result is None else result[0]) == case.get("id")
        assert source.physical_bytes < len(data)

    for case in CASES["lookups"]:
        exercise(case)


def test_full_width_keys_and_checked_backward_extents() -> None:
    case = CASES["uint_boundaries"]
    raw = bytes.fromhex(case["full_width_quad_key"])
    dec = _Decoder(raw, 0, WireError)
    dec.record(4)
    key = [dec.uint() for _ in range(4)]
    assert key == [(1 << 64) - 1] * 4 and dec.offset == len(raw)

    def location(parent: int, back: int, encoded: int) -> Location:
        record = cbor2.dumps([bytes(32), back, encoded, 1])
        return Location.parse(_Decoder(record, 0, WireError), parent)

    child = location(
        int(case["last_parent_start"]),
        case["backward_distance"],
        case["encoded_length"],
    )
    assert child.start == int(case["child_start"])
    for invalid in case["invalid_extents"]:
        with pytest.raises(DiscoveryError, match="extent"):
            location(int(invalid["parent"]), int(invalid["back"]), invalid["encoded"])
