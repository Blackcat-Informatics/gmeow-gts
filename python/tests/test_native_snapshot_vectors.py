# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Check the native proposal's physical indexes against the public source oracle."""

import json
from pathlib import Path
from typing import Any

import cbor2

from gts.v2.rebuild import unit_digest

VECTORS = (
    Path(__file__).resolve().parents[2] / "vectors/v2/proposals/snapshot-native-layout"
)
CASES = json.loads((VECTORS / "cases.json").read_bytes())


def expanded(
    file: bytes, manifest: list[Any], offset: int, family: int, root: Any
) -> tuple[list[Any], dict[str, list[Any]]]:
    """Independently expand the fixture's authenticated family and check every fence."""
    count, height, ref = root
    leaves: dict[str, list[Any]] = {}

    def node(loc: list[Any], parent: int, level: int, first: int) -> list[Any]:
        digest, start, length = loc
        assert length > 0 and start + length <= parent
        span = file[start : start + length]
        assert unit_digest(span) == digest
        block = cbor2.loads(span)
        assert cbor2.dumps(block) == span
        if level == 0:
            tag, actual, records = block
            assert (tag, actual) == (3, family) and len(records) <= manifest[6][0]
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
        assert (tag, actual, height) == (2, family, level) and 1 <= len(
            children
        ) <= manifest[6][1]
        result: list[Any] = []
        for ordinal, key, child in children:
            assert ordinal == first + len(result)
            entries = node(child, start, level - 1, ordinal)
            assert key == (entries[0][0] if family == 1 else entries[0])
            result.extend(entries)
        return result

    all_rows = node(ref, offset, height, 0)
    assert len(all_rows) == count
    return all_rows, leaves


def test_each_advertised_order_carries_the_certified_projection() -> None:
    indices = {1: (0, 1, 2, 3), 2: (1, 2, 0, 3), 3: (2, 0, 1, 3), 4: (3, 0, 1, 2)}
    for name, pin, grade in CASES["certification"]:
        data = (VECTORS / name).read_bytes()
        tag, offset, length = cbor2.loads(data[-33:])
        assert tag == "gts2 snapshot" and offset + length == len(data) - 33
        raw = data[offset : offset + length]
        assert unit_digest(raw).hex() == pin
        manifest = cbor2.loads(raw)
        assert manifest[2][1].hex() == CASES["source_state"]
        assert manifest[5] == [
            len(CASES["quads_spog"]),
            bytes.fromhex(CASES["dataset_digest"]),
        ]
        dictionary, _ = expanded(data, manifest, offset, 0, manifest[7])
        terms = []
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
        graphs, _ = expanded(data, manifest, offset, 1, manifest[8])
        assert graphs == CASES["graphs"] and len(cbor2.dumps(graphs)) > length
        disagreement = []
        for code, root in manifest[9]:
            permutation = indices[code]
            rows, leaves = expanded(data, manifest, offset, 1 + code, root)
            expected = sorted(
                [[r[i] for i in permutation] for r in CASES["quads_spog"]]
            )
            if rows != expected:
                disagreement.append(code)
            if grade == "certified":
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
