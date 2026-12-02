# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Compare the two pinned shard publications with their selected source."""

import json
from pathlib import Path
from typing import Any

import cbor2
import pytest

with pytest.MonkeyPatch.context() as path:
    path.syspath_prepend(str(Path(__file__).resolve().parents[1] / "scripts"))
    from _snapshot_publication import Catalog, DiscoveryError, Location
    from gen_snapshot_publication import holder
    from gen_snapshot_vectors import freeze, read_source

VECTORS = Path(__file__).resolve().parents[2] / "vectors/v2/proposals/snapshot-shards"
CASES = json.loads((VECTORS / "cases.json").read_bytes())


def block(data: bytes, start: int, digest: bytes, encoded: int, decoded: int) -> Any:
    # The public P1 engine, independently of the fixture constructor, checks
    # the role, exact extent and inherited digest before this decoder uses them.
    ref = Location(digest, start, encoded, decoded)
    cursor = ref.read(holder(data), 2)
    return cbor2.loads(cursor.data[cursor.offset :])


def child(data: bytes, origin: int, ref: Any) -> tuple[int, Any]:
    dg, back, size, decoded = ref
    assert 0 < size <= back <= origin
    start = origin - back
    return start, block(data, start, dg, size, decoded)


def dictionary(records: Any, positions: dict[int, int] | None = None) -> list[Any]:
    terms: list[Any] = []
    for rec in records:
        tag = rec[0]
        if tag == 3 and positions is not None:
            rec = [3, cbor2.dumps(positions[cbor2.loads(rec[1])])]
        elif tag == 4:
            rec = [4, *(terms[x - 1] for x in rec[2:])]
        terms.append(freeze(rec))
    return terms


def manifest(data: bytes, pin: bytes) -> tuple[Any, int, Any]:
    binding = Catalog.open(holder(data), pin).default
    assert binding is not None
    loc = binding.manifest
    return (
        binding,
        loc.start,
        block(data, loc.start, loc.digest, loc.encoded, loc.decoded),
    )


def translated(
    member: list[Any],
    data: bytes,
    set_data: bytes,
    page_start: int,
    global_terms: list[Any],
) -> list[tuple[int, ...]]:
    pin, state, expected, projection, length, count, mapping = member
    if length != len(data):
        raise DiscoveryError("identity")
    binding, _, local = manifest(data, pin)
    assert binding.state == state and binding.manifest.digest == expected
    assert local[:3] == [0, 1, projection] and local[4] == count
    tag, map_count, location = mapping
    assert tag == 2 and map_count > 0
    _, map_page = child(set_data, page_start, location)
    pairs = dict(map_page[2])
    assert map_page[:2] == [3, 0] and len(pairs) == len(map_page[2]) == map_count
    assert len(set(pairs.values())) == map_count
    homes = dict(local[6])
    local_terms = dictionary(homes[0][1], pairs)
    ranks = {t: i for i, t in enumerate(global_terms, 1)}
    result = []
    last: list[int] = []
    for i, row in enumerate(homes[2][1]):
        key = row if i == 0 else [*last[: row[0]], *row[1:]]
        result.append(tuple(ranks[local_terms[v - 1]] if v else 0 for v in key))
        last = key
    return result


def scan(case: str, mode: str, graph_scope: str) -> tuple[str, list[tuple[int, ...]]]:
    set_data = (VECTORS / f"set-{case}.bin").read_bytes()
    b, at, root = manifest(set_data, bytes.fromhex(CASES["pins"][case]))
    assert b.state.hex() == CASES["source_state"]
    assert root[:3] == [0, 2, bytes.fromhex(CASES["projection"])]
    order, d, g, inventory = root[6]
    assert order == 1
    _, dictionary_page = child(set_data, at, d)
    terms = dictionary(dictionary_page[2])
    _, graph = child(set_data, at, g)
    assert graph[2] == CASES["graph_inventory"]
    page_at, page = child(set_data, at, inventory)
    assert page[:2] == ["shards", 0]
    expected = [0]
    for lo, hi, _ in page[2]:
        if lo != expected or not lo < hi:
            return "failed/structure", []
        expected = hi
    assert expected == [2]
    observed: list[tuple[int, ...]] = []
    grade = "exact"
    all_rows = []
    for i, (lo, hi, target) in enumerate(page[2]):
        if i == 1 and mode == "right withheld":
            grade = "incomplete"
            continue
        name = "right" if i else "left"
        if i and mode == "substitute stale.bin for right":
            name = "stale"
        try:
            rows = translated(
                target, (VECTORS / f"{name}.bin").read_bytes(), set_data, page_at, terms
            )
        except DiscoveryError as error:
            return "failed/" + str(error), []
        assert all(lo <= [1, *r] < hi for r in rows)
        all_rows.extend(rows)
        observed.extend(
            r
            for r in rows
            if list(r[:2]) == CASES["prefix_sp"]
            and (graph_scope == "any" or r[3] == CASES["nonmatching_graph"])
        )
    if grade == "exact":
        selected = read_source((VECTORS / "source.bin").read_bytes())
        ids = {t: i for i, t in enumerate(terms, 1)}
        expected_rows = sorted(
            (ids[s], ids[p], ids[o], ids[g[1]] if len(g) == 2 else 0)
            for s, p, o, g in selected.quads
        )
        assert {terms[k - 1] for k, n in graph[2] if n == 0} == set(
            selected.empty_graphs
        )
        if sorted(all_rows) != expected_rows:
            return "not certified", []
        spec = CASES["join"]
        solutions = [
            o
            for _, p, o, g in all_rows
            if p == spec["p"] and not g
            for left, qp, tail, g2 in all_rows
            if left == o and qp == spec["q"] and tail == spec["tail"] and not g2
        ]
        assert solutions == spec["projected_rows"] and len(solutions) > len(
            set(solutions)
        )
    return ("absent" if grade == "exact" and not observed else grade), observed


def test_certified_partitions_cover_every_matching_member() -> None:
    for case, mode, graph_scope, want, n in CASES["scenarios"]:
        got, rows = scan(case, mode, graph_scope)
        assert got == want
        if n is not None:
            assert [list(r) for r in rows] == CASES["rows"][:n]
