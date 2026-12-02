# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Compare the two pinned shard publications with their selected source."""

import json
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import cbor2
import pytest

with pytest.MonkeyPatch.context() as path:
    path.syspath_prepend(str(Path(__file__).resolve().parents[1] / "scripts"))
    from _snapshot_publication import Catalog, DiscoveryError, Location, RangeRead
    from gen_snapshot_publication import BOUNDS, holder
    from gen_snapshot_vectors import Source, freeze, read_source, term_key

VECTORS = Path(__file__).resolve().parents[2] / "vectors/v2/proposals/snapshot-shards"
CASES = json.loads((VECTORS / "cases.json").read_bytes())
ORDERS = ((0, 1, 2, 3), (1, 2, 0, 3), (2, 0, 1, 3), (3, 0, 1, 2))


@dataclass(frozen=True)
class SetSelection:
    history: str
    publication: bytes
    state: bytes
    variant: int
    audience: str
    dataset: bytes
    manifest: bytes


def ranked(source: Source, terms: list[Any], graphs: Any) -> list[tuple[int, ...]]:
    """Compare the offered dictionary and graph counts with the P3 source."""
    reachable = set(source.empty_graphs)
    pending = [t for s, p, o, g in source.quads for t in (s, p, o, *g[1:])]
    while pending:
        term = pending.pop()
        if term not in reachable:
            reachable.add(term)
            if term[0] == 4:
                pending.extend(term[1:])
    assert terms == sorted(reachable, key=term_key)
    ids = {term: i for i, term in enumerate(terms, 1)}
    rows: list[tuple[int, ...]] = sorted(
        (ids[s], ids[p], ids[o], ids[g[1]] if len(g) == 2 else 0)
        for s, p, o, g in source.quads
    )
    counts = Counter(row[3] for row in rows if row[3])
    counts.update({ids[graph]: 0 for graph in source.empty_graphs})
    assert graphs == [[g, n] for g, n in sorted(counts.items())]
    return rows


def keys(records: list[Any]) -> list[tuple[int, ...]]:
    rows: list[tuple[int, ...]] = []
    for i, rec in enumerate(records):
        current = tuple(rec) if not i else rows[-1][: rec[0]] + tuple(rec[1:])
        if rows:
            assert 0 <= rec[0] <= 3
            assert rec[0] == next(j for j in range(4) if rows[-1][j] != current[j])
        assert len(current) == 4 and (not rows or rows[-1] < current)
        rows.append(current)
    return rows


def block(
    data: bytes,
    start: int,
    digest: bytes,
    encoded: int,
    decoded: int,
    withheld: bytes | None = None,
) -> Any:
    # The public P1 engine, independently of the fixture constructor, checks
    # the role, exact extent and inherited digest before this decoder uses them.
    ref = Location(digest, start, encoded, decoded)
    transport = RangeRead(
        lambda p, n: None if digest == withheld else data[p : p + n], len(data), BOUNDS
    )
    cursor = ref.read(transport, 2)
    return cbor2.loads(cursor.data[cursor.offset :])


def child(
    data: bytes, origin: int, ref: Any, withheld: bytes | None = None
) -> tuple[int, Any]:
    dg, back, size, decoded = ref
    assert 0 < size <= back <= origin
    start = origin - back
    return start, block(data, start, dg, size, decoded, withheld)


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
    source: Source | None = None,
    withheld: bytes | None = None,
) -> list[tuple[int, ...]]:
    pin, state, expected, projection, length, count, mapping = member
    if length != len(data):
        raise DiscoveryError("identity")
    binding, _, local = manifest(data, pin)
    assert (
        binding.state == state
        and binding.manifest.digest == expected
        and binding.variant == 1
    )
    assert local[:3] == [0, 1, projection] and local[4] == count
    tag, map_count, location = mapping
    assert tag == 2 and map_count > 0
    _, map_page = child(set_data, page_start, location, withheld)
    pairs = dict(map_page[2])
    assert map_page[:2] == [3, 0] and len(pairs) == len(map_page[2]) == map_count
    assert len(set(pairs.values())) == map_count
    homes = dict(local[6])
    if source is not None:
        assert source.state == state and source.dataset_digest == projection
        unmodified = dictionary(homes[0][1])
        expected_rows = ranked(source, unmodified, homes[1][1])
        assert local[3:6] == [len(unmodified), len(expected_rows), len(homes[1][1])]
        assert set(homes) == set(range(6))
        assert set(pairs) == {cbor2.loads(t[1]) for t in unmodified if t[0] == 3}
        for family, perm in enumerate(ORDERS, 2):
            actual = keys(homes[family][1])
            assert actual == sorted(
                tuple(row[i] for i in perm) for row in expected_rows
            )
    local_terms = dictionary(homes[0][1], pairs)
    ranks = {t: i for i, t in enumerate(global_terms, 1)}
    result = []
    for key in keys(homes[2][1]):
        result.append(tuple(ranks[local_terms[v - 1]] if v else 0 for v in key))
    return result


def inventory(case: str) -> tuple[SetSelection, bytes, list[Any], Any, int, Any]:
    set_data = (VECTORS / f"set-{case}.bin").read_bytes()
    pin = bytes.fromhex(CASES["pins"][case])
    b, at, root = manifest(set_data, pin)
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
            raise DiscoveryError("structure")
        expected = hi
    assert expected == [2]
    selected = SetSelection(
        "source.bin", pin, b.state, b.variant, "public", root[2], b.manifest.digest
    )
    assert (
        root[3] == len(terms)
        and root[4] == sum(target[5] for _, _, target in page[2])
        and root[5] == len(graph[2])
    )
    return selected, set_data, terms, graph[2], page_at, page[2]


def certify(case: str) -> SetSelection | None:
    selected, data, terms, graphs, page_at, entries = inventory(case)
    source = read_source((VECTORS / selected.history).read_bytes())
    assert (source.state, source.dataset_digest) == (selected.state, selected.dataset)
    expected = ranked(source, terms, graphs)
    for name, (lo, hi, target) in zip(("left", "right"), entries, strict=True):
        part = read_source((VECTORS / f"{name}-source.bin").read_bytes())
        rows = translated(
            target, (VECTORS / f"{name}.bin").read_bytes(), data, page_at, terms, part
        )
        if sorted(rows) != [row for row in expected if lo <= [1, *row] < hi]:
            return None
    return selected


def scan(
    case: str, mode: str, graph_scope: str, trusted: set[SetSelection]
) -> tuple[str, list[tuple[int, ...]]]:
    try:
        selected, set_data, terms, _, page_at, entries = inventory(case)
    except DiscoveryError as err:
        return "failed/" + str(err), []
    if selected not in trusted:
        return "not certified", []
    observed: list[tuple[int, ...]] = []
    grade = "exact"
    all_rows = []
    for i, (lo, hi, target) in enumerate(entries):
        if i == 1 and mode == "right withheld":
            grade = "incomplete"
            continue
        name = "right" if i else "left"
        if i and mode == "substitute stale.bin for right":
            name = "stale"
        try:
            rows = translated(
                target,
                (VECTORS / f"{name}.bin").read_bytes(),
                set_data,
                page_at,
                terms,
                withheld=target[6][2][0]
                if i == 1 and mode == "right blank map withheld"
                else None,
            )
        except DiscoveryError as error:
            if str(error) == "withheld":
                grade = "incomplete"
                continue
            return "failed/" + str(error), []
        assert all(lo <= [1, *r] < hi for r in rows)
        all_rows.extend(rows)
        if graph_scope == "object order":
            observed.extend(rows)
        elif graph_scope == "shared object":
            observed.extend(
                r for r in rows if r[2] == CASES["blank_queries"]["shared_object"]
            )
        else:
            observed.extend(
                r
                for r in rows
                if list(r[:2]) == CASES["prefix_sp"]
                and (graph_scope == "any" or r[3] == CASES["nonmatching_graph"])
            )
    if grade == "exact":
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
    if graph_scope == "object order":
        observed.sort(key=lambda r: (r[2], r[0], r[1], r[3]))
    else:
        observed.sort()
    return ("absent" if grade == "exact" and not observed else grade), observed


def test_certified_partitions_cover_every_matching_member() -> None:
    complete = certify("complete")
    assert complete is not None and certify("wrong-blank") is None
    for case, mode, graph_scope, want, n in CASES["scenarios"]:
        got, rows = scan(case, mode, graph_scope, {complete})
        assert got == want
        if n is not None:
            assert [list(r) for r in rows] == CASES["rows"][:n]
        else:
            assert not rows

    blank = CASES["blank_queries"]
    for query, want in (
        ("shared object", "shared_rows"),
        ("object order", "object_order"),
    ):
        grade, rows = scan("complete", "both", query, {complete})
        assert grade == "exact" and [list(r) for r in rows] == blank[want]
    grade, rows = scan(
        "complete", "right blank map withheld", "shared object", {complete}
    )
    assert grade == "incomplete" and [list(r) for r in rows] == blank["shared_rows"][:1]
