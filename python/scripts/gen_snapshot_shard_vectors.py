# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Construct independent native shard publications and their authenticated inventory."""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from dataclasses import dataclass
from typing import Any

import cbor2

import gen_snapshot_vectors as base
from _snapshot_publication import Arena, Binding, Location, Offer, publish

OUT = base.ROOT / "vectors" / "v2" / "P10" / "snapshot-shards"
ORDERS = ((0, 1, 2, 3), (1, 2, 0, 3), (2, 0, 1, 3), (3, 0, 1, 2))
SHARED: base.Spec = ("blank", "shared")
OTHER: base.Spec = ("blank", "other")
ROWS: list[tuple[base.Spec, base.Spec, base.Spec, base.Spec | None]] = [
    ("a", "p", SHARED, None),
    ("a", "p", ("triple", "a", "p", SHARED), "g"),
    ("m", "q", OTHER, "elsewhere"),
    (SHARED, "q", "tail", None),
    ("b", "p", SHARED, None),
]


@dataclass
class Dataset:
    source: base.Source
    terms: list[Any]
    keys: list[Any]
    quads: list[tuple[int, int, int, int]]
    graphs: list[tuple[int, int]]
    blank: dict[str, int]


def dataset(data: bytes) -> Dataset:
    source = base.read_source(data)
    terms = set(source.empty_graphs)

    def insert(term: tuple[Any, ...]) -> None:
        if term not in terms:
            terms.add(term)
            if term[0] == 4:
                for child in term[1:]:
                    insert(child)

    blank = {}
    for s, p, o, g in source.quads:
        for term in (s, p, o, *g[1:]):
            insert(term)
        if s == base.iri("a"):
            b = o if o[0] == 3 else o[3]
            blank["shared"] = cbor2.loads(b[1])
        elif s == base.iri("m"):
            blank["other"] = cbor2.loads(o[1])
    dictionary = sorted(terms, key=base.term_key)
    rank = {term: i for i, term in enumerate(dictionary, 1)}
    keys = [
        (4, base.depth(t), *(rank[c] for c in t[1:])) if t[0] == 4 else t
        for t in dictionary
    ]
    quads = sorted(
        (rank[s], rank[p], rank[o], rank[g[1]] if len(g) == 2 else 0)
        for s, p, o, g in source.quads
    )
    counts = Counter(g for *_, g in quads if g)
    counts.update({rank[g]: 0 for g in source.empty_graphs})
    return Dataset(source, dictionary, keys, quads, sorted(counts.items()), blank)


def close(arena: Arena, manifest: Location, source: base.Source) -> tuple[bytes, bytes]:
    offer = Offer(Binding(source.state, 1, manifest), source.dataset_digest, (0, 1))
    trailer, pin = publish(arena.end, [offer])
    return bytes(arena.data) + trailer, pin


def member(ds: Dataset) -> tuple[bytes, list[Any]]:
    families: list[list[Any]] = [[0, [3, ds.keys]], [1, [3, ds.graphs]]]
    for f, order in enumerate(ORDERS, 2):
        rows = sorted(tuple(q[i] for i in order) for q in ds.quads)
        page: list[Any] = rows[:1]
        for prev, nxt in zip(rows, rows[1:], strict=False):
            n = next(i for i in range(4) if prev[i] != nxt[i])
            page.append([n, *nxt[n:]])
        families.append([f, [3, page]])
    arena = Arena()
    src = ds.source
    manifest = arena.put(
        [
            0,
            1,
            src.dataset_digest,
            len(ds.keys),
            len(ds.quads),
            len(ds.graphs),
            families,
        ]
    )
    data, pin = close(arena, manifest, src)
    return data, [
        pin,
        src.state,
        manifest.digest,
        src.dataset_digest,
        len(data),
        len(ds.quads),
    ]


def fixture() -> dict[str, bytes]:
    files = {}
    src = base.build_source(ROWS, ["empty"])
    files["source.bin"] = src
    whole = dataset(src)
    local = []
    for name, rows, empty in (("left", ROWS[:1], []), ("right", ROWS[1:], ["empty"])):
        data = base.build_source(rows, empty)
        files[f"{name}-source.bin"] = data
        part = dataset(data)
        pub, member_record = member(part)
        files[f"{name}.bin"] = pub
        local.append((part, member_record))
    cut = [1, *whole.quads[1]]

    def make_set(mode: str) -> tuple[bytes, str]:
        arena = Arena()
        d = arena.put([3, 0, whole.keys])
        g = arena.put([3, 1, whole.graphs])
        entries = []
        for i, (part, binding) in enumerate(local):
            pairs = sorted((pos, whole.blank[name]) for name, pos in part.blank.items())
            if mode == "wrong-blank" and i == 0:
                pairs = [(p, whole.blank["other"]) for p, _ in pairs]
            mapping = arena.put([3, 0, pairs])
            entries.append((binding, len(pairs), mapping))
        fences = [([0], cut), (cut, [2])]
        if mode == "gap":
            fences[1] = ([1, *whole.quads[2]], [2])
        if mode == "overlap":
            fences[0] = ([0], [1, *whole.quads[2]])
        at = arena.end
        page = arena.put(
            [
                "shards",
                0,
                [
                    [lo, hi, [*binding, [2, count, mapping.record(at)]]]
                    for (lo, hi), (binding, count, mapping) in zip(
                        fences, entries, strict=True
                    )
                ],
            ]
        )
        at = arena.end
        manifest = arena.put(
            [
                0,
                2,
                whole.source.dataset_digest,
                len(whole.keys),
                len(whole.quads),
                len(whole.graphs),
                [1, d.record(at), g.record(at), page.record(at)],
            ]
        )
        data, pin = close(arena, manifest, whole.source)
        return data, pin.hex()

    pubs = {}
    for case in ("complete", "gap", "overlap", "wrong-blank"):
        files[f"set-{case}.bin"], pubs[case] = make_set(case)
    # A valid different publication substituted at the same resolver address.
    stale_rows = [(s, p, "tale" if o == "tail" else o, g) for s, p, o, g in ROWS[1:]]
    stale_src = base.build_source(stale_rows, ["empty"])
    files["stale.bin"], _ = member(dataset(stale_src))
    assert len(files["stale.bin"]) == len(files["right.bin"])
    prefix = whole.quads[0][:2]
    matching = [r for r in whole.quads if r[:2] == prefix]
    assert len(matching) == 2
    cases = {
        "source_state": whole.source.state.hex(),
        "projection": whole.source.dataset_digest.hex(),
        "pins": pubs,
        "members": [b[0].hex() for _, b in local],
        "partition_cut": cut,
        "prefix_sp": prefix,
        "nonmatching_graph": whole.terms.index(base.iri("elsewhere")) + 1,
        "rows": matching,
        "empty": "empty",
        "blank_positions": {
            "global": whole.blank,
            "left": local[0][0].blank,
            "right": local[1][0].blank,
        },
        "scenarios": [
            ["complete", "both", "any", "exact", 2],
            ["complete", "right withheld", "any", "incomplete", 1],
            ["complete", "both", "nonmatching graph", "absent", 0],
            ["complete", "right withheld", "nonmatching graph", "incomplete", 0],
            [
                "complete",
                "substitute stale.bin for right",
                "any",
                "failed/identity",
                None,
            ],
            ["gap", "both", "any", "failed/structure", None],
            ["overlap", "both", "any", "failed/structure", None],
            ["wrong-blank", "both", "any", "not certified", None],
            ["wrong-blank", "right withheld", "any", "not certified", None],
        ],
        "blank_queries": {
            "shared_object": whole.terms.index((3, cbor2.dumps(whole.blank["shared"])))
            + 1,
            "shared_rows": [
                row
                for row in whole.quads
                if whole.terms[row[2] - 1] == (3, cbor2.dumps(whole.blank["shared"]))
            ],
            "object_order": sorted(
                whole.quads, key=lambda row: (row[2], row[0], row[1], row[3])
            ),
        },
        "join": {
            **{
                name: whole.terms.index(base.iri(name)) + 1
                for name in ("p", "q", "tail")
            },
            "projected_rows": [
                whole.terms.index((3, cbor2.dumps(whole.blank["shared"]))) + 1
            ]
            * 2,
        },
        "graph_inventory": whole.graphs,
    }
    files["cases.json"] = (json.dumps(cases, indent=2) + "\n").encode()
    files["SHA256SUMS"] = "".join(
        f"{hashlib.sha256(v).hexdigest()}  {k}\n" for k, v in sorted(files.items())
    ).encode()
    return files


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    check = parser.parse_args().check
    for name, raw in fixture().items():
        path = OUT / name
        if check:
            if path.read_bytes() != raw:
                raise SystemExit(f"snapshot shard fixture differs: {name}")
        else:
            OUT.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)


if __name__ == "__main__":
    main()
