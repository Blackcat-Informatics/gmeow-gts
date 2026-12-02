# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Build the worked public native-layout proposal fixture and its source oracle."""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from dataclasses import dataclass
from typing import Any

import cbor2

import gen_snapshot_vectors as base
from gts.v2.rebuild import unit_digest

OUT = base.OUT.parent / "snapshot-native-layout"
PAGE_ROWS, FANOUT = 3, 2
MAX = (1 << 64) - 1
ORDERS = {1: (0, 1, 2, 3), 2: (1, 2, 0, 3), 3: (2, 0, 1, 3), 4: (3, 0, 1, 2)}
type Key = int | tuple[Any, ...]


@dataclass
class Node:
    key: Key | None
    first: int
    count: int
    height: int
    location: tuple[bytes, int, int]


def prefix_page(keys: list[Any]) -> list[Any]:
    records: list[Any] = keys[:1]
    for previous, current in zip(keys, keys[1:], strict=False):
        common = next(i for i in range(4) if previous[i] != current[i])
        records.append((common, *current[common:]))
    return records


def tree(buffer: bytearray, family: int, entries: list[Any]) -> tuple[Node, list[Node]]:
    def place(key: Key | None, first: int, count: int, height: int, value: Any) -> Node:
        data = cbor2.dumps(value)
        node = Node(
            key, first, count, height, (unit_digest(data), len(buffer), len(data))
        )
        buffer.extend(data)
        return node

    leaves = []
    for first in range(0, max(1, len(entries)), PAGE_ROWS):
        group = entries[first : first + PAGE_ROWS]
        key = (group[0][0] if family == 1 else group[0]) if group else None
        leaves.append(
            place(
                key,
                first,
                len(group),
                0,
                [3, family, prefix_page(group) if family >= 2 else group],
            )
        )
    level = leaves
    while len(level) > 1:
        parents = []
        for index in range(0, len(level), FANOUT):
            children = level[index : index + FANOUT]
            head = children[0]
            height = head.height + 1
            parents.append(
                place(
                    head.key,
                    head.first,
                    sum(c.count for c in children),
                    height,
                    [
                        2,
                        family,
                        height,
                        [[c.first, c.key, c.location] for c in children],
                    ],
                )
            )
        level = parents
    return level[0], leaves


def root_record(root: Node) -> list[Any]:
    return [root.count, root.height, root.location]


def fixture() -> dict[str, bytes]:
    # The object "shared" spans several directories in OSPG. Empty graphs make the
    # graph inventory larger than the manifest. Scalar and quoted terms have one
    # global dictionary regardless of which permutation is read.
    statements: list[tuple[base.Spec, base.Spec, base.Spec, base.Spec | None]] = [
        (f"s{i:02}", "p", "shared", None if i % 3 == 0 else f"g{i % 3}")
        for i in range(15)
    ]
    statements.extend(
        [
            ("a", "p", "a", None),
            ("z", "p", "z", "g1"),
            ("aa", "q", ("triple", "z", "p", "a"), "g1"),
            ("z", "q", ("blank", "x"), "g2"),
        ]
    )
    source_bytes = base.build_source(statements, [f"empty{i:03}" for i in range(96)])
    source = base.read_source(source_bytes)
    terms = set(source.empty_graphs)
    for s, p, o, g in source.quads:
        terms.update((s, p, o))
        if len(g) == 2:
            terms.add(g[1])
    pending = list(terms)
    while pending:
        term = pending.pop()
        if term[0] == 4:
            for child in term[1:]:
                if child not in terms:
                    terms.add(child)
                    pending.append(child)
    dictionary = sorted(terms, key=base.term_key)
    rank = {term: i for i, term in enumerate(dictionary, 1)}
    dictionary_keys = [
        (4, base.depth(term), *(rank[c] for c in term[1:])) if term[0] == 4 else term
        for term in dictionary
    ]
    rows = [
        (rank[s], rank[p], rank[o], rank[g[1]] if len(g) == 2 else 0)
        for s, p, o, g in source.quads
    ]
    counts = Counter(g for *_, g in rows if g)
    counts.update({rank[g]: 0 for g in source.empty_graphs})
    graphs = sorted(counts.items())
    body = bytearray()
    dict_root, _ = tree(body, 0, dictionary_keys)
    graph_root, _ = tree(body, 1, graphs)
    order_roots = []
    pages: list[Node] = []
    for code, permutation in ORDERS.items():
        keys = sorted(tuple(row[i] for i in permutation) for row in rows)
        top, leaves = tree(body, 1 + code, keys)
        order_roots.append([code, root_record(top)])
        if code == 3:
            pages = leaves
    manifest = [
        1,
        2,
        [1, source.state],
        [1, 1],
        [1],
        [len(rows), source.dataset_digest],
        [PAGE_ROWS, FANOUT],
        root_record(dict_root),
        root_record(graph_root),
        order_roots,
        [],
        [],
    ]
    outputs = {"source.bin": source_bytes}

    def emit(name: str, value: list[Any], blocks: bytearray = body) -> str:
        data = cbor2.dumps(value)
        outputs[name] = bytes(blocks) + data + base.trailer(len(blocks), len(data))
        return unit_digest(data).hex()

    pin = emit("snapshot.bin", manifest)
    unknown_pin = emit("unknown-required.bin", [*manifest[:-2], [99], []])
    advisory_pin = emit("unknown-advisory.bin", [*manifest[:-2], [], [99]])
    # Rebuild both final physical trees so even their offsets authenticate.
    # All other families and the manifest's source binding stay genuine.
    altered = body[: pages[0].location[1]]
    false_rows = list(rows)
    s, p, o, g = false_rows[0]
    false_rows[0] = (s, p, rank[base.iri("q")] if o != rank[base.iri("q")] else s, g)
    if len(set(false_rows)) != len(rows) or set(false_rows) == set(rows):
        raise ValueError("the forged order needs a distinct replacement")
    false_roots = order_roots[:2]
    for code, data_rows in ((3, false_rows), (4, rows)):
        keys = sorted(tuple(r[i] for i in ORDERS[code]) for r in data_rows)
        top, _ = tree(altered, 1 + code, keys)
        false_roots.append([code, root_record(top)])
    forged_pin = emit("false-order.bin", [*manifest[:9], false_roots, [], []], altered)
    obj = rank[base.iri("shared")]
    reverse = sorted(
        (row for row in rows if row[2] == obj),
        key=lambda r: tuple(r[i] for i in ORDERS[3]),
    )
    key_rows = sorted(tuple(row[i] for i in ORDERS[3]) for row in rows)
    target = next(
        page
        for page in pages
        if all(key[0] == obj for key in key_rows[page.first : page.first + page.count])
    )
    unavailable = {key for key in key_rows[target.first : target.first + target.count]}
    after_loss = [
        r for r in reverse if tuple(r[i] for i in ORDERS[3]) not in unavailable
    ]
    full = cbor2.dumps((MAX, MAX, MAX, MAX))
    cases = {
        "source_state": source.state.hex(),
        "dataset_digest": source.dataset_digest.hex(),
        "pin": pin,
        "dictionary": [[rank[t], cbor2.dumps(t).hex()] for t in dictionary],
        "graphs": graphs,
        "quads_spog": sorted(rows),
        "queries": [
            {"order": 3, "prefix": [obj], "outcome": "exact", "rows": reverse},
            {
                "order": 3,
                "prefix": [obj],
                "withheld": target.location[0].hex(),
                "outcome": "incomplete",
                "rows": after_loss,
            },
            {
                "order": 4,
                "prefix": [0],
                "outcome": "exact",
                "rows": sorted(r for r in rows if r[3] == 0),
            },
            {
                "order": 4,
                "prefix": [rank[base.iri("g1")]],
                "outcome": "exact",
                "rows": sorted(r for r in rows if r[3] == rank[base.iri("g1")]),
            },
            {
                "order": 4,
                "prefix": [],
                "named_only": True,
                "outcome": "exact",
                "rows": sorted(
                    (r for r in rows if r[3]),
                    key=lambda r: tuple(r[i] for i in ORDERS[4]),
                ),
            },
            {
                "order": 4,
                "prefix": [rank[base.iri("empty000")]],
                "outcome": "absent",
                "rows": [],
            },
        ],
        "lookups": [
            {"op": "lookup", "term": cbor2.dumps(base.iri("shared")).hex(), "id": obj},
            {"op": "resolve", "id": obj, "term": cbor2.dumps(base.iri("shared")).hex()},
            {
                "op": "lookup",
                "term": cbor2.dumps(base.iri("not-in-dictionary")).hex(),
                "outcome": "absent",
            },
        ],
        "extensions": [
            ["unknown-required.bin", unknown_pin, "unsupported/capability"],
            ["unknown-advisory.bin", advisory_pin, "exact"],
        ],
        "certification": [
            ["snapshot.bin", pin, "certified"],
            ["false-order.bin", forged_pin, "not certified"],
        ],
        "uint_boundaries": {
            "full_width_quad_key": full.hex(),
            "largest_block_offset": str(MAX - 34),
            "block_length": 1,
            "object_length": str(MAX),
            "extent_limit": str(MAX - 33),
        },
    }
    outputs["cases.json"] = (
        json.dumps(cases, indent=2, ensure_ascii=False) + "\n"
    ).encode()
    outputs["SHA256SUMS"] = "".join(
        f"{hashlib.sha256(data).hexdigest()}  {name}\n"
        for name, data in sorted(outputs.items())
    ).encode()
    return outputs


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    check = parser.parse_args().check
    outputs = fixture()
    if check:
        for name, data in outputs.items():
            if (OUT / name).read_bytes() != data:
                raise SystemExit(f"native snapshot fixture differs: {name}")
        return
    OUT.mkdir(parents=True, exist_ok=True)
    for name, data in outputs.items():
        (OUT / name).write_bytes(data)


if __name__ == "__main__":
    main()
