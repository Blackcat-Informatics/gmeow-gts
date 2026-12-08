# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Build the worked public native-layout fixture and its source oracle."""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

import cbor2

import gen_snapshot_vectors as base
from _snapshot_frames import BLOCK, HEADER, REGISTRY, opener, snapshot_frame
from gts.v2.content import ContentRead
from gts.v2.frame import decode_frame

OUT = base.ROOT / "vectors" / "v2" / "P10" / "snapshot-native-layout"
PAGE_ROWS, FANOUT = 3, 2
MAX = (1 << 64) - 1
ORDERS = {
    1: (0, 1, 2, 3),
    2: (1, 2, 0, 3),
    3: (2, 0, 1, 3),
    4: (3, 0, 1, 2),
    5: (0, 2, 1, 3),
    6: (1, 0, 2, 3),
    7: (2, 1, 0, 3),
    8: (3, 1, 2, 0),
    9: (3, 2, 0, 1),
}
type Key = int | tuple[Any, ...]


@dataclass(frozen=True)
class Location:
    digest: bytes
    start: int
    encoded_length: int
    decoded_length: int

    def relative_to(self, parent: int) -> list[Any]:
        return [
            self.digest,
            parent - self.start,
            self.encoded_length,
            self.decoded_length,
        ]


@dataclass
class Artifact:
    data: bytearray = field(default_factory=lambda: bytearray(HEADER))
    predecessor: bytes = field(default_factory=opener)

    def append(self, body: list[Any]) -> Location:
        wire = snapshot_frame(self.predecessor, BLOCK, body)
        frame = decode_frame(wire, registry_version=REGISTRY)
        loc = Location(
            frame.payload_digest, len(self.data), len(wire), frame.decoded_length
        )
        self.data.extend(wire)
        self.predecessor = frame.identifier
        return loc


@dataclass
class Node:
    key: Key | None
    first: int
    count: int
    height: int
    location: Location


def prefix_page(keys: list[Any]) -> list[Any]:
    records: list[Any] = keys[:1]
    for previous, current in zip(keys, keys[1:], strict=False):
        common = next(i for i in range(4) if previous[i] != current[i])
        records.append((common, *current[common:]))
    return records


def tree(
    artifact: Artifact,
    family: int,
    entries: list[Any],
    *,
    page_rows: int = PAGE_ROWS,
    fanout: int = FANOUT,
) -> tuple[Node, list[Node]]:
    def place(key: Key | None, first: int, count: int, height: int, value: Any) -> Node:
        return Node(key, first, count, height, artifact.append(value))

    leaves = []
    for first in range(0, max(1, len(entries)), page_rows):
        group = entries[first : first + page_rows]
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
        for index in range(0, len(level), fanout):
            children = level[index : index + fanout]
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
                        [
                            [c.first, c.key, c.location.relative_to(len(artifact.data))]
                            for c in children
                        ],
                    ],
                )
            )
        level = parents
    return level[0], leaves


def tiny_packings(outputs: dict[str, bytes]) -> dict[str, Any]:
    """Encode the same small selected state with inline and separate family leaves."""
    source_bytes = base.build_source([("a", "p", "z", None)], ["empty"])
    source = base.read_source(source_bytes)
    outputs["tiny-source.bin"] = source_bytes
    terms = sorted(
        [base.iri(name) for name in ("a", "p", "z", "empty")], key=base.term_key
    )
    rank = {term: i for i, term in enumerate(terms, 1)}
    row = (rank[base.iri("a")], rank[base.iri("p")], rank[base.iri("z")], 0)
    families: list[tuple[int, list[Any]]] = [
        (0, terms),
        (1, [[rank[base.iri("empty")], 0]]),
    ]
    for code in range(1, 5):
        families.append((1 + code, [[row[i] for i in ORDERS[code]]]))
    cases: dict[str, Any] = {
        "source_state": source.state.hex(),
        "dataset_digest": source.dataset_digest.hex(),
        "graph_id": rank[base.iri("empty")],
        "matching_row": row,
    }
    for packing in ("inline", "located"):
        art = Artifact()
        homes: list[list[Any]] = []
        if packing == "inline":
            homes = [[f, [3, records]] for f, records in families]
        else:
            locations = [(f, art.append([3, f, records])) for f, records in families]
            homes = [[f, loc.relative_to(len(art.data))] for f, loc in locations]
        manifest = art.append([0, 1, source.dataset_digest, len(terms), 1, 1, homes])
        if manifest.decoded_length > 4096:
            raise ValueError("the tiny packing exceeds the manifest limit")
        name = f"tiny-{packing}.bin"
        outputs[name] = bytes(art.data)
        deciding = manifest.digest if packing == "inline" else locations[1][1].digest
        evidence = (
            [manifest.digest] if packing == "inline" else [manifest.digest, deciding]
        )
        cases[packing] = {
            "file": name,
            "manifest": manifest.digest.hex(),
            "start": manifest.start,
            "encoded_length": manifest.encoded_length,
            "decoded_length": manifest.decoded_length,
            "empty_graph": {
                "operation": "quad scan in the named graph",
                "outcome": "absent",
                "evidence": [x.hex() for x in evidence],
                "withheld": deciding.hex(),
                "withheld_outcome": "incomplete",
            },
        }
    return cases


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
    # This compacted source itself is IMPORT(Q,G0). Verify canonical blank
    # positions before taking its labels and digest as the fixture oracle.
    source_read = base.read_content(source_bytes)
    assert isinstance(source_read, ContentRead)
    fold = source_read.fold
    if fold is None or fold.blank_positions is None or fold.records.suppression:
        raise ValueError(
            "the fixture requires a labelled import containing only Q and G0"
        )
    for term_id, position in fold.blank_positions.items():
        blank = fold.terms.term(term_id)
        if not isinstance(blank, base.Blank) or blank.label != cbor2.dumps(position):
            raise ValueError("the fixture source has a noncanonical blank label")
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
    rows.sort()
    counts = Counter(g for *_, g in rows if g)
    counts.update({rank[g]: 0 for g in source.empty_graphs})
    graphs = sorted(counts.items())

    def layout(
        forge: bool, orders: tuple[int, ...]
    ) -> tuple[Artifact, Location, dict[int, list[Node]]]:
        artifact = Artifact()
        roots = []
        pages: dict[int, list[Node]] = {}
        for family, entries in ((0, dictionary_keys), (1, graphs)):
            top, _ = tree(artifact, family, entries)
            roots.append((family, top))
        for code in orders:
            permutation = ORDERS[code]
            family_rows = rows
            if forge and code == 3:
                s, p, o, g = rows[0]
                replacement = (
                    s,
                    p,
                    rank[base.iri("q")] if o != rank[base.iri("q")] else s,
                    g,
                )
                family_rows = [replacement, *rows[1:]]
                if len(set(family_rows)) != len(rows) or set(family_rows) == set(rows):
                    raise ValueError("the false order needs a distinct replacement")
            keys = sorted(tuple(row[i] for i in permutation) for row in family_rows)
            top, leaves = tree(artifact, 1 + code, keys)
            roots.append((1 + code, top))
            pages[code] = leaves
        offset = len(artifact.data)
        manifest = artifact.append(
            [
                0,
                1,
                source.dataset_digest,
                len(dictionary),
                len(rows),
                len(graphs),
                [[family, top.location.relative_to(offset)] for family, top in roots],
            ]
        )
        return artifact, manifest, pages

    seven = tuple(range(1, 8))
    artifact, manifest, pages = layout(False, seven)
    forged, false_manifest, _ = layout(True, seven)
    graph_artifact, graph_manifest, graph_pages = layout(False, (1, 2, 3, 4, 8, 9))
    pin = manifest.digest.hex()
    outputs = {
        "source.bin": source_bytes,
        "snapshot.bin": bytes(artifact.data),
        "false-order.bin": bytes(forged.data),
        "graph-scoped.bin": bytes(graph_artifact.data),
    }
    obj = rank[base.iri("shared")]
    reverse = sorted(
        (row for row in rows if row[2] == obj),
        key=lambda r: tuple(r[i] for i in ORDERS[3]),
    )
    key_rows = sorted(tuple(row[i] for i in ORDERS[3]) for row in rows)
    target = next(
        page
        for page in pages[3]
        if all(key[0] == obj for key in key_rows[page.first : page.first + page.count])
    )
    unavailable = {key for key in key_rows[target.first : target.first + target.count]}
    after_loss = [
        r for r in reverse if tuple(r[i] for i in ORDERS[3]) not in unavailable
    ]
    full = cbor2.dumps((MAX, MAX, MAX, MAX))
    graph_queries = []
    for code, fixed in ((8, rank[base.iri("p")]), (9, obj)):
        prefix = (rank[base.iri("g1")], fixed)
        permutation = ORDERS[code]
        ordered = sorted(rows, key=lambda row: tuple(row[i] for i in permutation))
        hits = [r for r in ordered if tuple(r[i] for i in permutation[:2]) == prefix]
        decisive = [
            (
                leaf,
                [r for r in ordered[leaf.first : leaf.first + leaf.count] if r in hits],
            )
            for leaf in graph_pages[code]
        ]
        matched = [(leaf, group) for leaf, group in decisive if group]
        if len(matched) < 2:
            raise ValueError(
                "each graph-bound point interval must span at least two pages"
            )
        withheld, lost = matched[-1]
        graph_queries.append(
            {
                "order": code,
                "prefix": prefix,
                "rows": hits,
                "withheld": withheld.location.digest.hex(),
                "partial": [r for r in hits if r not in lost],
            }
        )
    cases = {
        "source_state": source.state.hex(),
        "dataset_digest": source.dataset_digest.hex(),
        "pin": pin,
        "dictionary": [[rank[t], cbor2.dumps(t).hex()] for t in dictionary],
        "graphs": graphs,
        "quads_spog": sorted(rows),
        "tiny_packings": tiny_packings(outputs),
        "graph_scoped": {
            "manifest": graph_manifest.digest.hex(),
            "start": graph_manifest.start,
            "encoded": graph_manifest.encoded_length,
            "decoded": graph_manifest.decoded_length,
            "queries": graph_queries,
        },
        "queries": [
            {"order": 3, "prefix": [obj], "outcome": "exact", "rows": reverse},
            {
                "order": 3,
                "prefix": [obj],
                "withheld": target.location.digest.hex(),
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
                "term": cbor2.dumps(dictionary[-1]).hex(),
                "id": len(dictionary),
            },
            {
                "op": "resolve",
                "id": len(dictionary),
                "term": cbor2.dumps(dictionary[-1]).hex(),
            },
            {
                "op": "lookup",
                "term": cbor2.dumps(base.iri("not-in-dictionary")).hex(),
                "outcome": "absent",
            },
        ],
        "manifest": {
            "start": manifest.start,
            "encoded_length": manifest.encoded_length,
            "decoded_length": manifest.decoded_length,
        },
        "certification": [
            ["snapshot.bin", pin, "certified"],
            ["false-order.bin", false_manifest.digest.hex(), "not certified"],
        ],
        "uint_boundaries": {
            "full_width_quad_key": full.hex(),
            "last_parent_start": str(MAX),
            "backward_distance": 1,
            "encoded_length": 1,
            "child_start": str(MAX - 1),
            "invalid_extents": [
                {"parent": str(MAX - 1), "back": str(MAX), "encoded": 1},
                {"parent": str(MAX), "back": "1", "encoded": 2},
            ],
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


def native_prefix() -> tuple[bytes, int, int, int, bytes]:
    """Return the native prefix, manifest offset, both lengths and payload digest."""
    outputs = fixture()
    cases = json.loads(outputs["cases.json"])
    extent = cases["manifest"]
    return (
        outputs["snapshot.bin"],
        extent["start"],
        extent["encoded_length"],
        extent["decoded_length"],
        bytes.fromhex(cases["pin"]),
    )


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
