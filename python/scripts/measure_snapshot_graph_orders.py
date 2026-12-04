# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Measure physical native ranges for graph-predicate and graph-object patterns."""

import argparse
import json
from time import perf_counter
from typing import Any

import cbor2

import gen_native_snapshot_vectors as native
from _snapshot_frames import BLOCK
from _snapshot_publication import Bounds, Location
from gen_snapshot_publication import holder
from gts.v2._decode import WireError, _Decoder

COUNT = 32768
PAGE_ROWS = 256
FANOUT = 16
Quad = tuple[int, int, int, int]
LAYOUTS = {
    "four": (1, 2, 3, 4),
    "six": (1, 2, 3, 4, 8, 9),
    "seven": tuple(range(1, 8)),
    "nine": tuple(range(1, 10)),
}


def workload() -> tuple[list[Any], list[Quad], bytes]:
    source: list[
        tuple[
            native.base.Spec,
            native.base.Spec,
            native.base.Spec,
            native.base.Spec | None,
        ]
    ] = []
    for n in range(COUNT):
        graph = n // (COUNT // 2)
        predicate = 0 if n == COUNT - 1 else graph
        obj = 1 if n == 0 else graph
        source.append((f"s{n:05}", f"p{predicate}", f"o{obj}", f"g{graph}"))
    base = native.base.read_source(native.base.build_source(source, []))
    terms = sorted(
        {term for s, p, o, g in base.quads for term in (s, p, o, g[1])},
        key=native.base.term_key,
    )
    ranks = {term: i for i, term in enumerate(terms, 1)}
    rows = [(ranks[s], ranks[p], ranks[o], ranks[g[1]]) for s, p, o, g in base.quads]
    return terms, rows, base.dataset_digest


def layout(
    orders: tuple[int, ...], terms: list[Any], rows: list[Quad], dataset: bytes
) -> tuple[bytes, Location]:
    art = native.Artifact()
    links = []
    graphs = [(1, COUNT // 2), (2, COUNT // 2)]
    for family in (0, 1, *(1 + order for order in orders)):
        if family == 0:
            entries = terms
        elif family == 1:
            entries = graphs
        else:
            permutation = native.ORDERS[family - 1]
            entries = sorted(tuple(row[i] for i in permutation) for row in rows)
        top, _ = native.tree(art, family, entries, page_rows=PAGE_ROWS, fanout=FANOUT)
        links.append((family, top.location))
    start = len(art.data)
    manifest = art.append(
        [
            0,
            1,
            dataset,
            len(terms),
            len(rows),
            len(graphs),
            [[family, ref.relative_to(start)] for family, ref in links],
        ]
    )
    return bytes(art.data), Location(
        manifest.digest, start, manifest.encoded_length, manifest.decoded_length
    )


def scan(
    data: bytes,
    manifest: Location,
    order: int,
    bound: dict[int, int],
    expected: list[Quad],
) -> dict[str, int]:
    source = holder(data, Bounds(1 << 20, 1 << 32, 1 << 24))
    perm = native.ORDERS[order]
    prefix = []
    for slot in perm:
        if slot not in bound:
            break
        prefix.append(bound[slot])
    lo = [*prefix, *([0] * (4 - len(prefix)))]
    hi = [*prefix, *([native.MAX] * (4 - len(prefix)))]
    dec = manifest.read(source, BLOCK)
    top = cbor2.loads(dec.data[dec.offset :])
    matches: list[Quad] = []
    examined = 0
    s, p, o, g = (perm.index(slot) for slot in range(4))

    def visit(parent: int, raw: list[Any], upper: list[int] | None) -> None:
        nonlocal examined
        loc = Location.parse(_Decoder(cbor2.dumps(raw), 0, WireError), parent)
        payload = loc.read(source, BLOCK)
        page = cbor2.loads(payload.data[payload.offset :])
        assert page[1] == order + 1
        if page[0] == 2:
            children = page[3]
            for i, (_, first, child) in enumerate(children):
                fence = children[i + 1][1] if i + 1 < len(children) else upper
                if first <= hi and (fence is None or lo < fence):
                    visit(loc.start, child, fence)
            return
        assert page[0] == 3
        previous: list[int] = []
        for index, record in enumerate(page[2]):
            key = record if not index else previous[: record[0]] + record[1:]
            examined += 1
            if all(key[perm.index(slot)] == value for slot, value in bound.items()):
                matches.append((key[s], key[p], key[o], key[g]))
            previous = key

    visit(manifest.start, dict(top[6])[1 + order], None)
    assert sorted(matches) == expected
    return {
        "order": order,
        "prefix": len(prefix),
        "requests": source.requests,
        "encoded": source.physical_bytes,
        "decoded": source.decoded_bytes,
        "rows_examined": examined,
        "hits": len(matches),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--layout", choices=LAYOUTS, help="measure one layout in isolation"
    )
    selected = parser.parse_args().layout
    terms, rows, dataset = workload()
    terms_by_name = {t[1]: i for i, t in enumerate(terms, 1)}
    ids = {
        name: terms_by_name[native.base.iri(name)[1]]
        for name in ("p0", "p1", "o0", "o1", "g0", "g1")
    }
    patterns = {
        "gp_absent": {3: ids["g0"], 1: ids["p1"]},
        "gp_one": {3: ids["g1"], 1: ids["p0"]},
        "go_absent": {3: ids["g1"], 2: ids["o0"]},
        "go_one": {3: ids["g0"], 2: ids["o1"]},
    }
    output: dict[str, Any] = {
        "quads": len(rows),
        "page_rows": PAGE_ROWS,
        "fanout": FANOUT,
        "dataset": dataset.hex(),
        "layouts": {},
    }
    for label, orders in LAYOUTS.items():
        if selected and label != selected:
            continue
        started = perf_counter()
        data, manifest = layout(orders, terms, rows, dataset)
        build_seconds = perf_counter() - started
        results = {}
        for name, pattern in patterns.items():
            expected = sorted(
                q for q in rows if all(q[slot] == v for slot, v in pattern.items())
            )
            choices = [
                scan(data, manifest, order, pattern, expected)
                for order in orders
                if native.ORDERS[order][0] in pattern
            ]
            results[name] = min(
                choices, key=lambda q: (q["encoded"], q["requests"], q["order"])
            )
        output["layouts"][label] = {
            "bytes": len(data),
            "build_seconds": build_seconds,
            "queries": results,
        }
    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
