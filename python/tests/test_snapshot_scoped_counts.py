# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Read the scoped-count corpus against the selected projection and the core scan."""

from pathlib import Path

import cbor2
import pytest

from test_snapshot_descriptor_vectors import DOC, PHYSICAL, load, opened

with pytest.MonkeyPatch.context() as path:
    path.syspath_prepend(str(Path(__file__).resolve().parents[1] / "scripts"))
    from _snapshot_publication import BLOCK, Bounds, DiscoveryError, Location, RangeRead
    from gen_snapshot_vectors import read_source


def bounded_block(source, parent, ref):
    digest, back, size, decoded = ref
    assert 0 < size <= back <= parent and decoded <= 4096
    cursor = Location(digest, parent - back, size, decoded).read(source, BLOCK)
    wire = bytes(cursor.data[cursor.offset :])
    value = cbor2.loads(wire)
    assert cbor2.dumps(value, canonical=True) == wire
    return value


def test_scope_counts_refine_only_the_selected_projection():
    case = next(v for v in DOC["variants"] if v["segment"] == "scoped-counts.bin")
    data = load(case["segment"])
    graph = read_source((PHYSICAL / case["source"]).read_bytes())
    reader, _, manifest = opened(case["segment"])
    assert graph.state.hex() == case["source_state"]
    assert graph.dataset_digest == manifest[2] == bytes.fromhex(case["dataset"])
    assert (case["variant"], case["audience"]) == (1, 1)
    dictionary = dict(manifest[6])[0][1]
    ranks = {tuple(term): idx for idx, term in enumerate(dictionary, 1)}
    rows = sorted(
        (0 if len(g) == 1 else ranks[g[1]], ranks[s], ranks[p], ranks[o])
        for s, p, o, g in graph.quads
    )
    inventory = {ranks[g] for g in graph.empty_graphs} | {r[0] for r in rows if r[0]}
    assert manifest[3:6] == [len(dictionary), len(rows), len(inventory)]
    assert dict(manifest[6])[1][1] == [
        [g, sum(r[0] == g for r in rows)] for g in sorted(inventory)
    ]

    # Read the independent GSPO core family, including its front-coded keys.
    keys = dict(manifest[6])[5][1]
    core = [tuple(keys[0])]
    for width, *tail in keys[1:]:
        core.append((*core[-1][:width], *tail))
    assert core == rows
    q = case["predicate"]
    assert dictionary[q - 1] == [1, "https://example.org/q"]
    matches = [r for r in core if r[2] == q]
    observed = set()
    for kind, coverage in ((3, 3), (4, 4)):
        leaf, target = reader.lookup(
            case["manifest_offset"], manifest, bytes([1, kind, 1])
        )
        assert target[:2] == [2, coverage]
        detail_reader = RangeRead(
            lambda start, length: data[start : start + length],
            len(data),
            Bounds(64, len(data) * 2, len(data)),
        )
        ref = target[3]
        root = leaf - ref[1]
        tag, key, revision, orders, scopes = bounded_block(detail_reader, leaf, ref)
        assert (tag, key, revision) == ("counts", kind, 1)
        assert orders == [family - 1 for family, _ in manifest[6] if family >= 2]
        assert [s[0] for s in scopes] == [
            [0],
            [1, 0],
            *([1, g] for g in sorted(inventory)),
        ]
        assert detail_reader.requests == 1
        for scope, total, features, levels in scopes:
            subset = [r for r in core if scope == [0] or r[0] == scope[1]]
            assert total == len(subset)
            assert features == [[1, q], [2, 1], [2, 2]]
            sizes = [n for n, _ in levels]
            assert sizes == sorted(set(sizes))
            assert (sizes == [0]) if not total else 1 <= sizes[0] <= sizes[-1] <= total
            assert 1 <= len(sizes) <= (1 if kind == 3 else 8)
            intervals = []
            for n, ref in levels:
                tag, hits = bounded_block(detail_reader, root, ref)
                assert tag == "hits" and len(hits) == len(features)
                for (feature, arg), hit in zip(features, hits, strict=True):
                    assert hit == sum(
                        (r[2] if feature == 1 else dictionary[r[3] - 1][0]) == arg
                        for r in subset[:n]
                    )
                count = sum(r[2] == q for r in subset)
                if kind == 3:
                    estimate = total * hits[0] // n if n else 0
                    if len(scope) == 2 and estimate:
                        observed.add(scope[1])
                else:
                    low, high = hits[0], hits[0] + (total - n)
                    assert low <= count <= high
                    if intervals:
                        assert intervals[-1][0] <= low and high <= intervals[-1][1]
                    intervals.append([low, high])
            if kind == 4 and scope == [0]:
                assert intervals == case["whole_predicate_intervals"]
                check_independent_fetch(data, root, levels[-1][1], len(matches))

    assert sorted(observed) == case["estimated_candidate_graphs"]
    assert sorted({row[0] for row in matches}) == case["matching_graphs"]
    prioritized = sorted(core, key=lambda row: row[0] not in observed)
    assert sorted(r for r in prioritized if r[2] == q) == matches
    assert any(r[0] not in observed for r in matches)


def check_independent_fetch(data, root, last, expected):
    """A caller can fetch the final level without fetching the first."""
    start = root - last[1]
    selective = RangeRead(
        lambda pos, size: data[pos : pos + size] if pos == start else None,
        len(data),
        Bounds(1, last[2], last[2]),
    )
    assert bounded_block(selective, root, last)[1][0] == expected
    assert selective.trace == [(start, last[2])]
    with pytest.raises(DiscoveryError, match="withheld"):
        bounded_block(
            RangeRead(lambda *_: None, len(data), Bounds(1, len(data), len(data))),
            root,
            last,
        )
