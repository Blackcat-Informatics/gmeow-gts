# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Read both historical release cards before fetching either executable carrier."""

import json
from collections.abc import Callable
from pathlib import Path

import cbor2
import pytest

from gts.v2 import read_content
from gts.v2.blobs import blob_set
from gts.v2.dictionary import Iri
from gts.v2.fold_labelling import FoldLabellingBudget
from gts.v2.lines import LineResult
from gts.v2.records import BlobReference
from gts.v2.rows import QuadRow

with pytest.MonkeyPatch.context() as path:
    path.syspath_prepend(str(Path(__file__).resolve().parents[1] / "scripts"))
    from _snapshot_frames import BLOCK, HEADER
    from _snapshot_publication import Bounds, Location, RangeRead, Selector, discover
    from gen_native_snapshot_vectors import prefix_page
    from gen_snapshot_publication import ORDERS

SUITE = Path(__file__).resolve().parents[2] / "vectors/v2/P10/snapshot-release-card"
SUITE_CASE = json.loads((SUITE / "cases.json").read_bytes())


def read_block(reader: RangeRead, location: Location):
    cursor = location.read(reader, BLOCK)
    raw = bytes(cursor.data[cursor.offset :])
    body = cbor2.loads(raw)
    assert cbor2.dumps(body, canonical=True) == raw
    return body


def located(parent: int, reference: list) -> Location:
    digest, back, size, decoded = reference
    assert 0 < size <= back <= parent
    return Location(digest, parent - back, size, decoded)


def check_layout(reader: RangeRead, location: Location, rows: set, dataset: bytes):
    tag, revision, digest, terms, quads, graphs, families = read_block(reader, location)
    assert (tag, revision, digest, quads, graphs) == (0, 1, dataset, len(rows), 1)
    assert [key for key, _ in families] == SUITE_CASE["families"]
    roots = dict(families)
    dictionary = located(location.start, roots[0])
    tag, family, height, children = read_block(reader, dictionary)
    assert (tag, family, height) == (2, 0, 1)
    entries = []
    for ordinal, fence, ref in children:
        tag, family, group = read_block(reader, located(dictionary.start, ref))
        assert (tag, family, ordinal, fence) == (3, 0, len(entries), group[0])
        entries.extend(group)
    values = sorted({value for row in rows for value in row})
    assert terms == len(values) and entries == [[1, value] for value in values]
    ranks = {value: rank for rank, value in enumerate(values, 1)}
    assert roots[1] == [3, [[ranks[SUITE_CASE["graph"]], len(rows)]]]
    for family, order in enumerate(ORDERS, 2):
        expected = sorted([ranks[row[i]] for i in order] for row in rows)
        assert roots[family] == [3, [list(record) for record in prefix_page(expected)]]


def discover_card(case: dict, reader: RangeRead, fetch: Callable[[int, int], bytes]):
    low, high = case["metadata_range"]
    source = read_content(fetch(low, high - low))
    assert not source.findings and source.visibility.complete
    (segment,) = source.wire.segments
    commit = segment.frames[-1]
    assert commit.frame_type == 14 and commit.position == source.last_commits[0]
    state = bytes.fromhex(case["state"])
    assert commit.envelope.identifier == state
    fold = source.fold
    visible = fold.visible_dataset

    def iri(rank: int) -> str:
        term = fold.terms.term(rank)
        assert isinstance(term, Iri)
        return term.text

    rows = set()
    for row in visible.lines:
        assert isinstance(row, QuadRow) and row.graph is not None
        rows.add(tuple(map(iri, (row.subject, row.predicate, row.object, row.graph))))
    assert rows == {
        (SUITE_CASE["operation"], predicate, value, SUITE_CASE["graph"])
        for predicate, value in case["properties"].items()
    }

    # P3 §10a projects the visible RDF without the source's asset bindings.
    empty = read_content(HEADER).fold
    label = FoldLabellingBudget(
        labelled_lines=256, labelled_bytes_per_read=65536, labelling_units=65536
    )
    projected = label.label_fold(
        fold.terms,
        LineResult(visible.lines, False, False),
        empty.records,
        blob_set(()),
        (),
        folded_size=len(rows),
    ).content_digest
    assert projected.hex() == case["dataset"]
    publication = bytes.fromhex(SUITE_CASE["publication"])
    selected = discover(reader, Selector("state", state, 1), publication=publication)
    assert selected is not None and selected.publication == publication
    binding = selected.binding
    assert binding.state == state and binding.variant == 1 and binding.authority is None
    assert binding.manifest.digest.hex() == case["manifest"]
    assert (selected.dataset, selected.quad_count) == (projected, len(rows))
    check_layout(reader, binding.manifest, rows, projected)

    (asset,) = visible.bindings
    (declaration,) = visible.blob_declarations
    module = case["module"]
    assert iri(asset.term) == case["properties"]["https://example.org/metadata/module"]
    assert iri(asset.term) == module["iri"] and isinstance(
        asset.referent, BlobReference
    )
    assert (asset.referent.algorithm, asset.referent.digest) == declaration.name
    assert declaration.name == (1, bytes.fromhex(module["digest"]))
    assert declaration.media_type == module["media_type"]
    assert declaration.length == module["length"]
    assert declaration.state == "external" and declaration.bytes() is None
    return declaration


def test_historical_card_discovery_precedes_module_retrieval():
    cases = SUITE_CASE["cases"]
    carriers = [case["asset_range"] for case in cases]
    artifact = SUITE / SUITE_CASE["input_file"]
    resolved = []
    with artifact.open("rb", buffering=0) as stream:
        trace = []

        def fetch(start, size):
            end = start + size
            assert all(end <= low or start >= high for low, high in carriers)
            trace.append([start, end])
            stream.seek(start)
            return stream.read(size)

        for case in cases:
            trace.clear()
            reader = RangeRead(
                fetch, artifact.stat().st_size, Bounds(**SUITE_CASE["bounds"])
            )
            resolved.append(discover_card(case, reader, fetch))
            assert trace == case["reference_ranges"]
            assert sum(end - start for start, end in trace) == case["reference_bytes"]

        # Neither module carrier has been read during either discovery.
        assert resolved[0].name != resolved[1].name
        for declaration, (low, high) in zip(resolved, carriers, strict=True):
            stream.seek(low)
            asset = read_content(stream.read(high - low))
            assert not asset.findings and asset.visibility.complete
            (embedded,) = asset.fold.visible_dataset.blob_declarations
            assert embedded.state == "complete" and embedded.name == declaration.name
            assert embedded.media_type == declaration.media_type
            assert len(embedded.bytes()) == declaration.length
