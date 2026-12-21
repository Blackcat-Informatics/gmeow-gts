# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""P10 native layout, projection fidelity, publication, release card and shard observations.

The snapshot layer of the Python reference lives in `python/scripts` (the publication, discovery
and fixture modules) and in the helpers of `python/tests`. Each observation below runs those
functions over the corpus bytes. A fact about the whole fixture (a dataset digest, a pin, a
dictionary) comes from the fixture constructor, which rebuilds the fixture from its source; a
fact about a read (a scan, a lookup, a discovery, a certification) comes from the reader code.
"""

import importlib.util
import json
import sys
from dataclasses import replace
from functools import cache

import cbor2
import check_v2_conformance as suite

from . import NotComputed

PYTHON = suite.ROOT.parents[1] / "python"
for path in (PYTHON / "src", PYTHON / "scripts"):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

MAX = (1 << 64) - 1
# The permutation of a native family's key columns; the family is the order code plus one.
PERMUTATIONS = {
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
NATIVE = "P10/snapshot-native-layout/cases.json"
FIDELITY = "P10/snapshot-projection-fidelity/cases.json"
TWINS = "P10/snapshot-projection-fidelity/twins.json"
DISCOVERY = "P10/snapshot-publication/discovery.json"
LOCATOR = "P10/snapshot-publication/locator.json"
CARD = "P10/snapshot-release-card/cases.json"
SHARDS = "P10/snapshot-shards/cases.json"


def key(job):
    """The part of a job identifier after the description path."""
    return job["id"].partition("#")[2]


@cache
def test_module(name):
    """Load a helper module of python/tests by file name, as the Python tests use it."""
    spec = importlib.util.spec_from_file_location(
        f"python_tests_{name}", PYTHON / "tests" / f"{name}.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@cache
def native_cases():
    """The cases the native-layout fixture constructor derives from its source file."""
    import gen_native_snapshot_vectors as generator

    return json.loads(generator.fixture()["cases.json"])


@cache
def shard_cases():
    import gen_snapshot_shard_vectors as generator

    return json.loads(generator.fixture()["cases.json"])


@cache
def publication_cases():
    import gen_snapshot_publication as generator

    return generator.vectors()[1]


def selected(job, fields):
    return {name: fields[name] for name in job["fields"]}


# P10 native layout ---------------------------------------------------------------------


def native_file(name):
    return (suite.ROOT / "P10/snapshot-native-layout" / name).read_bytes()


def scan(data, root, order, prefix, withheld):
    """Scan one order family under a prefix; return `(rows, withheld digests reached)`."""
    from _snapshot_frames import BLOCK
    from _snapshot_publication import Location
    from gen_snapshot_publication import holder
    from gts.v2._decode import WireError, _Decoder

    source = holder(data)
    manifest = root.read(source, BLOCK)
    families = dict(cbor2.loads(manifest.data[manifest.offset :])[6])
    family = order + 1
    permutation = PERMUTATIONS[family]
    pad = 4 - len(prefix)
    lower = [*prefix, *[0] * pad]
    upper = [*prefix, *[MAX] * pad]
    observed = []
    missing = []

    def descend(parent, raw, inherited):
        loc = Location.parse(_Decoder(cbor2.dumps(raw), 0, WireError), parent)
        if loc.digest.hex() == withheld:
            missing.append(loc.digest.hex())
            return
        dec = loc.read(source, BLOCK)
        block = cbor2.loads(dec.data[dec.offset :])
        if block[1] != family:
            raise ValueError("a page of another order family")
        if block[0] == 2:
            entries = block[3]
            for i, (_, first, child) in enumerate(entries):
                end = entries[i + 1][1] if i + 1 < len(entries) else inherited
                if first <= upper and (end is None or lower < end):
                    descend(loc.start, child, end)
            return
        previous = []
        for i, record in enumerate(block[2]):
            row = record if i == 0 else previous[: record[0]] + record[1:]
            if lower <= row <= upper:
                observed.append([row[permutation.index(slot)] for slot in range(4)])
            previous = row

    descend(root.start, families[family], None)
    return observed, missing


def native_root(doc, name):
    from _snapshot_publication import Location

    if name == "graph-scoped.bin":
        case = doc["graph_scoped"]
        return Location(
            bytes.fromhex(case["manifest"]),
            case["start"],
            case["encoded"],
            case["decoded"],
        )
    extent = doc["manifest"]
    return Location(
        bytes.fromhex(doc["certification"][0][1]),
        extent["start"],
        extent["encoded_length"],
        extent["decoded_length"],
    )


def native_certification(job, expected, doc, corpus):
    native = test_module("test_native_snapshot_vectors")
    name = doc["certification"][int(key(job).partition("/")[2])][0]
    blocks = native.frames(native_file(name))
    offset = max(blocks)
    frame = blocks[offset]
    _, _, _, n_terms, n_quads, n_graphs, families = native.body(frame)
    roots = dict(families)
    oracle = native_cases()["quads_spog"]
    if n_quads != len(oracle):
        return selected(job, {"status": "not certified"})
    for family, permutation in PERMUTATIONS.items():
        if family not in roots:
            continue
        rows, _ = native.expanded(blocks, offset, family, n_quads, roots[family])
        if rows != sorted([row[i] for i in permutation] for row in oracle):
            return selected(job, {"status": "not certified"})
    return selected(job, {"status": "certified"})


def native_query(job, expected, doc, corpus):
    group, _, index = key(job).partition("/")
    if group == "graph_scoped":
        case = doc["graph_scoped"]["queries"][int(index)]
        data, root = (
            native_file("graph-scoped.bin"),
            native_root(doc, "graph-scoped.bin"),
        )
        rows, _ = scan(data, root, case["order"], case["prefix"], None)
        partial, _ = scan(data, root, case["order"], case["prefix"], case["withheld"])
        return selected(job, {"rows": rows, "partial": partial})
    case = doc["queries"][int(index)]
    data, root = native_file("snapshot.bin"), native_root(doc, "snapshot.bin")
    rows, missing = scan(
        data, root, case["order"], case["prefix"], case.get("withheld")
    )
    if case.get("named_only"):
        rows = [row for row in rows if row[3] != 0]
    outcome = "incomplete" if missing else ("exact" if rows else "absent")
    return selected(job, {"outcome": outcome, "rows": rows})


def native_lookup(job, expected, doc, corpus):
    from bisect import bisect_right

    from _snapshot_frames import BLOCK
    from _snapshot_publication import Location
    from gen_snapshot_publication import holder
    from gts.v2._decode import WireError, _Decoder

    case = doc["lookups"][int(key(job).partition("/")[2])]
    data = native_file("snapshot.bin")
    source = holder(data)
    manifest = native_root(doc, "snapshot.bin")
    dec = manifest.read(source, BLOCK)
    root = cbor2.loads(dec.data[dec.offset :])

    def located(parent, raw):
        return Location.parse(_Decoder(cbor2.dumps(raw), 0, WireError), parent)

    dictionary_root = located(manifest.start, dict(root[6])[0])

    def search(selector):
        by_rank = isinstance(selector, int)
        node = dictionary_root
        first = 0
        while True:
            payload = node.read(source, BLOCK)
            page = cbor2.loads(payload.data[payload.offset :])
            if page[0] == 3:
                for i, record in enumerate(page[2], first + 1):
                    if (i if by_rank else record) == selector:
                        return i, record
                return None
            options = page[3]
            fences = [e[0] + 1 if by_rank else e[1] for e in options]
            i = bisect_right(fences, selector) - 1
            if i < 0:
                return None
            first, _, link = options[i]
            node = located(node.start, link)

    def lookup(term):
        compact = term
        if term[0] == 4:
            children = []
            for child in term[1:]:
                found = lookup(child)
                if found is None:
                    return None
                children.append(found)
            depth = 1 + max(d for _, d in children)
            compact = [4, depth, *(n for n, _ in children)]
        else:
            depth = 0
        result = search(compact)
        return None if result is None else (result[0], depth)

    def resolve(rank):
        record = search(rank)[1]
        return [4, *(resolve(n) for n in record[2:])] if record[0] == 4 else record

    if case["op"] == "resolve":
        result = {"term": cbor2.dumps(resolve(case["id"])).hex()}
    else:
        found = lookup(cbor2.loads(bytes.fromhex(case["term"])))
        result = {"outcome": "absent"} if found is None else {"id": found[0]}
    return selected(job, {"lookup_result": result})


def native_layout(job, expected, doc, corpus):
    from gen_snapshot_vectors import read_source

    cases = native_cases()
    # The identity of the tiny source is read from the corpus file, which the constructor's own
    # rebuild of the source does not reproduce byte for byte.
    source = read_source(native_file("tiny-source.bin"))
    tiny = cases["tiny_packings"] | {
        "source_state": source.state.hex(),
        "dataset_digest": source.dataset_digest.hex(),
    }
    return selected(job, cases | {"tiny_packings": tiny})


def native(job, expected, doc, corpus):
    group = key(job).partition("/")[0]
    if group == "certification":
        return native_certification(job, expected, doc, corpus)
    if group in ("queries", "graph_scoped"):
        return native_query(job, expected, doc, corpus)
    if group == "lookups":
        return native_lookup(job, expected, doc, corpus)
    return native_layout(job, expected, doc, corpus)


# P10 projection fidelity ---------------------------------------------------------------


def fidelity(job, expected, doc, corpus):
    raise NotComputed(
        "the implementation has no P10 section 6 projection loss record and no strict RDF conversion"
    )


def twins(job, expected, doc, corpus):
    from gts.v2.access import Access
    from gts.v2.content import ContentCapacity, read_content

    case = doc["cases"][int(key(job))]
    data = corpus.read(job["input_file"])
    capacity = ContentCapacity(
        access=Access.WHOLE,
        labelled_lines=2,
        labelled_bytes_per_read=4096,
        labelling_units=1_000_000,
    )
    read = read_content(data, capacity, registry_version=3)
    if read.findings or read.fold.content_digest is None:
        raise ValueError(f"{case['input_file']}: the read did not label the fold")
    fold = read.fold
    positions = [
        [term.segment, term.label.hex(), position]
        for ref, position in sorted(fold.blank_positions.items())
        for term in [fold.terms.term(ref)]
    ]
    return selected(
        job, {"dataset_digest": fold.content_digest.hex(), "blank_positions": positions}
    )


# P10 publication -----------------------------------------------------------------------


def discovery(job, expected, doc, corpus):
    name = key(job)
    return selected(job, {name: publication_cases()[name]})


def locator(job, expected, doc, corpus):
    import cbor2 as cbor

    from _snapshot_publication import Catalog, DiscoveryError
    from gen_snapshot_publication import BOUNDS, holder
    from gts.v2.access import Access
    from gts.v2.content import ContentCapacity, read_content
    from gts.v2.findings import (
        FINDING_CODES,
        frame_findings,
        framing_findings,
        segment_findings,
    )
    from gts.v2.read_encoding import _finding

    ordinal, _, access = key(job).partition("/")
    case = doc["cases"][int(ordinal)]
    data = bytes(corpus.derive(job["input_file"], job["recipe"]))
    limit = case["decoded_bytes_per_frame"]
    capacity = ContentCapacity(
        access=Access[access.upper()], decoded_bytes_per_frame=limit
    )
    read = read_content(data, capacity, registry_version=3)
    segment = doc["segment_ordinal"]

    def encoded(records):
        return [cbor.dumps(_finding(record)).hex() for record in records]

    root = [
        record
        for frame in read.wire.segments[segment].frames
        for record in frame_findings(read, segment, frame)
        if record.code == FINDING_CODES["exceeds_capacity"]
    ]
    # A finding of a closing item names the item's position; one that names none belongs to the segment.
    closing = [
        record
        for record in segment_findings(read, segment)
        if record.position is not None
    ]
    bounds = replace(BOUNDS, decoded_per_frame=limit)
    try:
        publication = Catalog.open(holder(data, bounds)).publication.hex()
    except DiscoveryError:
        publication = None
    fields = {
        "publication": publication,
        "root_capacity_findings": encoded(root),
        "closing_item_findings": encoded(closing),
        "file_framing_findings": encoded(framing_findings(read)),
    }
    if "earlier_verified_extents" in job["fields"]:
        extents = []
        for item in read.wire.segments[segment].items:
            try:
                Catalog.open(holder(data[: item.end], bounds))
            except DiscoveryError:
                continue
            if item.end < len(data):
                extents.append(item.end)
        fields["earlier_verified_extents"] = extents
    return selected(job, fields)


# P10 release card ----------------------------------------------------------------------


def card(job, expected, doc, corpus):
    from _snapshot_frames import HEADER
    from _snapshot_publication import Bounds, RangeRead, Selector, discover
    from gts.v2 import read_content
    from gts.v2.blobs import blob_set
    from gts.v2.dictionary import Iri
    from gts.v2.fold_labelling import FoldLabellingBudget
    from gts.v2.lines import LineResult
    from gts.v2.rows import QuadRow

    case = doc["cases"][int(key(job))]
    data = corpus.read(job["input_file"])
    carriers = [c["asset_range"] for c in doc["cases"]]
    trace = []

    def fetch(start, size):
        end = start + size
        if not all(end <= low or start >= high for low, high in carriers):
            raise ValueError("a discovery read reached an asset carrier")
        trace.append([start, end])
        return data[start:end]

    reader = RangeRead(fetch, len(data), Bounds(**doc["bounds"]))
    low, high = case["metadata_range"]
    source = read_content(fetch(low, high - low))
    trace.clear()
    if source.findings or not source.visibility.complete:
        raise ValueError("the metadata range did not read completely")
    # The metadata fetch above is the first reference range; the discovery follows it.
    trace.append([low, high])
    fold = source.fold
    visible = fold.visible_dataset

    def iri(rank):
        term = fold.terms.term(rank)
        if not isinstance(term, Iri):
            raise ValueError("a card term is not an IRI")
        return term.text

    rows = set()
    for row in visible.lines:
        if not isinstance(row, QuadRow) or row.graph is None:
            raise ValueError("a card row is not a named-graph quad")
        rows.add(tuple(map(iri, (row.subject, row.predicate, row.object, row.graph))))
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
    publication = bytes.fromhex(doc["publication"])
    state = bytes.fromhex(case["state"])
    found = discover(reader, Selector("state", state, 1), publication=publication)
    if found is None:
        raise ValueError("the card state was not found")
    # The layout check reads the dictionary and every order family through the same reader.
    test_module("test_snapshot_release_card").check_layout(
        reader, found.binding.manifest, rows, projected
    )
    (asset,) = visible.bindings
    (declaration,) = visible.blob_declarations
    return selected(
        job,
        {
            "manifest": found.binding.manifest.digest.hex(),
            "dataset": found.dataset.hex(),
            "properties": {predicate: value for _, predicate, value, _ in sorted(rows)},
            "module": {
                "iri": iri(asset.term),
                "digest": declaration.name[1].hex(),
                "length": declaration.length,
                "media_type": declaration.media_type,
            },
            "reference_ranges": list(trace),
            "reference_bytes": sum(end - start for start, end in trace),
        },
    )


# P10 shards ----------------------------------------------------------------------------


def shards(job, expected, doc, corpus):
    shard = test_module("test_snapshot_shards")
    group, _, index = key(job).partition("/")
    if group == "inventory" or key(job) == "inventory":
        from _snapshot_publication import Catalog
        from gen_snapshot_publication import holder

        directory = suite.ROOT / "P10/snapshot-shards"

        def published(name):
            raw = (directory / name).read_bytes()
            return Catalog.open(holder(raw)).publication.hex()

        cases = shard_cases()
        return selected(
            job,
            cases
            | {
                "projected_rows": cases["join"]["projected_rows"],
                "pins": {name: published(f"set-{name}.bin") for name in cases["pins"]},
                "members": [published("left.bin"), published("right.bin")],
            },
        )
    case, mode, graph_scope, *_ = doc["scenarios"][int(index)]
    complete = shard.certify("complete")
    if complete is None:
        raise ValueError("the complete shard set did not certify")
    outcome, rows = shard.scan(case, mode, graph_scope, {complete})
    failed = outcome.startswith("failed/") or outcome == "not certified"
    return selected(job, {"outcome": outcome, "count": None if failed else len(rows)})


ENTRIES = {
    NATIVE: native,
    FIDELITY: fidelity,
    TWINS: twins,
    DISCOVERY: discovery,
    LOCATOR: locator,
    CARD: card,
    SHARDS: shards,
}
