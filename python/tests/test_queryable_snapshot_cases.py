# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""The adoption vectors of the queryable snapshot proposal hold the textual outcomes.

These are proposal vectors under vectors/v2/proposals/; the proposal is `proposed`.
The Python procedure of the generator is the implementation that the vectors are
checked against.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

import cbor2
import pytest

from gts.v2.rebuild import unit_digest

PYTHON = Path(__file__).resolve().parents[1]
VECTORS = PYTHON.parent / "vectors" / "v2" / "proposals" / "queryable-snapshots"
ENTRIES = ("", "blank-nodes", "layouts", "high-degree", "hostile", "outcomes")
TRAILER_LENGTH = 33


def load_generator() -> Any:
    spec = importlib.util.spec_from_file_location(
        "gen_snapshot_vectors", PYTHON / "scripts" / "gen_snapshot_vectors.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


GEN = load_generator()


def cases(entry: str) -> dict[str, Any]:
    description = json.loads((VECTORS / entry / "snapshot.json").read_text("utf-8"))
    return {c["label"]: c for c in description["cases"]}


def query_cases() -> list[tuple[str, Any]]:
    return [
        (f"{entry or 'base'}/{label}", case)
        for entry in ENTRIES
        for label, case in cases(entry).items()
        if "query" in case
    ]


def manifest_of(data: bytes) -> tuple[bytes, list[Any]]:
    """Read the trailer and return the manifest bytes and their decoding."""
    tag, offset, length = cbor2.loads(data[-TRAILER_LENGTH:])
    assert tag == "gts2 snapshot"
    manifest = data[offset : offset + length]
    return manifest, cbor2.loads(manifest)


def blocks_verify(data: bytes) -> bool:
    """Every block reachable from the manifest has the identity that names it."""
    manifest, decoded = manifest_of(data)
    pending = [decoded[8][0][2]]
    while pending:
        identity, offset, length = pending.pop()
        block = data[offset : offset + length]
        if unit_digest(block) != identity:
            return False
        value = cbor2.loads(block)
        if value[0] == 2:
            pending.extend(entry[1] for entry in value[2])
    return True


@pytest.mark.parametrize(
    ("name", "case"), query_cases(), ids=lambda v: v if isinstance(v, str) else ""
)
def test_recorded_result_is_what_the_procedure_gives(name: str, case: Any) -> None:
    """Each recorded `snapshot_result` is the outcome of 4.9 for the recorded read.

    The read holds the pin, the withheld blocks, any bytes that the holder substitutes
    and the capacity; the procedure of the generator must give the same encoded result
    and the same evidence.
    """
    read = case["read"]
    order, slots = cbor2.loads(bytes.fromhex(case["query"]["pattern"]))
    bound = tuple(None if s == [1] else GEN.freeze(s[1]) for s in slots)
    capacity = read.get("capacity", {})
    result, evidence, requests = GEN.query(
        (VECTORS / case["input_file"]).read_bytes(),
        bytes.fromhex(read["pin"]),
        order,
        bound,
        {bytes.fromhex(h) for h in read["withheld"]},
        {
            bytes.fromhex(k): bytes.fromhex(v)
            for k, v in read.get("replaced", {}).items()
        },
        GEN.Capacity(capacity.get("bytes_per_block"), capacity.get("blocks_per_query")),
        trailer_withheld=read.get("trailer_withheld", False),
    )
    assert cbor2.dumps(result).hex() == case["result"], name
    recorded_evidence = [e["identity"] for e in case["evidence"]]
    assert [e.identity.hex() for e in evidence] == recorded_evidence
    if "outcome" in case:
        assert GEN.outcome_name(result) == case["outcome"]
    transcript = case["transcript"]
    assert [(r.offset, r.length, r.served) for r in requests] == [
        (*r["range"], r["served"]) for r in transcript
    ]
    assert transcript[0]["http_range"] == f"bytes=-{TRAILER_LENGTH}"
    if case.get("outcome") == "failed/identity":
        rejected = result[1][1].hex()
        assert transcript[-1]["served"] and transcript[-1]["block"] == rejected
        assert rejected not in recorded_evidence


def test_capacity_stops_before_the_first_unadmitted_block() -> None:
    """A capacity refusal records the deciding block without fetching its range."""
    boundary = cases("outcomes")
    complete = cases("")["hit"]
    for label, obtained in (
        ("zero-blocks", 0),
        ("capacity-manifest", 0),
        ("one-block", 1),
        ("capacity-block", 1),
    ):
        case = boundary[label]
        assert case["transcript"] == complete["transcript"][: 1 + obtained]
        evidence = complete["evidence"][:obtained]
        missing = bytes.fromhex(complete["evidence"][obtained]["identity"])
        assert cbor2.loads(bytes.fromhex(case["result"])) == [
            3,
            [],
            [[missing, 2]],
            [bytes.fromhex(e["identity"]) for e in evidence],
        ]
    assert boundary["four-blocks"]["transcript"] == complete["transcript"]
    assert boundary["four-blocks"]["result"] == complete["result"]


def test_two_layouts_share_the_dataset_and_differ_in_identity() -> None:
    """One dataset in two layouts has one dataset digest and two snapshot identities.

    The manifests are read from the objects themselves: the source state, the quad
    count and the dataset digest are equal, the layout and the identity are not, and
    both layouts answer a query with the same rows.
    """
    first, first_value = manifest_of((VECTORS / "snapshot.bin").read_bytes())
    second, second_value = manifest_of(
        (VECTORS / "layouts" / "snapshot-2x3.bin").read_bytes()
    )
    assert unit_digest(first) != unit_digest(second)
    assert first_value[2] == second_value[2]
    assert first_value[5] == second_value[5]
    assert first_value[7] != second_value[7]
    assert first_value[8][0][1] != second_value[8][0][1]
    hit = cases("")["hit"]
    assert cases("layouts")["hit-2x3"]["rows_plain"] == hit["rows_plain"]
    agreement = cases("layouts")["agreement"]
    assert agreement["dataset_digest"] == first_value[5][1].hex()
    assert (
        agreement["layouts"][0]["snapshot_identity"]
        != (agreement["layouts"][1]["snapshot_identity"])
    )


def test_authentic_blocks_are_not_certified_unless_they_are_the_construction() -> None:
    """A snapshot whose blocks verify is certified only by the construction (4.7).

    Each hostile object passes the identity chain from its own manifest, yet the
    construction applied to the source gives another snapshot identity, so the
    certifier reports it as not certified; the genuine object is the construction.
    """
    source = GEN.read_source((VECTORS / "source.bin").read_bytes())
    constructed = GEN.build_snapshot(source)
    assert constructed.data == (VECTORS / "snapshot.bin").read_bytes()
    hostile = cases("hostile")
    forged = [c for label, c in hostile.items() if label.endswith("-certify")]
    assert len(forged) == 4
    for case in forged:
        data = (VECTORS / case["snapshot_file"]).read_bytes()
        assert blocks_verify(data), case["label"]
        identity = unit_digest(manifest_of(data)[0])
        assert identity.hex() == case["result"]["snapshot_identity"]
        assert identity != constructed.manifest.identity
        assert case["result"]["outcome"] == "not certified"


def test_an_omitted_row_gives_an_exact_result_that_misses_a_match() -> None:
    """A reader holding only the snapshot cannot see a row that the writer omitted.

    The checks of step 4 pass over the blocks of the lookup and the result is `exact`,
    with one row fewer than the source holds for that subject.
    """
    case = cases("hostile")["omitted-row-undetected"]
    assert case["outcome"] == "exact"
    assert len(case["rows_plain"]) == len(case["source_rows_plain"]) - 1
    assert all(row in case["source_rows_plain"] for row in case["rows_plain"])


def test_one_blank_node_has_one_label_in_every_graph() -> None:
    """The label of a blank node is one value wherever the node stands (4.2).

    The rows of the lookup of the blank node `x` come from three graphs and carry its
    one label; rows of another subject carry that label as an object.
    """
    blank = cases("blank-nodes")["hit-blank"]
    subjects = {row[0] for row in blank["rows_plain"]}
    assert len(subjects) == 1
    (label,) = subjects
    assert label.startswith("_:")
    assert len({row[3] for row in blank["rows_plain"]}) == 3
    by_iri = cases("blank-nodes")["hit-iri"]["rows_plain"]
    assert any(row[2] == label for row in by_iri)
    assert any(row[2].startswith("<<(") and label in row[2] for row in by_iri)


def test_a_run_across_several_directories_is_returned_once() -> None:
    """The rows of a key that spans pages and directories are each returned once.

    The high-degree subject has ten rows over six pages and three directories of
    level 1 under a root of level 2; the result is exact and ascending with no
    repeat, and the missing directory of the withheld case is the only missing block.
    """
    exact = cases("high-degree")["hit-high-degree"]
    assert exact["outcome"] == "exact"
    rows = exact["rows_plain"]
    assert len(rows) == 10 == len({tuple(r) for r in rows})
    assert [e["kind"] for e in exact["evidence"]].count("directory") == 4
    assert [e["kind"] for e in exact["evidence"]].count("page") == 6
    withheld = cases("high-degree")["hit-withheld-directory"]
    result = cbor2.loads(bytes.fromhex(withheld["result"]))
    assert [m[0].hex() for m in result[2]] == withheld["read"]["withheld"]
    assert withheld["outcome"] == "incomplete/withheld"
