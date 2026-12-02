# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Check the promoted P10 descriptor corpus against P10 section 4.7 and section 8.6.

The cases are read from `vectors/v2/P10/snapshot-descriptors/physical/cases.json`.
Each segment is opened from its pinned manifest through a counted byte-range source.
"""

from __future__ import annotations

import pytest

from _descriptor_evaluator import evaluate
from test_native_snapshot_vectors import CASES as NATIVE
from test_snapshot_descriptor_vectors import (
    DOC,
    LABEL_PAYLOAD,
    PHYSICAL,
    PRIMARY,
    SECONDARY,
    Reader,
    Structure,
    Withheld,
    enumerate_frames,
    load,
    opened,
    pin,
)

CASE = {case["name"]: case for case in DOC["cases"]}
ROWS = ["r1", "r2"]


def certify(reader: Reader, manifest_offset: int, manifest: list) -> None:
    """Check the mask, the secondary projection and the shared payload identity."""
    primary = {
        bytes(k): t
        for k, t in reader.prefix_scan(manifest_offset, manifest, bytes([PRIMARY]))
    }
    secondary = {
        bytes(k): t
        for k, t in reader.prefix_scan(manifest_offset, manifest, bytes([SECONDARY]))
    }
    mask = 0
    projected = set()
    for key, target in primary.items():
        if target[0] == 1:
            for served in target[2]:
                mask |= 1 << (served - 1)
                projected.add(bytes([SECONDARY, served]) + key[1:])
    if mask != manifest[7][0]:
        raise Structure("catalog mask")
    if projected != set(secondary):
        raise Structure("catalog projection")
    for key, target in secondary.items():
        mine = primary[bytes([PRIMARY]) + key[2:]]
        located = target[1]
        if target[0] != mine[1] or located[0] != mine[3][0] or located[3] != mine[3][3]:
            raise Structure("catalog identity")


def withheld_catalog(name: str) -> frozenset[int]:
    return frozenset(enumerate_frames(load(name))) - {pin(name)["offset"]}


@pytest.mark.parametrize("name", ["packing-two-leaf", "packing-single-leaf"])
def test_packings_find_the_same_descriptor_at_their_own_height(name: str) -> None:
    case = CASE[name]
    reader, source, manifest = opened(case["segment"])
    leaf, target = reader.lookup(
        pin(case["segment"])["offset"], manifest, bytes(case["key"])
    )
    role, body = reader.payload(leaf, target)
    assert (role, body[:2]) == (2, [1, 1])
    assert source.requests == case["requests"]
    root = reader.root(pin(case["segment"])["offset"], manifest)[1]
    assert root[1] + 1 == case["height"]
    assert case["outcome"] == "exact"


def test_withheld_catalog_leaves_the_lookup_incomplete_without_reading_a_payload() -> (
    None
):
    case = CASE["withheld-catalog"]
    name = case["segment"]
    reader, source, manifest = opened(name, withheld=withheld_catalog(name))
    with pytest.raises(Withheld):
        reader.lookup(pin(name)["offset"], manifest, bytes(case["key"]))
    assert source.requests == case["requests"]
    assert source.withheld_attempts == case["withheld_attempts"]
    assert case["outcome"] == "incomplete"


def test_core_scan_reads_only_the_manifest_with_or_without_the_catalog() -> None:
    case = CASE["core-scan-fallback"]
    name = case["segment"]
    rows = dict(opened(name)[2][6])[case["family"]][1]
    reader, source, manifest = opened(name, withheld=withheld_catalog(name))
    assert dict(manifest[6])[case["family"]][1] == rows
    assert rows == [[NATIVE["tiny_packings"]["graph_id"], 0]]
    assert source.requests == case["requests"]
    assert source.served_ranges == [(pin(name)["offset"], pin(name)["length"])]
    assert source.withheld_attempts == 0
    assert case["outcome"] == "exact"


@pytest.mark.parametrize(
    "name",
    [
        "pruning-assertion-matches",
        "stale-binding-manifest",
        "stale-binding-source",
        "stale-binding-kind",
        "stale-binding-payload",
    ],
)
def test_assertion_prunes_only_when_binding_manifest_and_payload_match(
    name: str,
) -> None:
    case = CASE[name]
    selected = case["binding"]
    authority = case["authority"]
    payload = authority.get("payload", LABEL_PAYLOAD)
    attested = (
        authority["binding"] == selected
        and pin(authority["segment"])["digest"] == pin(case["segment"])["digest"]
        and payload == LABEL_PAYLOAD
        and (authority.get("kind", 1), authority.get("revision", 1)) == (1, 1)
    )
    snapshot = {**selected, "manifest": pin(case["segment"])["digest"]}
    result = evaluate(
        {
            "binding": "current",
            "descriptors": [
                {
                    "id": "D1",
                    "kind": 1,
                    "revision": 1,
                    "requirement": 2,
                    "serves": [2],
                    "coverage": 1,
                    "binding": "current",
                    "payload": "ok",
                    "verified": False,
                    "attested": attested,
                    "candidates": ["r1"],
                    "witnesses": [],
                    "covers_query": True,
                }
            ],
            "query": {"class": "label_lookup"},
            "core": "complete",
            "core_rows": ROWS,
            "disabled": [],
        },
        {"current": snapshot},
    )
    assert result["outcome"] == case["outcome"]
    assert result["rows"] == ROWS  # the core scan decides in every case
    assert result["used"] == case["used"]
    assert result["findings"] == case["findings"]


def test_key_below_the_first_minimum_is_a_verified_absence() -> None:
    case = CASE["absence-below-first-minimum"]
    name = case["segment"]
    reader, source, manifest = opened(name)
    assert reader.lookup(pin(name)["offset"], manifest, bytes(case["key"])) is None
    assert source.requests == case["requests"]
    assert case["outcome"] == "absent"


def test_withheld_payload_is_incomplete_and_names_the_expected_identity() -> None:
    case = CASE["withheld-payload"]
    name = case["segment"]
    probe, _, manifest = opened(name)
    leaf, target = probe.lookup(pin(name)["offset"], manifest, bytes(case["key"]))
    payload_offset = leaf - target[3][1]
    reader, source, manifest = opened(name, withheld=frozenset({payload_offset}))
    leaf, target = reader.lookup(pin(name)["offset"], manifest, bytes(case["key"]))
    with pytest.raises(Withheld):
        reader.payload(leaf, target)
    assert bytes(target[3][0]).hex() == LABEL_PAYLOAD  # the identity still owed
    assert source.requests == case["requests"]
    assert source.withheld_attempts == case["withheld_attempts"]
    assert case["outcome"] == "incomplete"


def test_catalog_that_agrees_certifies_on_both_packings() -> None:
    for name in ("segment.bin", "segment-single-leaf.bin"):
        reader, _, manifest = opened(name)
        certify(reader, pin(name)["offset"], manifest)
    assert CASE["catalog-agrees"]["outcome"] == "exact"


@pytest.mark.parametrize(
    "name",
    [
        "mask-mismatch",
        "projection-mismatch",
        "secondary-length-mismatch",
        "secondary-identity-mismatch",
        "secondary-coverage-mismatch",
    ],
)
def test_certification_rejects_a_secondary_entry_that_disagrees_with_its_primary(
    name: str,
) -> None:
    case = CASE[name]
    segment = case["segment"]
    reader, source, manifest = opened(segment)
    with pytest.raises(Structure, match=case["failure"]):
        certify(reader, pin(segment)["offset"], manifest)
    # Certification compares the pages alone: no descriptor payload is fetched.
    assert len(source.served_ranges) == source.requests
    payloads = [
        offset
        for offset, frame in enumerate_frames(load(segment)).items()
        if frame["body"][0] in (1, 2) and frame["body"][1] == 1
    ]
    assert not {offset for offset, _ in source.served_ranges} & set(payloads)
    assert case["outcome"] == "failed"


def test_corpus_names_each_segment_it_uses() -> None:
    used = {case["segment"] for case in DOC["cases"]}
    used |= {c["authority"]["segment"] for c in DOC["cases"] if "authority" in c}
    assert used <= {v["segment"] for v in DOC["variants"]}
    assert all((PHYSICAL / name).is_file() for name in used)
