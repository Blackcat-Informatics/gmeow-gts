# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""The external packing, evidence and ranges of the queryable snapshot proposal agree.

These are proposal vectors under vectors/v2/proposals/; the proposal is `proposed`.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import cbor2

from gts.v2.frame import decode_frame
from gts.v2.header import decode_header
from gts.v2.rebuild import unit_digest

VECTORS = (
    Path(__file__).resolve().parents[2]
    / "vectors"
    / "v2"
    / "proposals"
    / "queryable-snapshots"
)
BLOB_FRAME = 9
TRAILER_LENGTH = 33


def load(name: str) -> Any:
    return json.loads((VECTORS / name).read_text(encoding="utf-8"))


def test_external_object_is_the_embedded_blocks_with_one_identity() -> None:
    """The external bytes hold the embedded blocks in order and name one snapshot.

    The record fixes the physical bytes of the object by length and SHA-256, and the
    trailer must point at the manifest whose identity is the snapshot identity. The
    blob frames of the embedded packing carry the same blocks, so both packings give
    one snapshot identity and one set of logical rows.
    """
    record = load("snapshot-external.json")
    object_bytes = (VECTORS / record["object_file"]).read_bytes()
    physical = record["physical"]
    assert len(object_bytes) == physical["length"]
    assert hashlib.sha256(object_bytes).hexdigest() == physical["sha256"]
    assert object_bytes[-TRAILER_LENGTH:].hex() == physical["trailer"]
    tag, offset, length = cbor2.loads(object_bytes[-TRAILER_LENGTH:])
    assert tag == "gts2 snapshot"
    assert offset + length == len(object_bytes) - TRAILER_LENGTH
    manifest = object_bytes[offset : offset + length]
    identity = record["projection_identity"]["snapshot_identity"]
    assert unit_digest(manifest).hex() == identity

    embedded = (VECTORS / record["embedded_packing"]).read_bytes()
    position = decode_header(embedded).next_offset
    carried: list[bytes] = []
    while position < len(embedded):
        frame = decode_frame(embedded, position, registry_version=2)
        if frame.frame_type == BLOB_FRAME:
            carried.append(bytes(frame.stored_payload))
        position = frame.next_offset
    items = [
        object_bytes[b["offset"] : b["offset"] + b["length"]]
        for b in physical["blocks"]
    ]
    assert carried == items
    assert b"".join(items) == object_bytes[:-TRAILER_LENGTH]

    certify = next(c for c in load("snapshot.json")["cases"] if c["label"] == "certify")
    assert record["logical"]["rows_plain"] == certify["quads_plain"]
    assert identity == certify["result"]["snapshot_identity"]
    assert (
        record["projection_identity"]["dataset_digest"]
        == (certify["result"]["dataset_digest"])
    )


def test_evidence_and_ranges_match_by_block_identity() -> None:
    """Each served range is the trailer or an evidence block, and its bytes verify.

    This is the transcript check of 4.11 run on the record files: every served range
    is the trailer or the located range of a block of the evidence, and every block of
    the evidence has a served range whose bytes have its identity. The withheld page
    is requested, is not served and is missing, never evidence. The evidence matches
    the one that snapshot.json records, so it does not depend on the requests.
    """
    object_bytes = (VECTORS / "snapshot.bin").read_bytes()
    blocks = {
        b["identity"]: (b["offset"], b["length"])
        for b in load("snapshot-external.json")["physical"]["blocks"]
    }
    recorded = {c["label"]: c for c in load("snapshot.json")["cases"]}
    ranges = {c["label"]: c for c in load("snapshot-ranges.json")["cases"]}
    for case in load("snapshot-evidence.json")["cases"]:
        label = case["label"]
        evidence = [e["identity"] for e in case["evidence"]]
        assert evidence == [e["identity"] for e in recorded[label]["evidence"]]
        missing = [m["identity"] for m in case["missing"]]
        assert not set(missing) & set(evidence)
        reads = ranges[label]["reads"]
        served = [r for r in reads if r["served"]]
        assert [r["block"] for r in served if r["block"]] == evidence
        if any(r["kind"] == "trailer" and not r["served"] for r in reads):
            # A withheld trailer names no block; step 1 makes the pin the missing one.
            assert missing == [recorded[label]["read"]["pin"]]
            assert len(reads) == 1
        else:
            assert {r["block"] for r in reads if not r["served"]} == set(missing)
        assert reads[0]["http_range"] == f"bytes=-{TRAILER_LENGTH}"
        for read in reads:
            if read["resolved"] is None:
                # A withheld trailer: the reader does not learn its offset (4.9 step 1).
                assert read["kind"] == "trailer" and not read["served"]
                continue
            offset, length = read["resolved"]
            if read["block"] is None:
                assert (offset, length) == (
                    len(object_bytes) - TRAILER_LENGTH,
                    TRAILER_LENGTH,
                )
                continue
            assert (offset, length) == blocks[read["block"]]
            assert read["http_range"] == f"bytes={offset}-{offset + length - 1}"
            if read["served"]:
                assert (
                    unit_digest(object_bytes[offset : offset + length]).hex()
                    == (read["block"])
                )
