# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Write interoperability inputs and measure cold reads of snapshot publications."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import cbor2

from _snapshot_publication import Bounds, RangeRead, Selector, discover, publish
from gen_snapshot_vectors import build_snapshot, read_source
from gts.v2 import read_content
from gts.v2.compaction import Written
from gts.v2.rebuild import unit_digest
from gts.v2.rows import QuadRow, encode_rows
from gts.v2.terms import IriTerm, encode_terms
from gts.v2.writer import SegmentWriter

PROPOSALS = Path(__file__).resolve().parents[2] / "vectors/v2/proposals"
BASE = PROPOSALS / "queryable-snapshots"
OUT = PROPOSALS / "snapshot-publication"


def manifest(obj: bytes) -> bytes:
    _, pos, size = cbor2.loads(obj[-33:])
    return obj[pos : pos + size]


def measure(file: bytes, selector: Selector, commit: bytes) -> dict[str, Any]:
    read = RangeRead(lambda p, n: file[p : p + n], len(file), Bounds(16, 65536, 4096))
    result = discover(read, selector, publication=commit)
    assert result is not None
    return {
        "source_bytes": len(file),
        "requests": read.requests,
        "physical_bytes": read.physical_bytes,
        "manifest": result.identity.hex(),
    }


def vectors() -> tuple[dict[str, bytes], dict[str, Any]]:
    source = (BASE / "source.bin").read_bytes()
    raw = manifest((BASE / "snapshot.bin").read_bytes())
    other = manifest((BASE / "layouts/snapshot-2x3.bin").read_bytes())
    state, dataset = cbor2.loads(raw)[2][1], cbor2.loads(raw)[5][1]
    first, first_commit = publish(source, [raw])
    appended, append_commit = publish(first, [raw, other])
    physical = {"published.bin": first, "competing.bin": appended}
    cases: dict[str, Any] = {
        "source_state": state.hex(),
        "dataset": dataset.hex(),
        "first_publication": first_commit.hex(),
        "second_publication": append_commit.hex(),
        "competing_manifests": sorted(unit_digest(x).hex() for x in (raw, other)),
        "before_append": measure(first, Selector("state", state), first_commit),
        "after_append": measure(appended, Selector("state", state), append_commit),
    }
    # The dictionary is deliberately in another order than its canonical form.
    writer = SegmentWriter()
    writer.append(1, *encode_terms([IriTerm(f"urn:{x}".encode()) for x in "zpa"]))
    writer.append(*encode_rows([QuadRow(0, 1, 2, None)]))
    writer.commit()
    old = writer.to_bytes()
    compact = read_content(old).compact().outcome
    assert isinstance(compact, Written)
    before = read_source(old)
    after = read_source(compact.file)
    assert before.state != after.state and before.dataset_digest == after.dataset_digest
    compact_file, compact_commit = publish(
        compact.file, [build_snapshot(after).manifest.data]
    )
    physical["compacted.bin"] = compact_file
    cases["compaction"] = {
        "removed_state": before.state.hex(),
        "surviving_dataset": after.dataset_digest.hex(),
        "replacement_state": after.state.hex(),
        "publication": compact_commit.hex(),
        "resolved": measure(
            compact_file, Selector("dataset", after.dataset_digest), compact_commit
        ),
    }
    # An independent segment of successive commits names the empty projection.
    empty_writer = SegmentWriter()
    empty_writer.commit()
    empty = read_source(empty_writer.to_bytes())
    scaling = []
    for count in (1, 17, 257):
        writer = SegmentWriter()
        offered = []
        names = []
        for _ in range(count):
            name = writer.commit()
            names.append(name)
            offered.append(build_snapshot(replace(empty, state=name)).manifest.data)
        file, commit = publish(writer.to_bytes(), offered)
        scaling.append(
            {
                "selectors": 2 * len(names) + 2,
                **measure(file, Selector("state", names[0]), commit),
            }
        )
    cases["catalog_growth"] = scaling
    # Only the source grows; directory content and query stay fixed.
    writer = SegmentWriter()
    pad = bytes(1024 * 1024)
    writer.append(9, [unit_digest(pad), [1]], pad)
    writer.commit()
    padded, commit = publish(source + writer.to_bytes(), [raw])
    cases["source_growth"] = measure(padded, Selector("state", state), commit)
    return physical, cases


if __name__ == "__main__":
    files, description = vectors()
    OUT.mkdir(parents=True, exist_ok=True)
    for name, data in files.items():
        (OUT / name).write_bytes(data)
    (OUT / "discovery.json").write_text(
        json.dumps(description, indent=2) + "\n", encoding="utf-8"
    )
