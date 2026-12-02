# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Check selector identities, cold-read limits and compaction on frozen GTS files."""

import json
from pathlib import Path

import cbor2
import pytest

from gts.v2.header import decode_header

with pytest.MonkeyPatch.context() as patch:
    patch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "scripts"))
    from _snapshot_publication import (
        CAPSULE_SIZE,
        Bounds,
        Catalog,
        DiscoveryError,
        RangeRead,
        Selector,
        discover,
        publish,
        resolved_states,
    )

ROOT = Path(__file__).resolve().parents[2] / "vectors/v2/proposals"
VECTORS = ROOT / "snapshot-publication"
CASES = json.loads((VECTORS / "discovery.json").read_text())
BOUNDS = Bounds(16, 65536, 4096)


def holder(file: bytes, bounds: Bounds = BOUNDS) -> RangeRead:
    return RangeRead(lambda p, n: file[p : p + n], len(file), bounds)


def test_publication_is_a_later_gts_commit_and_selection_survives_append() -> None:
    state = bytes.fromhex(CASES["source_state"])
    source = (ROOT / "queryable-snapshots/source.bin").read_bytes()
    original = (VECTORS / "published.bin").read_bytes()
    appended = (VECTORS / "competing.bin").read_bytes()
    assert original.startswith(source) and appended.startswith(original)
    for file, label in (
        (original, "first_publication"),
        (appended, "second_publication"),
    ):
        commit = bytes.fromhex(CASES[label])
        states = {s.identifier: s for s in resolved_states(file, {state, commit})}
        assert states[state].commit.segment < states[commit].commit.segment
        default = discover(holder(file))
        assert default is not None and default.state == state
        for kind, digest in (
            ("state", state),
            ("dataset", bytes.fromhex(CASES["dataset"])),
        ):
            result = discover(holder(file), Selector(kind, digest), publication=commit)
            assert result is not None
            assert result.identity.hex() == CASES["competing_manifests"][0]
            assert result.state == state
    with pytest.raises(DiscoveryError, match="identity"):
        Catalog.open(holder(appended), bytes.fromhex(CASES["first_publication"]))
    for pin in CASES["competing_manifests"]:
        selected = discover(holder(appended), Selector("manifest", bytes.fromhex(pin)))
        assert selected is not None and selected.identity.hex() == pin


def test_removed_commit_cannot_be_republished_or_resolved_by_its_dataset() -> None:
    data = (VECTORS / "compacted.bin").read_bytes()
    case = CASES["compaction"]
    pin = bytes.fromhex(case["publication"])
    old = bytes.fromhex(case["removed_state"])
    assert discover(holder(data), Selector("state", old), publication=pin) is None
    found = discover(
        holder(data),
        Selector("dataset", bytes.fromhex(case["surviving_dataset"])),
        publication=pin,
    )
    assert found is not None and found.state.hex() == case["replacement_state"]
    manifest = cbor2.loads(found.manifest)
    manifest[2][1] = old
    with pytest.raises(DiscoveryError, match="source_unavailable"):
        publish(data, [cbor2.dumps(manifest)])


def test_absence_needs_a_complete_authenticated_lookup() -> None:
    file = (VECTORS / "published.bin").read_bytes()
    selector = Selector("state", bytes.fromhex(CASES["source_state"]))
    pin = bytes.fromhex(CASES["first_publication"])
    baseline = holder(file)
    assert discover(baseline, selector, publication=pin)
    exact = Bounds(baseline.requests, baseline.physical_bytes, 4096)
    assert discover(holder(file, exact), selector, publication=pin)
    for limits in (
        Bounds(exact.requests - 1, exact.physical_bytes, 4096),
        Bounds(exact.requests, exact.physical_bytes - 1, 4096),
        Bounds(exact.requests, exact.physical_bytes, CAPSULE_SIZE - 1),
    ):
        with pytest.raises(DiscoveryError, match="capacity"):
            discover(holder(file, limits), selector, publication=pin)
    catalog = Catalog.open(holder(file), pin)
    start = catalog.base + catalog.root.offset
    for response, reason in (
        (None, "withheld"),
        (b"", "identity"),
        (bytes(catalog.root.length), "identity"),
    ):
        read = RangeRead(
            lambda p, n, reply=response: reply if p == start else file[p : p + n],
            len(file),
            BOUNDS,
        )
        with pytest.raises(DiscoveryError, match=reason):
            discover(read, Selector("state", bytes(32)), publication=pin)
    source = (ROOT / "queryable-snapshots/source.bin").read_bytes()
    assert decode_header(source).next_offset > 0
    read = holder(source)
    with pytest.raises(DiscoveryError, match="not_published"):
        discover(read, selector)
    assert read.requests == 1
