# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Verify frozen native discovery and declared-object range boundaries."""

import json
from dataclasses import replace
from pathlib import Path

import cbor2
import pytest

from gts.v2.frame import _payload_digest, decode_frame
from gts.v2.rebuild import unit_digest

with pytest.MonkeyPatch.context() as patch:
    patch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "scripts"))
    from _snapshot_frames import HEADER, ROOT, opener, snapshot_frame
    from _snapshot_publication import (
        CLOSE_LIMIT,
        Arena,
        Binding,
        Bounds,
        Catalog,
        DiscoveryError,
        RangeRead,
        Selector,
        discover,
        publish,
        publish_to,
    )
    from _snapshot_transport import Member, ObjectRange
    from gen_snapshot_publication import (
        BOUNDS,
        holder,
        layout,
        object_carrier,
        projected_row,
        read_source,
        source_file,
        vectors,
    )

VECTORS = Path(__file__).resolve().parents[2] / "vectors/v2/P10/snapshot-publication"
CASES = json.loads((VECTORS / "discovery.json").read_text())
PIN = bytes.fromhex(CASES["first_publication"])


@pytest.mark.parametrize("embedded", [False, True])
def test_write_only_publication_matches_the_frozen_extent(embedded: bool) -> None:
    source = source_file()
    prefix = source if embedded else b""
    blocks, offer = layout(len(prefix), read_source(source))
    expected = (
        VECTORS / ("published.bin" if embedded else "standalone.bin")
    ).read_bytes()
    output = bytearray(prefix + blocks)
    largest = 0

    def write(part: memoryview) -> int:
        nonlocal largest
        largest = max(largest, len(part))
        count = min(len(part), 7)
        output.extend(part[:count])
        return count

    with pytest.raises(DiscoveryError, match="capacity"):
        publish_to(write, len(output), [offer], max_offers=0)
    with pytest.raises(ValueError, match="publication start"):
        publish_to(write, True, [offer])
    with pytest.raises(ValueError, match="selector"):
        publish_to(write, len(output), [replace(offer, dataset=b"")])
    assert largest == 0
    assert publish_to(write, len(output), [offer], max_offers=1) == PIN
    assert bytes(output) == expected
    assert largest <= 4096


@pytest.mark.parametrize("omitted", [12, 1])
def test_torn_publication_sink_cannot_return_a_pin(omitted: int) -> None:
    blocks, offer = layout(0, read_source(source_file()))
    expected = (VECTORS / "standalone.bin").read_bytes()
    output = bytearray(blocks)

    def write(part: memoryview) -> int:
        count = min(len(part), len(expected) - omitted - len(output))
        output.extend(part[:count])
        return count

    with pytest.raises(OSError, match="write count"):
        publish_to(write, len(blocks), [offer])
    assert output == expected[:-omitted]


def test_vectors_reproduce_exact_gts_bytes_and_observed_ranges() -> None:
    files, actual = vectors()
    assert json.loads(json.dumps(actual)) == CASES
    for name, data in files.items():
        assert (VECTORS / name).read_bytes() == data
    assert {(tuple(v["row"]), v["dataset"]) for v in CASES["packing_rows"]} == {
        ((3, 2, 1, 0), CASES["dataset"])
    }
    for v in CASES["transport"]["mappings"].values():
        assert (v["row"], v["dataset"]) == ([3, 2, 1, 0], CASES["dataset"])
    assert [v["requests"] for v in CASES["catalog_growth"]] == [4, 5, 6]
    assert (
        CASES["source_growth"]["physical_bytes"]
        == CASES["standalone"]["physical_bytes"]
    )


def test_copy_append_compaction_and_selector_ties() -> None:
    standalone = (VECTORS / "standalone.bin").read_bytes()
    embedded = (VECTORS / "published.bin").read_bytes()
    assert embedded == (VECTORS / "source.bin").read_bytes() + standalone
    appended = (VECTORS / "competing.bin").read_bytes()
    assert appended.startswith(embedded)
    default = discover(holder(appended))
    assert (
        default is not None
        and default.binding.manifest.digest.hex() == CASES["competing_manifests"][0]
    )
    state, dataset = (
        bytes.fromhex(CASES["source_state"]),
        bytes.fromhex(CASES["dataset"]),
    )
    for selector in (Selector("state", state), Selector("dataset", dataset)):
        assert discover(holder(appended), selector) == default
    for pin in CASES["competing_manifests"]:
        name = bytes.fromhex(pin)
        found = discover(holder(appended), Selector("manifest", name))
        assert found is not None and found.binding.manifest.digest == name
    with pytest.raises(DiscoveryError, match="identity"):
        discover(holder(appended), publication=PIN)
    compact = (VECTORS / "compacted.bin").read_bytes()
    assert discover(holder(compact), Selector("state", state)) is None
    restored = discover(holder(compact), Selector("dataset", dataset))
    assert (
        restored is not None
        and restored.binding.state.hex() == CASES["compaction"]["replacement_state"]
    )


def test_forward_and_cold_bootstraps_share_one_commit_check() -> None:
    raw = (VECTORS / "standalone.bin").read_bytes()
    start = len(raw) - 11 - int.from_bytes(raw[-8:], "big")
    tail = (VECTORS / "source.bin").read_bytes()
    whole = holder(raw + tail)
    saved = Catalog.from_segment(whole, start, raw[start:], PIN)
    assert whole.requests == 0
    for prefetch in (False, True):
        reopened = Catalog.open(holder(raw), PIN, prefetch=prefetch)
        assert reopened == saved
        with pytest.raises(DiscoveryError, match="not_published"):
            Catalog.open(whole, PIN, prefetch=prefetch)
        with pytest.raises(DiscoveryError, match="identity"):
            Catalog.open(
                holder(raw[:-12] + bytes([raw[-12] ^ 1]) + raw[-11:]),
                PIN,
                prefetch=prefetch,
            )
    # Every torn prefix of an appended close lacks a valid publication at EOF.
    for n in (1, len(HEADER), len(raw) - start - 11, len(raw) - start - 1):
        with pytest.raises(DiscoveryError, match="not_published"):
            Catalog.open(holder(raw + raw[start : start + n]), PIN)
    with pytest.raises(DiscoveryError, match="extent"):
        Catalog.from_segment(whole, start, raw[start:-1] + bytes([raw[-1] ^ 1]), PIN)
    with pytest.raises(DiscoveryError, match="extent"):
        Catalog.open(holder(raw[:-8] + (CLOSE_LIMIT + 1).to_bytes(8, "big")))
    # Every uint at maximum is an upper bound even when the distances cannot
    # jointly occur. Both optional records present give the largest root.
    maximum = (1 << 64) - 1
    ref = [bytes(32), maximum, maximum, maximum]
    manifest = [bytes(32), maximum, maximum, 4096]
    directory = [bytes(32), maximum, 4096, 4096]
    binding = [bytes(32), 2, manifest, [2, ref]]
    frame = snapshot_frame(opener(), ROOT, [1, [2, binding], directory])
    assert len(HEADER) + len(frame) + 114 == CLOSE_LIMIT


def test_capacity_before_io_and_failed_path_cannot_establish_absence() -> None:
    raw = (VECTORS / "standalone.bin").read_bytes()
    wanted = Selector("state", bytes.fromhex(CASES["source_state"]))
    exact = holder(raw)
    selected = discover(exact, wanted, publication=PIN)
    assert selected is not None
    quota = Bounds(
        exact.requests,
        exact.physical_bytes,
        max(n for _, n in exact.trace),
        exact.decoded_bytes,
    )
    assert discover(holder(raw, quota), wanted, publication=PIN)
    for reduced in (
        replace(quota, requests=quota.requests - 1),
        replace(quota, physical_bytes=quota.physical_bytes - 1),
        replace(quota, decoded_bytes=quota.decoded_bytes - 1),
    ):
        with pytest.raises(DiscoveryError, match="capacity"):
            discover(holder(raw, reduced), wanted, publication=PIN)
    narrow = holder(raw, replace(BOUNDS, bytes_per_request=400))
    reopened = Catalog.open(narrow, PIN, prefetch=True)
    assert reopened.publication == PIN
    assert [n for _, n in narrow.trace] == [11, 338]
    denied = holder(raw, replace(BOUNDS, bytes_per_request=10))
    with pytest.raises(DiscoveryError, match="capacity"):
        Catalog.open(denied, PIN, prefetch=True)
    assert denied.requests == 0
    catalog = Catalog.open(holder(raw), PIN)
    for response, reason in ((None, "withheld"), (b"", "identity")):
        read = RangeRead(
            lambda p, n, r=response: r if p == catalog.root.start else raw[p : p + n],
            len(raw),
            BOUNDS,
        )
        with pytest.raises(DiscoveryError, match=reason):
            discover(read, Selector("state", bytes(32)), publication=PIN)
    for response, reason in ((None, "withheld"), (b"", "identity")):
        read = RangeRead(lambda _p, _n, r=response: r, len(raw), BOUNDS)
        with pytest.raises(DiscoveryError, match=reason):
            Catalog.open(read, PIN, prefetch=True)
        assert read.requests == 1


def test_directory_binding_fences_and_backward_extents_are_checked() -> None:
    key = Selector("state", bytes(32)).key()
    for boundary, shift, reason in (
        (key, 0, None),
        (b"\0" * 34, 0, "structure"),
        (bytes([1, 3]) + bytes(32), 0, "structure"),
        (key, 1, "extent"),
    ):
        arena = Arena()
        leaf = arena.put([3, 2, []])
        here = arena.end
        ref = leaf.record(here)
        ref[1] = int(ref[1]) - shift
        page = arena.put(["catalog", 0, [[boundary, [bytes(32), 1, ref, [1]]]]])
        catalog = Catalog(bytes(32), None, page)
        if reason is None:
            assert catalog.lookup(holder(bytes(arena.data)), key) == Binding(
                bytes(32), 1, leaf
            )
        else:
            with pytest.raises(DiscoveryError, match=reason):
                catalog.lookup(holder(bytes(arena.data)), key)
    arena = Arena()
    empty = arena.put(["catalog", 0, []])
    parent = arena.put(["catalog", 1, [[key, empty.record(arena.end)]]])
    with pytest.raises(DiscoveryError, match="structure"):
        Catalog(bytes(32), None, parent).lookup(holder(bytes(arena.data)), key)
    suffix, pin = publish(0, [])
    assert discover(holder(suffix), publication=pin) is None
    assert (
        discover(holder(suffix), Selector("state", bytes(32)), publication=pin) is None
    )


def test_recipe_boundary_and_compressed_pack_pre_admission() -> None:
    raw = (VECTORS / "standalone.bin").read_bytes()
    for kind in ("recipe", "pack"):
        file, decl, units = object_carrier(raw, kind)
        first, second = units.values()
        physical = holder(file)
        obj = ObjectRange(physical, decl, unit_digest(raw), len(raw), units)
        midpoint = len(raw) // 2
        assert obj.read(midpoint - 1, 1) == raw[midpoint - 1 : midpoint]
        old = physical.requests
        assert obj.read(midpoint, 0) == b"" and physical.requests == old
        if kind == "recipe":
            assert (second.frame.start, second.frame.encoded) not in physical.trace
            assert obj.read(midpoint, 1) == raw[midpoint : midpoint + 1]
            assert physical.trace[-1] == (second.frame.start, second.frame.encoded)
            bad = {
                **units,
                unit_digest(raw[:midpoint]): Member(replace(first.frame, segment=1)),
            }
            with pytest.raises(DiscoveryError, match="missing_unit"):
                ObjectRange(holder(file), decl, unit_digest(raw), len(raw), bad).read(
                    0, 1
                )
        else:
            assert decode_frame(file, decl.frame.start).storage is not None
            limited = holder(
                file, replace(BOUNDS, decoded_per_frame=decl.frame.decoded - 1)
            )
            with pytest.raises(DiscoveryError, match="capacity"):
                ObjectRange(limited, decl, unit_digest(raw), len(raw), units).read(
                    midpoint, 1
                )
            assert limited.requests == 0


def test_external_without_a_location_and_changed_coalesced_unit() -> None:
    raw = (VECTORS / "standalone.bin").read_bytes()
    data, decl, units = object_carrier(raw, "external")
    read = holder(data)
    with pytest.raises(DiscoveryError, match="no_location"):
        ObjectRange(read, decl, unit_digest(raw), len(raw), units).read(0, 1)
    for result, reason in ((None, "withheld"), (b"", "identity")):
        ext = read.related(lambda _p, _n, r=result: r, len(raw))
        with pytest.raises(DiscoveryError, match=reason):
            ObjectRange(
                read, decl, unit_digest(raw), len(raw), units, external=ext
            ).read(0, 1)
    data, decl, units = object_carrier(raw, "pack")
    frame = cbor2.loads(data[decl.frame.start :])
    stored = bytearray(frame[8])
    stored[-1] ^= 1
    frame[8] = bytes(stored)
    altered = data[: decl.frame.start] + cbor2.dumps(frame)
    changed = ObjectRange(holder(altered), decl, unit_digest(raw), len(raw), units)
    with pytest.raises(DiscoveryError, match="identity"):
        changed.read(len(raw) // 2, 1)
    assert _payload_digest(raw) != unit_digest(raw)


def test_packed_native_decodes_share_the_physical_read_budget() -> None:
    raw = (VECTORS / "standalone.bin").read_bytes()
    data, decl, units = object_carrier(raw, "pack")
    total = CASES["transport"]["mappings"]["pack"]["decoded_bytes"]
    assert total > decl.frame.decoded
    for limit in (total - 1, total):
        physical = holder(data, replace(BOUNDS, decoded_bytes=limit))
        obj = ObjectRange(physical, decl, unit_digest(raw), len(raw), units)
        if limit == total:
            assert projected_row(obj.native_reader(), PIN)[0] == [3, 2, 1, 0]
            assert physical.decoded_bytes == total
        else:
            with pytest.raises(DiscoveryError, match="capacity"):
                projected_row(obj.native_reader(), PIN)
            assert physical.decoded_bytes < total


def test_identical_manifest_occurrences_have_one_publication_order() -> None:
    source = read_source(source_file())
    first, a = layout(0, source)
    later, b = layout(len(first), source)
    assert a.binding.manifest.digest == b.binding.manifest.digest
    n = len(first) + len(later)
    assert publish(n, [a, b]) == publish(n, [b, a])
