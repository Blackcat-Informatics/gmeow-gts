# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Execute the native cold, observed-close and authenticated-cache admission corpus."""

import json
from dataclasses import replace
from pathlib import Path

import pytest

with pytest.MonkeyPatch.context() as patch:
    patch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "scripts"))
    from _snapshot_frames import BLOCK
    from _snapshot_publication import Catalog, DiscoveryError, Location, RangeRead
    from gen_snapshot_publication import BOUNDS, OUT, holder

CASES = json.loads(
    (
        Path(__file__).resolve().parents[2]
        / "vectors/v2/proposals/snapshot-budget/cases.json"
    ).read_bytes()
)


def manifest_leaf(source: RangeRead, manifest: Location) -> Location:
    dec = manifest.read(source, BLOCK)
    dec.record(7)
    dec.uint(maximum=0)
    dec.uint(minimum=1, maximum=1)
    dec.bytes(32)
    counts = [dec.uint(), dec.uint(), dec.uint()]
    assert counts == [3, 1, 0]
    dec.record(6)
    refs = []
    for family in range(6):
        dec.record(2)
        dec.uint(minimum=family, maximum=family)
        refs.append(Location.parse(dec, manifest.start))
    assert dec.offset == len(dec.data)
    return refs[2]


def test_each_unadmitted_deciding_extent_remains_unread() -> None:
    data = (OUT / "standalone.bin").read_bytes()
    pin = bytes.fromhex(CASES["publication"])
    ranges = CASES["ranges"]
    close_at = ranges["close"][0]
    # These verified objects can be retained across queries on this immutable file.
    saved = Catalog.from_segment(holder(data), close_at, data[close_at:], pin)
    assert saved.default is not None
    manifest = saved.default.manifest
    cached_leaf = manifest_leaf(holder(data), manifest)
    assert manifest.digest.hex() == CASES["manifest"]
    assert cached_leaf.digest.hex() == CASES["leaf"]
    for name, initial, limits, requests, verified, missing, blocks, decoded in CASES[
        "cases"
    ]:
        source = holder(data, replace(BOUNDS, **limits))
        evidence = []
        pending = "close"
        try:
            catalog = Catalog.open(source, pin) if initial == "cold" else saved
            assert catalog.publication == pin and catalog.default is not None
            evidence.append("publication")
            pending = "manifest"
            loc = catalog.default.manifest
            assert loc == manifest
            leaf = cached_leaf if initial == "cached" else manifest_leaf(source, loc)
            evidence.append("manifest")
            pending = "leaf"
            dec = leaf.read(source, BLOCK)
            dec.record(3)
            dec.uint(minimum=3, maximum=3)
            dec.uint(minimum=2, maximum=2)
            dec.record(1)
            dec.record(4)
            row = [dec.uint() for _ in range(4)]
            assert row == CASES["row"] and dec.offset == len(dec.data)
            evidence.append("leaf")
        except DiscoveryError as err:
            assert str(err) == "capacity" and pending == missing, name
        else:
            assert missing is None, name
        assert evidence == verified, name
        assert source.trace == [tuple(ranges[k]) for k in requests], name
        assert source.physical_bytes == sum(ranges[k][1] for k in requests), name
        assert (source.blocks, source.decoded_bytes) == (blocks, decoded), name


def test_reassembled_native_frame_has_its_own_encoded_ceiling() -> None:
    data = (OUT / "standalone.bin").read_bytes()
    close_at = CASES["ranges"]["close"][0]
    catalog = Catalog.from_segment(
        holder(data), close_at, data[close_at:], bytes.fromhex(CASES["publication"])
    )
    assert catalog.default is not None
    manifest = catalog.default.manifest

    def attempt(limit: int) -> tuple[list[tuple[int, int]], str]:
        physical = holder(
            data, replace(BOUNDS, bytes_per_request=192, encoded_per_frame=limit)
        )

        def split(at: int, size: int) -> bytes:
            left = size // 2
            return physical.read(at, left) + physical.read(at + left, size - left)

        native = physical.logical(split, len(data))
        try:
            manifest.read(native, BLOCK)
        except DiscoveryError as err:
            return physical.trace, str(err)
        return physical.trace, "verified"

    denied = attempt(manifest.encoded - 1)
    accepted = attempt(manifest.encoded)
    assert denied == ([], "capacity")
    assert accepted == ([(615, 191), (806, 192)], "verified")
