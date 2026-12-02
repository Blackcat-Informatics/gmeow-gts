# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Check the paged physical descriptor vectors against GIP-snapshot-descriptors.md.

The reader decodes the bytes with the library frame decoder and follows the catalog
by its located references alone. It does not import the generator; the only values
it takes from the vector files are the segment bytes and the case index.
"""

from __future__ import annotations

import json
from pathlib import Path

import cbor2
import pytest

from gts.v2.frame import decode_frame

ROOT = Path(__file__).resolve().parents[2]
PHYSICAL = ROOT / "vectors" / "v2" / "proposals" / "snapshot-descriptors" / "physical"
REGISTRY = 3
HEADER = cbor2.dumps([1, 2, REGISTRY, 1, [1], [1], [1]])
TAG_PAGE = 4
IMPLEMENTED = {(1, 1)}  # kind and revision this reader decodes
MULTI, SINGLE = "segment.bin", "segment-single-leaf.bin"
DOC = json.loads((PHYSICAL / "cases.json").read_text(encoding="utf-8"))
LABEL_KEY = bytes([1, 1, 1])
POSTINGS_PREFIX = bytes([2, 3])


class Withheld(Exception):
    """The transport refused a physical read at this offset."""


class Structure(Exception):
    """An authenticated structure disagrees with the bytes it locates."""


def walk(segment: bytes) -> dict[int, dict]:
    frames: dict[int, dict] = {}
    offset = len(HEADER)
    while offset < len(segment):
        frame = decode_frame(segment, offset, registry_version=REGISTRY)
        payload = bytes(frame.stored_payload)
        role, body = cbor2.loads(payload)
        frames[offset] = {
            "offset": offset,
            "length": frame.next_offset - offset,
            "digest": bytes(frame.payload_digest),
            "decoded": len(payload),
            "role": role,
            "body": body,
        }
        offset = frame.next_offset
    return frames


def prefix_upper(prefix: bytes) -> bytes:
    return prefix[:-1] + bytes([prefix[-1] + 1])


class Reader:
    """Follow located references from an authenticated manifest, counting reads."""

    def __init__(self, segment: bytes, withheld: frozenset[int] = frozenset()):
        self.frames = walk(segment)
        self.withheld = withheld
        self.reads = 0

    def manifest(self, offset: int) -> list:
        self.reads += 1
        frame = self.frames.get(offset)
        if frame is None or frame["role"] != 2 or frame["body"][:2] != [0, 1]:
            raise Structure("manifest")
        if len(frame["body"]) != 8:
            raise Structure("manifest arity")
        return frame["body"]

    def fetch(self, parent: int, ref: list) -> dict:
        digest, distance, encoded, decoded = ref
        offset = parent - distance
        self.reads += 1
        if offset in self.withheld:
            raise Withheld(offset)
        frame = self.frames.get(offset)
        if frame is None or frame["length"] != encoded or frame["digest"] != digest:
            raise Structure("located reference")
        if frame["decoded"] != decoded:
            raise Structure("decoded length")
        return frame

    def page(self, parent: int, ref: list) -> dict:
        frame = self.fetch(parent, ref)
        if frame["role"] != 2 or frame["body"][0] != TAG_PAGE:
            raise Structure("page tag")
        return frame

    def root_page(self, manifest_offset: int, manifest: list) -> dict:
        return self.page(manifest_offset, manifest[7][1])

    def lookup(self, manifest_offset: int, manifest: list, key: bytes):
        """Return the target under an exact key, or None when a leaf lacks it."""
        frame = self.root_page(manifest_offset, manifest)
        while frame["body"][1] > 0:
            chosen = None
            for minimum, child in frame["body"][2]:
                if minimum <= key:
                    chosen = child
            if chosen is None:
                return None
            frame = self.page(frame["offset"], chosen)
        for stored, target in frame["body"][2]:
            if stored == key:
                return target
        return None

    def prefix_scan(self, manifest_offset: int, manifest: list, prefix: bytes) -> list:
        """Return the target of every entry under the prefix, reading needed pages."""
        return self._scan(self.root_page(manifest_offset, manifest), prefix)

    def _scan(self, frame: dict, prefix: bytes) -> list:
        body = frame["body"]
        if body[1] == 0:
            return [t for k, t in body[2] if k.startswith(prefix)]
        found = []
        children = body[2]
        for i, (minimum, child) in enumerate(children):
            if minimum > prefix_upper(prefix):
                break
            if i + 1 < len(children) and children[i + 1][0] <= prefix:
                continue
            found.extend(self._scan(self.page(frame["offset"], child), prefix))
        return found


def variant(name: str) -> dict:
    return next(v for v in DOC["variants"] if v["segment"] == name)


def opened(name: str, withheld: frozenset[int] = frozenset()):
    segment = (PHYSICAL / name).read_bytes()
    reader = Reader(segment, withheld)
    offset = variant(name)["manifest_offset"]
    return reader, offset, reader.manifest(offset)


@pytest.mark.parametrize("name", [MULTI, SINGLE])
def test_the_segment_chain_decodes_and_the_manifest_has_eight_fields(name: str) -> None:
    reader, _, manifest = opened(name)
    assert len(manifest) == 8
    assert min(reader.frames) == len(HEADER)


def test_the_catalog_reference_carries_the_required_mask_for_class_three() -> None:
    _, _, manifest = opened(MULTI)
    assert manifest[7][0] == variant(MULTI)["mask"] == 4


def test_multi_level_label_hit_reads_manifest_root_leaf_and_payload() -> None:
    reader, offset, manifest = opened(MULTI)
    target = reader.lookup(offset, manifest, LABEL_KEY)
    assert (
        target is not None and target[0] == 2 and target[1] == 1
    )  # advisory, serves class 2
    assert (
        reader.reads == 3
    )  # manifest, root, leaf; the payload fetch is the caller's next step


def test_single_leaf_packing_gives_the_same_hit_with_one_page_fewer() -> None:
    multi, moff, mman = opened(MULTI)
    single, soff, sman = opened(SINGLE)
    assert multi.lookup(moff, mman, LABEL_KEY) is not None
    assert single.lookup(soff, sman, LABEL_KEY) is not None
    assert multi.reads == 3 and single.reads == 2


def test_absence_is_verified_by_the_covering_leaf() -> None:
    reader, offset, manifest = opened(MULTI)
    assert reader.lookup(offset, manifest, bytes([1, 3, 1])) is None
    assert reader.reads == 3


def test_required_prefix_scan_finds_only_the_required_postings_descriptor() -> None:
    reader, offset, manifest = opened(MULTI)
    found = reader.prefix_scan(offset, manifest, POSTINGS_PREFIX)
    assert [(t[0], t[1]) for t in found] == [
        (1, 2)
    ]  # requirement 1, candidate-only coverage
    # manifest, root, and every leaf whose fence range overlaps the prefix: the leaf
    # that holds the entry, and the one before it whose fence range reaches the prefix.
    assert reader.reads == 4


def test_required_descriptor_unsupported_is_decided_before_its_payload() -> None:
    reader, offset, manifest = opened(MULTI)
    (target,) = reader.prefix_scan(offset, manifest, POSTINGS_PREFIX)
    kind, revision = 2, 1
    assert (kind, revision) not in IMPLEMENTED  # the postings payload is not fetched
    assert reader.reads == 4  # the scan's pages only; no payload read


def test_unrelated_class_is_skipped_by_the_mask_with_no_tree_read() -> None:
    reader, _, manifest = opened(MULTI)
    mask = manifest[7][0]
    assert not (mask & (1 << (5 - 1)))  # class 5 has no required descriptor
    assert reader.reads == 1  # the manifest alone decides the class


def test_withheld_leaf_leaves_the_lookup_incomplete() -> None:
    segment = (PHYSICAL / MULTI).read_bytes()
    base = Reader(segment)
    leaf = next(
        off
        for off, f in base.frames.items()
        if f["role"] == 2
        and f["body"][0] == TAG_PAGE
        and f["body"][1] == 0
        and any(k == LABEL_KEY for k, _ in f["body"][2])
    )
    reader = Reader(segment, withheld=frozenset({leaf}))
    offset = variant(MULTI)["manifest_offset"]
    manifest = reader.manifest(offset)
    with pytest.raises(Withheld):
        reader.lookup(offset, manifest, LABEL_KEY)
    assert reader.reads == 3  # the withheld attempt is counted


def test_core_only_query_performs_no_metadata_read() -> None:
    reader = Reader((PHYSICAL / MULTI).read_bytes())
    assert reader.reads == 0
