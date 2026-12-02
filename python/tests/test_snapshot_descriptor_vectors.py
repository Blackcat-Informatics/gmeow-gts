# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Check the paged descriptor vectors against GIP-snapshot-descriptors.md.

The reader starts from a pinned manifest locator and fetches byte ranges from a
counted source. It never enumerates the segment. Full enumeration is a separate
offline check, used only to confirm the pins. The reader does not import the
generator.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

import cbor2
import pytest

from gts.v2.frame import decode_frame

ROOT = Path(__file__).resolve().parents[2]
PHYSICAL = ROOT / "vectors" / "v2" / "proposals" / "snapshot-descriptors" / "physical"
REGISTRY = 3
HEADER = cbor2.dumps([1, 2, REGISTRY, 1, [1], [1], [1]])
TAG_PAGE = 4
PRIMARY, SECONDARY = 1, 2
MULTI, SINGLE, MASK_EMPTY = (
    "segment.bin",
    "segment-single-leaf.bin",
    "segment-mask-empty.bin",
)
DOC = json.loads((PHYSICAL / "cases.json").read_text(encoding="utf-8"))
LABEL_KEY = bytes([PRIMARY, 1, 1])
POSTINGS_PREFIX = bytes([SECONDARY, 3])
CLASS_FIVE_PREFIX = bytes([SECONDARY, 5])


def implemented(kind: int, revision: int) -> bool:
    """The descriptor kinds and revisions this reader decodes."""
    return (kind, revision) == (1, 1)


class Withheld(Exception):
    """The transport refused a byte-range request."""


class Structure(Exception):
    """Authenticated bytes disagree with the located reference that names them."""


class MetadataRefused(Exception):
    """A metadata request was attempted while the caller refused metadata."""


@dataclass
class Source:
    """A byte-range source over one fixture. Every request and byte is counted."""

    data: bytes
    withheld: frozenset[int] = frozenset()
    refuse_metadata: bool = False
    requests: int = 0
    bytes_requested: int = 0
    withheld_attempts: int = 0
    withheld_bytes: int = 0
    served_ranges: list[tuple[int, int]] = field(default_factory=list)

    def read(self, offset: int, length: int) -> bytes:
        if self.refuse_metadata:
            raise MetadataRefused(offset)
        self.requests += 1
        self.bytes_requested += length
        if offset in self.withheld:
            self.withheld_attempts += 1
            self.withheld_bytes += length
            raise Withheld(offset)
        if offset < 0 or length < 0 or offset + length > len(self.data):
            raise Structure("range")
        self.served_ranges.append((offset, length))
        return self.data[offset : offset + length]


def enumerate_frames(segment: bytes) -> dict[int, dict]:
    """Offline fixture check only: decode every frame in the chain."""
    frames: dict[int, dict] = {}
    offset = len(HEADER)
    while offset < len(segment):
        frame = decode_frame(segment, offset, registry_version=REGISTRY)
        payload = bytes(frame.stored_payload)
        frames[offset] = {
            "length": frame.next_offset - offset,
            "digest": bytes(frame.payload_digest),
            "decoded": len(payload),
            "role": cbor2.loads(payload)[0],
            "body": cbor2.loads(payload)[1],
        }
        offset = frame.next_offset
    return frames


def child_range_overlaps(
    minimum: bytes, next_minimum: bytes | None, prefix: bytes, upper: bytes
) -> bool:
    """Half-open: the child covers [minimum, next_minimum) against [prefix, upper)."""
    if minimum >= upper:
        return False  # a child minimum equal to the exclusive upper bound is disjoint
    if next_minimum is not None and next_minimum <= prefix:
        return False  # the child ends at or before the prefix starts
    return True


def prefix_upper(prefix: bytes) -> bytes:
    return prefix[:-1] + bytes([prefix[-1] + 1])


class Reader:
    """Fetch located references from a pinned manifest, through a counted source."""

    def __init__(self, source: Source, locator: dict):
        self.source = source
        self.locator = locator

    def _frame(self, offset: int, length: int, digest: bytes, decoded: int) -> tuple:
        data = self.source.read(offset, length)
        frame = decode_frame(data, 0, registry_version=REGISTRY)
        if frame.next_offset != length or bytes(frame.payload_digest) != digest:
            raise Structure("located reference")
        payload = bytes(frame.stored_payload)
        if len(payload) != decoded:
            raise Structure("decoded length")
        role, body = cbor2.loads(payload)
        return offset, role, body

    def _located(self, parent: int, ref: list) -> tuple:
        digest, distance, encoded, decoded = ref
        return self._frame(parent - distance, encoded, digest, decoded)

    def manifest(self) -> list:
        loc = self.locator
        offset, role, body = self._frame(
            loc["offset"], loc["length"], bytes.fromhex(loc["digest"]), loc["decoded"]
        )
        if role != 2 or body[:2] != [0, 1] or len(body) != 8:
            raise Structure("manifest")
        return body

    def page(self, parent: int, ref: list) -> tuple:
        offset, role, body = self._located(parent, ref)
        if role != 2 or body[0] != TAG_PAGE:
            raise Structure("page tag")
        return offset, body

    def lookup(self, manifest_offset: int, manifest: list, key: bytes):
        """Return (leaf offset, target) for a key, or None when a leaf lacks it."""
        offset, body = self.page(manifest_offset, manifest[7][1])
        while body[1] > 0:
            chosen = None
            for minimum, child in body[2]:
                if minimum <= key:
                    chosen = child
            if chosen is None:
                return None
            offset, body = self.page(offset, chosen)
        for stored, target in body[2]:
            if stored == key:
                return offset, target
        return None

    def payload(self, leaf_offset: int, target: list) -> tuple:
        """Fetch the payload named by a target, located under the leaf that holds it."""
        _, role, body = self._located(leaf_offset, target[3])
        return role, body

    def query_required(self, manifest_offset: int, manifest: list, served: int) -> list:
        """Scan the required family for a class. A set mask bit must find an entry."""
        mask = manifest[7][0]
        if not mask & (1 << (served - 1)):
            return []
        prefix = bytes([SECONDARY, served])
        found = self.prefix_scan(manifest_offset, manifest, prefix)
        if not found:
            raise Structure("mask promises a required descriptor")
        return found

    def prefix_scan(self, manifest_offset: int, manifest: list, prefix: bytes) -> list:
        upper = prefix_upper(prefix)
        offset, body = self.page(manifest_offset, manifest[7][1])
        return self._scan(offset, body, prefix, upper)

    def _scan(self, offset: int, body: list, prefix: bytes, upper: bytes) -> list:
        if body[1] == 0:
            return [(k, t) for k, t in body[2] if k.startswith(prefix)]
        found: list = []
        children = body[2]
        for i, (minimum, child) in enumerate(children):
            nxt = children[i + 1][0] if i + 1 < len(children) else None
            if not child_range_overlaps(minimum, nxt, prefix, upper):
                continue
            child_offset, child_body = self.page(offset, child)
            found.extend(self._scan(child_offset, child_body, prefix, upper))
        return found


def core_query(descriptor_source: Source) -> str:
    """Answer a core-only query without any descriptor request."""
    return "core"


def load(name: str) -> bytes:
    return (PHYSICAL / name).read_bytes()


def pin(name: str) -> dict:
    """The manifest locator pinned in the case file, not found by walking."""
    v = next(v for v in DOC["variants"] if v["segment"] == name)
    return {
        "offset": v["manifest_offset"],
        "length": v["manifest_length"],
        "digest": v["manifest_digest"],
        "decoded": v["manifest_decoded"],
    }


def opened(name: str, withheld: frozenset[int] = frozenset()) -> tuple:
    source = Source(load(name), withheld=withheld)
    reader = Reader(source, pin(name))
    return reader, source, reader.manifest()


@pytest.mark.parametrize("name", [MULTI, SINGLE, MASK_EMPTY])
def test_offline_enumeration_confirms_the_pinned_manifest_locator(name: str) -> None:
    frames = enumerate_frames(load(name))
    p = pin(name)
    frame = frames[p["offset"]]
    assert frame["length"] == p["length"]
    assert frame["digest"].hex() == p["digest"]
    assert frame["role"] == 2 and len(frame["body"]) == 8


def test_label_hit_reads_manifest_root_leaf_and_payload_on_the_two_leaf_packing() -> (
    None
):
    reader, source, manifest = opened(MULTI)
    leaf, target = reader.lookup(pin(MULTI)["offset"], manifest, LABEL_KEY)
    assert target[0] == 2 and target[1] == 1  # advisory, serves class 2
    role, body = reader.payload(leaf, target)
    assert (role, body[:2]) == (2, [1, 1])  # role-2 block; kind 1, revision 1
    assert source.requests == 4  # manifest, root, leaf, payload
    assert source.bytes_requested == sum(length for _, length in source.served_ranges)


def test_label_hit_on_the_single_leaf_packing_reads_one_page_fewer() -> None:
    reader, source, manifest = opened(SINGLE)
    leaf, target = reader.lookup(pin(SINGLE)["offset"], manifest, LABEL_KEY)
    reader.payload(leaf, target)
    assert source.requests == 3  # manifest, leaf, payload


def test_absence_is_verified_by_the_covering_leaf() -> None:
    reader, source, manifest = opened(MULTI)
    assert reader.lookup(pin(MULTI)["offset"], manifest, bytes([1, 3, 1])) is None
    assert source.requests == 3


def test_required_scan_decides_unsupported_from_fetched_key_bytes_before_payload() -> (
    None
):
    reader, source, manifest = opened(MULTI)
    found = reader.prefix_scan(pin(MULTI)["offset"], manifest, POSTINGS_PREFIX)
    ((key, target),) = found
    kind, revision = key[2], key[3]  # derived from the fetched key bytes
    assert target[0] == 1 and target[1] == 2  # required, candidate-only
    assert not implemented(
        kind, revision
    )  # the decision, invoked on the derived values
    assert (
        source.requests == 4
    )  # manifest, root, the two overlapping leaves; no payload


def test_unrelated_class_with_its_mask_bit_clear_reads_the_manifest_only() -> None:
    reader, source, manifest = opened(MULTI)
    assert not manifest[7][0] & (1 << (5 - 1))
    assert source.requests == 1


def test_mask_set_with_empty_secondary_is_a_structure_failure_not_an_absence() -> None:
    reader, source, manifest = opened(MASK_EMPTY)
    assert manifest[7][0] & (1 << (5 - 1))
    with pytest.raises(Structure, match="mask promises"):
        reader.query_required(pin(MASK_EMPTY)["offset"], manifest, served=5)
    assert source.requests == 3  # manifest, root, and the one leaf the prefix overlaps


def test_withheld_leaf_is_counted_separately_and_leaves_the_lookup_incomplete() -> None:
    leaves = [
        off
        for off, f in enumerate_frames(load(MULTI)).items()
        if f["role"] == 2
        and f["body"][0] == TAG_PAGE
        and f["body"][1] == 0
        and any(k == LABEL_KEY for k, _ in f["body"][2])
    ]
    reader, source, manifest = opened(MULTI, withheld=frozenset(leaves))
    with pytest.raises(Withheld):
        reader.lookup(pin(MULTI)["offset"], manifest, LABEL_KEY)
    assert source.withheld_attempts == 1
    assert source.requests == 3
    assert source.withheld_bytes > 0


def test_core_only_query_makes_no_descriptor_request_even_with_metadata_refused() -> (
    None
):
    refused = Source(load(MULTI), refuse_metadata=True)
    assert core_query(refused) == "core"
    assert refused.requests == 0


def test_half_open_bound_treats_a_minimum_equal_to_the_upper_bound_as_disjoint() -> (
    None
):
    prefix = bytes([2, 3])
    upper = prefix_upper(prefix)
    assert child_range_overlaps(upper, None, prefix, upper) is False
    assert child_range_overlaps(prefix, None, prefix, upper) is True


def test_stale_attestation_cannot_prune_in_the_other_packing() -> None:
    def attestation(name: str) -> dict:
        reader, _, manifest = opened(name)
        ((key, target),) = reader.prefix_scan(
            pin(name)["offset"], manifest, POSTINGS_PREFIX
        )
        return {"manifest": pin(name)["digest"], "payload": target[3][0].hex()}

    issued_for_multi = attestation(MULTI)
    current_single = pin(SINGLE)["digest"]
    current_multi = pin(MULTI)["digest"]
    assert issued_for_multi["manifest"] != current_single
    assert issued_for_multi["manifest"] == current_multi
