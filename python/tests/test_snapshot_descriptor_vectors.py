# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Check the paged descriptor vectors against P10 section 4.7 and section 8.6.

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

from _descriptor_evaluator import evaluate
from gts.v2.frame import decode_frame
from test_native_snapshot_vectors import CASES

SNAPSHOT_FRAME = 19  # the native snapshot frame type of P10

ROOT = Path(__file__).resolve().parents[2]
PHYSICAL = ROOT / "vectors" / "v2" / "P10" / "snapshot-descriptors" / "physical"
REGISTRY = 3
HEADER = cbor2.dumps([1, 2, REGISTRY, 1, [1], [1], [1]])
TAG_PAGE = 4
MAX_HEIGHT = 64  # QS-12: the root level is below this bound
PRIMARY, SECONDARY = 1, 2
MULTI, SINGLE, MASK_EMPTY = (
    "segment.bin",
    "segment-single-leaf.bin",
    "segment-mask-empty.bin",
)
DOC = json.loads((PHYSICAL / "cases.json").read_text(encoding="utf-8"))
LABEL_KEY = bytes([PRIMARY, 1, 1])
# The located payload digest of the label descriptor in the two-leaf packing.
LABEL_PAYLOAD = "37a1fb937d30a72bafbf6529baec8641dcc23d8b2f911f7a42c1333a3496a6c4"
POSTINGS_PREFIX = bytes([SECONDARY, 3])
CLASS_FIVE_PREFIX = bytes([SECONDARY, 5])


def implemented(kind: int, revision: int) -> bool:
    """The descriptor kinds and revisions this reader decodes."""
    return (kind, revision) == (1, 1)


class Withheld(Exception):
    """The transport refused a byte-range request."""


class Structure(Exception):
    """Authenticated bytes disagree with the located reference that names them."""


class OverBudget(Exception):
    """The caller's request limit refuses another request."""


class MetadataRefused(Exception):
    """A metadata request was attempted while the caller refused metadata."""


@dataclass
class Source:
    """A byte-range source over one fixture. Every request and byte is counted."""

    data: bytes
    withheld: frozenset[int] = frozenset()
    refuse_metadata: bool = False
    request_limit: int | None = None
    requests: int = 0
    bytes_requested: int = 0
    withheld_attempts: int = 0
    withheld_bytes: int = 0
    served_ranges: list[tuple[int, int]] = field(default_factory=list)

    def read(self, offset: int, length: int) -> bytes:
        if self.refuse_metadata:
            raise MetadataRefused(offset)
        if self.request_limit is not None and self.requests >= self.request_limit:
            raise OverBudget(offset)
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
        # Native frame checks run on the received bytes before a block is evidence.
        if (
            frame.frame_type != SNAPSHOT_FRAME
            or frame.critical
            or frame.transparent
            or bytes(frame.content) != b"\x80"
        ):
            raise Structure("native frame")
        payload = bytes(frame.stored_payload)
        if len(payload) != decoded or not frame.check_decoded_payload(payload):
            raise Structure("decoded payload")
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

    def child(self, parent_offset: int, parent_level: int, ref: list) -> tuple:
        """Fetch a child page one level below its parent (QS-12)."""
        offset, body = self.page(parent_offset, ref)
        if body[1] != parent_level - 1:
            raise Structure("catalog level")
        return offset, body

    def lookup(self, manifest_offset: int, manifest: list, key: bytes):
        """Return (leaf offset, target) for a key, or None when a leaf lacks it."""
        offset, body = self.root(manifest_offset, manifest)
        while body[1] > 0:
            chosen = None
            for minimum, child in body[2]:
                if minimum <= key:
                    chosen = child
            if chosen is None:
                return None
            offset, body = self.child(offset, body[1], chosen)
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
        offset, body = self.root(manifest_offset, manifest)
        return self._scan(offset, body, prefix, upper)

    def root(self, manifest_offset: int, manifest: list) -> tuple:
        """Fetch the catalog root, whose level must be below MAX_HEIGHT (QS-12)."""
        offset, body = self.page(manifest_offset, manifest[7][1])
        if not 0 <= body[1] < MAX_HEIGHT:
            raise Structure("catalog level")
        return offset, body

    def _scan(self, offset: int, body: list, prefix: bytes, upper: bytes) -> list:
        if body[1] == 0:
            return [(k, t) for k, t in body[2] if k.startswith(prefix)]
        found: list = []
        children = body[2]
        for i, (minimum, child) in enumerate(children):
            nxt = children[i + 1][0] if i + 1 < len(children) else None
            if not child_range_overlaps(minimum, nxt, prefix, upper):
                continue
            child_offset, child_body = self.child(offset, body[1], child)
            found.extend(self._scan(child_offset, child_body, prefix, upper))
        return found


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


def opened(
    name: str, withheld: frozenset[int] = frozenset(), limit: int | None = None
) -> tuple:
    source = Source(load(name), withheld=withheld, request_limit=limit)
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
    assert key[0] == SECONDARY and target[0] == 2  # required by its key; candidate-only
    assert not implemented(
        kind, revision
    )  # the decision, invoked on the derived values
    assert (
        source.requests == 4
    )  # manifest, root, the two overlapping leaves; no payload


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


def test_core_scan_reads_only_the_manifest_with_catalog_withheld() -> None:
    # The core families are inline in the pinned manifest, so the core scan reads only
    # the manifest. Every other frame, all catalog pages, is withheld.
    name = MULTI
    manifest_offset = pin(name)["offset"]
    catalog = frozenset(enumerate_frames(load(name))) - {manifest_offset}
    reader, source, manifest = opened(name, withheld=catalog)
    rows = dict(manifest[6])[1][1]  # family 1 stores its records inline
    assert rows == [[CASES["tiny_packings"]["graph_id"], 0]]
    assert source.requests == 1 and source.withheld_attempts == 0
    assert source.served_ranges == [(manifest_offset, pin(name)["length"])]


def test_half_open_bound_treats_a_minimum_equal_to_the_upper_bound_as_disjoint() -> (
    None
):
    prefix = bytes([2, 3])
    upper = prefix_upper(prefix)
    assert child_range_overlaps(upper, None, prefix, upper) is False
    assert child_range_overlaps(prefix, None, prefix, upper) is True


def _tampered(name: str) -> bytes:
    """Change one letter in the label payload and keep the frame's claimed digest."""
    segment = bytearray(load(name))
    offset = variant_label_offset(name)
    length = enumerate_frames(bytes(segment))[offset]["length"]
    at = segment.index(b"Alice", offset, offset + length)
    segment[at] = ord("B")
    return bytes(segment)


def variant_label_offset(name: str) -> int:
    frames = enumerate_frames(load(name))
    return next(
        off for off, f in frames.items() if f["role"] == 2 and f["body"][:2] == [1, 1]
    )


def test_decoded_check_refuses_a_block_altered_under_its_located_digest() -> None:
    # Control: the untouched segment reads its label block.
    reader, _, manifest = opened(MULTI)
    leaf, target = reader.lookup(pin(MULTI)["offset"], manifest, LABEL_KEY)
    assert reader.payload(leaf, target)[0] == 2
    # Tampered: the located digest still matches the frame's claim, so only the
    # decoded-payload check can refuse it.
    tampered = Source(_tampered(MULTI))
    reader = Reader(tampered, pin(MULTI))
    manifest = reader.manifest()
    leaf, target = reader.lookup(pin(MULTI)["offset"], manifest, LABEL_KEY)
    with pytest.raises(Structure, match="decoded payload"):
        reader.payload(leaf, target)


def test_scoped_evaluator_prunes_only_when_the_detached_authority_matches() -> None:
    # The descriptor and the caller bind one manifest throughout. Only the detached
    # authority's manifest or payload varies; the expected outcome is the whole query.
    reader, _, manifest = opened(MULTI)
    leaf, target = reader.lookup(pin(MULTI)["offset"], manifest, LABEL_KEY)
    # The label payload digest is pinned here, so the authority below is not derived
    # from the reader's own output.
    assert bytes(target[3][0]).hex() == LABEL_PAYLOAD
    current = pin(MULTI)["digest"]
    bindings = {"current": {"manifest": current}}
    core_rows = ["r1", "r2"]

    def case(authority: dict) -> dict:
        attested = (
            authority["manifest"] == current and authority["payload"] == LABEL_PAYLOAD
        )
        return {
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
                    "candidates": ["r1"],  # the label row the core scan also yields
                    "witnesses": [],
                    "covers_query": True,
                }
            ],
            "query": {"class": "label_lookup"},
            "core": "complete",
            "core_rows": core_rows,
            "disabled": [],
        }

    same = evaluate(case({"manifest": current, "payload": LABEL_PAYLOAD}), bindings)
    assert same == {
        "outcome": "exact",
        "value": None,
        "rows": core_rows,
        "used": ["D1"],
        "findings": [],
        "lower_bound": None,
        "upper_bound": None,
    }
    for authority in (
        {"manifest": pin(SINGLE)["digest"], "payload": LABEL_PAYLOAD},
        {"manifest": current, "payload": "00" * 32},
    ):
        fallback = evaluate(case(authority), bindings)
        assert fallback == {
            "outcome": "exact",
            "value": None,
            "rows": core_rows,
            "used": [],
            "findings": ["unverified"],
            "lower_bound": None,
            "upper_bound": None,
        }  # the core scan answers alone, as in the exact result


@pytest.mark.parametrize("entry", ["lookup", "prefix_scan"])
@pytest.mark.parametrize("forged_level", ["root", "child"])
def test_catalog_level_chain_rejects_a_page_outside_the_height_rule(
    monkeypatch: pytest.MonkeyPatch, forged_level: str, entry: str
) -> None:
    """QS-12: the root is below 64 levels; each child is one level below its parent."""
    reader, _, manifest = opened(MULTI)
    real_page = reader.page
    calls = {"n": 0}

    def forged(parent: int, ref: list) -> tuple:
        offset, body = real_page(parent, ref)
        calls["n"] += 1
        if (forged_level == "root" and calls["n"] == 1) or (
            forged_level == "child" and calls["n"] == 2
        ):
            body = [
                body[0],
                MAX_HEIGHT if forged_level == "root" else body[1] + 1,
                body[2],
            ]
        return offset, body

    monkeypatch.setattr(reader, "page", forged)
    with pytest.raises(Structure, match="catalog level"):
        if entry == "lookup":
            reader.lookup(pin(MULTI)["offset"], manifest, LABEL_KEY)
        else:
            reader.prefix_scan(pin(MULTI)["offset"], manifest, POSTINGS_PREFIX)
