# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Build and grade the cold-read cases of the public snapshot publication GIP."""

from __future__ import annotations

from bisect import bisect_right
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from struct import Struct
from typing import Literal

import cbor2

from gts.v2._decode import WireError, _Decoder
from gts.v2.content import GraphState, read_content
from gts.v2.frame import decode_frame
from gts.v2.framing import ItemFramingError
from gts.v2.header import Header, decode_header
from gts.v2.rebuild import unit_digest
from gts.v2.terms import IriTerm, encode_terms
from gts.v2.writer import SegmentWriter

# Big-endian absolute arena origin, arena length, relative root offset and size.
_ANCHOR = Struct(">8sQQQQ32s")
_MAGIC = b"GTS2QSC1"
_FANOUT = 16
_PAGE_LIMIT = 4096
_UINT_MAX = (1 << 64) - 1


class DiscoveryError(ValueError):
    """A terminal read outcome, independent of transport protocol."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class Bounds:
    requests: int
    physical_bytes: int
    bytes_per_request: int

    def __post_init__(self) -> None:
        for value in (self.requests, self.physical_bytes, self.bytes_per_request):
            if type(value) is not int or not 0 <= value <= _UINT_MAX:
                raise ValueError("range bounds must be unsigned 64-bit integers")


class RangeRead:
    """One read with a caller-resolved transport and shared physical accounting."""

    def __init__(
        self, fetch: Callable[[int, int], bytes | None], size: int, bounds: Bounds
    ) -> None:
        if type(size) is not int or not 0 <= size <= _UINT_MAX:
            raise ValueError("source size must be an unsigned 64-bit integer")
        self.fetch = fetch
        self.size = size
        self.bounds = bounds
        self.requests = 0
        self.physical_bytes = 0

    def read(self, start: int, length: int) -> bytes:
        if start < 0 or length < 0 or start + length > self.size:
            raise DiscoveryError("extent")
        if (
            self.requests >= self.bounds.requests
            or length > self.bounds.bytes_per_request
            or self.physical_bytes + length > self.bounds.physical_bytes
        ):
            raise DiscoveryError("capacity")
        self.requests += 1
        self.physical_bytes += length
        result = self.fetch(start, length)
        if result is None:
            raise DiscoveryError("withheld")
        if len(result) != length:
            raise DiscoveryError("identity")
        return result


@dataclass(frozen=True, slots=True)
class Location:
    digest: bytes
    offset: int
    length: int

    def record(self) -> list[object]:
        return [self.digest, self.offset, self.length]

    def read(self, source: RangeRead, base: int, end: int) -> bytes:
        if self.length == 0 or self.offset + self.length > end:
            raise DiscoveryError("extent")
        raw = source.read(base + self.offset, self.length)
        if unit_digest(raw) != self.digest:
            raise DiscoveryError("identity")
        return raw

    @classmethod
    def decode(cls, dec: _Decoder) -> Location:
        dec.record(3)
        located = cls(bytes(dec.bytes(32)), dec.uint(), dec.uint())
        if located.length == 0:
            raise DiscoveryError("extent")
        return located


def _capsule(payload: bytes) -> tuple[bytes, bytes]:
    segment = SegmentWriter()
    segment.append(9, [unit_digest(payload), [1]], payload)
    commit = segment.commit()
    return segment.to_bytes(), commit


CAPSULE_SIZE = len(_capsule(bytes(_ANCHOR.size))[0])


class Arena:
    """Append immutable leaves and then directory pages before their parents."""

    def __init__(self) -> None:
        self.data = bytearray()

    def put(self, data: bytes) -> Location:
        ref = Location(unit_digest(data), len(self.data), len(data))
        self.data.extend(data)
        return ref

    def tree(self, entries: dict[bytes, Location]) -> Location:
        ordered = sorted(entries.items())
        level = 0
        while True:
            parents = []
            for pos in range(0, max(1, len(ordered)), _FANOUT):
                group = ordered[pos : pos + _FANOUT]
                page = cbor2.dumps([level, [[k, r.record()] for k, r in group]])
                if len(page) > _PAGE_LIMIT:
                    raise ValueError("directory page exceeds its byte limit")
                parents.append((group[0][0] if group else b"", self.put(page)))
            if len(parents) == 1:
                return parents[0][1]
            ordered = parents
            level += 1


@dataclass(frozen=True, slots=True)
class Catalog:
    publication: bytes
    base: int
    length: int
    root: Location

    @classmethod
    def open(cls, source: RangeRead, pin: bytes | None = None) -> Catalog:
        if source.size < CAPSULE_SIZE:
            raise DiscoveryError("not_published")
        start = source.size - CAPSULE_SIZE
        raw = source.read(start, CAPSULE_SIZE)
        try:
            header = decode_header(raw)
            if header.header != Header():
                raise DiscoveryError("not_published")
            frame = decode_frame(raw, header.next_offset)
            if frame.frame_type != 9:
                raise DiscoveryError("not_published")
            payload = bytes(frame.stored_payload)
            if len(payload) != _ANCHOR.size:
                raise DiscoveryError("not_published")
            magic, base, length, offset, size, digest = _ANCHOR.unpack(payload)
        except (WireError, ItemFramingError) as exc:
            raise DiscoveryError("not_published") from exc
        if magic != _MAGIC:
            raise DiscoveryError("not_published")
        canonical, commit = _capsule(payload)
        if raw != canonical or (pin is not None and commit != pin):
            raise DiscoveryError("identity")
        if base + length > start or offset + size != length:
            raise DiscoveryError("extent")
        return cls(commit, base, length, Location(digest, offset, size))

    def lookup(self, source: RangeRead, key: bytes) -> Location | None:
        """Check one ordered branch through the committed selector directory."""
        ref = self.root
        expected: int | None = None
        low: bytes | None = None
        high: bytes | None = None
        while True:
            if ref.length > _PAGE_LIMIT:
                raise DiscoveryError("structure")
            raw = ref.read(source, self.base, self.length)
            dec = _Decoder(raw, 0, WireError)
            try:
                dec.record(2)
                level = dec.uint(maximum=64)
                count = dec.array()
                if count > _FANOUT or (count == 0 and (level or expected is not None)):
                    raise DiscoveryError("structure")
                keys: list[bytes] = []
                refs = []
                for _ in range(count):
                    dec.record(2)
                    boundary = bytes(dec.bytes())
                    child = Location.decode(dec)
                    if (
                        len(boundary) != 34
                        or (
                            boundary != bytes(34)
                            and (
                                boundary[0] not in (1, 2, 3)
                                or boundary[1] not in (1, 2)
                            )
                        )
                        or (keys and keys[-1] >= boundary)
                        or (high is not None and boundary >= high)
                    ):
                        raise DiscoveryError("structure")
                    if child.offset + child.length > ref.offset:
                        raise DiscoveryError("extent")
                    keys.append(boundary)
                    refs.append(child)
            except WireError as exc:
                raise DiscoveryError("structure") from exc
            if (
                dec.offset != len(raw)
                or (expected is not None and level != expected)
                or (low is not None and (not keys or keys[0] != low))
            ):
                raise DiscoveryError("structure")
            index = bisect_right(keys, key) - 1
            if index < 0:
                return None
            if level == 0:
                return refs[index] if keys[index] == key else None
            ref = refs[index]
            low = keys[index]
            if index + 1 < len(keys):
                high = keys[index + 1]
            expected = level - 1


@dataclass(frozen=True, slots=True)
class Selector:
    kind: Literal["state", "dataset", "manifest"]
    name: bytes
    variant: int = 1

    def key(self) -> bytes:
        if (
            self.kind not in ("state", "dataset", "manifest")
            or len(self.name) != 32
            or type(self.variant) is not int
            or self.variant not in (1, 2)
        ):
            raise ValueError("unsupported public snapshot selector")
        tag = {"state": 1, "dataset": 2, "manifest": 3}[self.kind]
        return bytes([tag, self.variant]) + self.name


@dataclass(frozen=True, slots=True)
class Selection:
    publication: bytes
    manifest: bytes
    identity: bytes
    state: bytes
    dataset: bytes
    variant: int


def _binding(manifest: bytes) -> tuple[bytes, bytes, int]:
    dec = _Decoder(manifest, 0, WireError)
    try:
        dec.record(9)
        dec.uint(minimum=1, maximum=1)
        dec.uint(minimum=1, maximum=1)
        dec.record(2)
        dec.uint(minimum=1, maximum=1)
        state = bytes(dec.bytes(32))
        dec.record(2)
        dec.uint(minimum=1, maximum=1)
        variant = dec.uint(minimum=1, maximum=2)
        dec.record(1)
        dec.uint(minimum=1, maximum=1)
        dec.record(2)
        dec.uint()
        dataset = bytes(dec.bytes(32))
        for _ in range(3):
            dec.closed_item()
        if dec.offset != len(manifest):
            raise DiscoveryError("structure")
    except WireError as exc:
        raise DiscoveryError("structure") from exc
    return state, dataset, variant


def discover(
    source: RangeRead,
    selector: Selector | None = None,
    *,
    publication: bytes | None = None,
) -> Selection | None:
    """Return a selected candidate, or absence in this publication's inventory."""
    key = bytes(34) if selector is None else selector.key()
    catalog = Catalog.open(source, publication)
    ref = catalog.lookup(source, key)
    if ref is None:
        return None
    raw = ref.read(source, catalog.base, catalog.length)
    state, dataset, variant = _binding(raw)
    if selector is not None and (
        selector.variant != variant
        or selector.name
        != {"state": state, "dataset": dataset, "manifest": ref.digest}[selector.kind]
    ):
        raise DiscoveryError("selector")
    return Selection(catalog.publication, raw, ref.digest, state, dataset, variant)


def resolved_states(source: bytes, names: set[bytes]) -> tuple[GraphState, ...]:
    """Ask the unchanged whole reader to resolve the fixture's P3 state referents."""
    probe = SegmentWriter()
    probe.append(1, *encode_terms([IriTerm(b"urn:example:state")]))
    if names:
        probe.append(
            6, [len(names)], cbor2.dumps([[[1, 0], [3, n]] for n in sorted(names)])
        )
    checked = read_content(source + probe.to_bytes())
    if (
        len(checked.wire.segments) < 2
        or checked.wire.item_limit_offset is not None
        or checked.wire.segments[-1].opener.item.offset != len(source)
        or checked.wire.segments[-2].framing_failure is not None
    ):
        raise DiscoveryError("source_unavailable")
    return tuple(s for s in checked.states if s.identifier in names)


def publish(source: bytes, manifests: Iterable[bytes]) -> tuple[bytes, bytes]:
    """Append a publication of certified public manifests for resolvable source states.

    The caller supplies the complete inventory and is responsible for QS-6
    certification. The publication checks state availability in the actual prefix.
    """
    arena = Arena()
    entries: dict[bytes, Location] = {}
    names: set[bytes] = set()
    for raw in sorted(set(manifests), key=unit_digest):
        state, dataset, variant = _binding(raw)
        names.add(state)
        ref = arena.put(raw)
        entries.setdefault(Selector("state", state, variant).key(), ref)
        entries.setdefault(Selector("dataset", dataset, variant).key(), ref)
        entries[Selector("manifest", ref.digest, variant).key()] = ref
    states = resolved_states(source, names)
    if names != {s.identifier for s in states}:
        raise DiscoveryError("source_unavailable")
    if names:
        latest = max(
            states,
            key=lambda state: (state.commit.segment, state.commit.position),
        )
        for variant in (1, 2):
            preferred = entries.get(Selector("state", latest.identifier, variant).key())
            if preferred is not None:
                entries[bytes(34)] = preferred
                break
    root = arena.tree(entries)
    blob = bytes(arena.data)
    carrier = SegmentWriter()
    identity = carrier.append(9, [unit_digest(blob), [1]], blob)
    encoded = carrier.to_bytes()
    # The unsigned frame ends in E(identifier), E([]) after the payload.
    tail = len(cbor2.dumps(identity)) + 1
    base = len(source) + len(encoded) - tail - len(blob)
    carrier.commit()
    anchor = _ANCHOR.pack(
        _MAGIC, base, len(blob), root.offset, root.length, root.digest
    )
    suffix, commit = _capsule(anchor)
    return source + carrier.to_bytes() + suffix, commit
