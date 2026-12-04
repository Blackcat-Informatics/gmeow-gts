# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Executable fixtures for native snapshot publication and bounded discovery."""

from __future__ import annotations

from bisect import bisect_right
from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from io import BytesIO
from typing import Literal

from _snapshot_frames import (
    BLOCK,
    HEADER,
    REGISTRY,
    ROOT,
    SNAPSHOT,
    opener,
    snapshot_frame,
)
from gts.v2._decode import WireError, _Decoder
from gts.v2.frame import Frame, decode_frame, encode_plain_frame
from gts.v2.framing import ItemFramingError
from gts.v2.payload import PayloadBudget
from gts.v2.range import RangeAccumulator

LOCATOR = b"\x82\x06\x1b"
LOCATOR_SIZE = 11
CLOSE_LIMIT = 418  # Opener + bounded root + ordinary commit (QD-3).
PAGE_LIMIT = 4096
FANOUT = 16
UINT_MAX = (1 << 64) - 1


class DiscoveryError(ValueError):
    """A terminal outcome on this representation, independent of transport."""


@dataclass(frozen=True, slots=True)
class Bounds:
    requests: int
    physical_bytes: int
    bytes_per_request: int
    decoded_bytes: int = UINT_MAX
    decoded_per_frame: int = UINT_MAX
    blocks_per_query: int = UINT_MAX
    encoded_per_frame: int = UINT_MAX

    def __post_init__(self) -> None:
        if any(
            type(v) is not int or not 0 <= v <= UINT_MAX
            for v in (
                self.requests,
                self.physical_bytes,
                self.bytes_per_request,
                self.decoded_bytes,
                self.decoded_per_frame,
                self.blocks_per_query,
                self.encoded_per_frame,
            )
        ):
            raise ValueError("range bounds must be unsigned 64-bit integers")


class RangeRead:
    """A cold session for one caller-resolved immutable representation."""

    def __init__(
        self, fetch: Callable[[int, int], bytes | None], size: int, bounds: Bounds
    ):
        if type(size) is not int or not 0 <= size <= UINT_MAX:
            raise ValueError("source size must be an unsigned 64-bit integer")
        self.fetch = fetch
        self.size = size
        self.bounds = bounds
        self.trace: list[tuple[int, int]] = []
        self._usage = [0, 0]  # Requests and bytes of this physical or logical view.
        self._work = [0, 0]  # Decoded bytes and fetched role-2 blocks across all views.

    def related(
        self, fetch: Callable[[int, int], bytes | None], size: int
    ) -> RangeRead:
        child = RangeRead(fetch, size, self.bounds)
        child._usage = self._usage
        child._work = self._work
        return child

    def logical(
        self, fetch: Callable[[int, int], bytes | None], size: int
    ) -> RangeRead:
        limits = replace(
            self.bounds,
            requests=UINT_MAX,
            physical_bytes=UINT_MAX,
            bytes_per_request=UINT_MAX,
        )
        child = RangeRead(fetch, size, limits)
        child._work = self._work
        return child

    @property
    def physical_bytes(self) -> int:
        return self._usage[1]

    @property
    def decoded_bytes(self) -> int:
        return self._work[0]

    @property
    def blocks(self) -> int:
        return self._work[1]

    @property
    def requests(self) -> int:
        return self._usage[0]

    def read(
        self,
        start: int,
        length: int,
        *,
        decoded: int | None = None,
        block: bool = False,
    ) -> bytes:
        if start < 0 or length < 0 or start + length > self.size:
            raise DiscoveryError("extent")
        if (
            self.requests >= self.bounds.requests
            or length > self.bounds.bytes_per_request
            or self.physical_bytes + length > self.bounds.physical_bytes
            or (block and self.blocks >= self.bounds.blocks_per_query)
            or (decoded is not None and length > self.bounds.encoded_per_frame)
        ):
            raise DiscoveryError("capacity")
        if decoded is not None:
            self.admit_decoded(decoded)
        self._work[1] += int(block)
        self.trace.append((start, length))
        self._usage[0] += 1
        self._usage[1] += length
        result = self.fetch(start, length)
        if result is None:
            raise DiscoveryError("withheld")
        if len(result) != length:
            raise DiscoveryError("identity")
        return result

    def admit_decoded(self, length: int) -> None:
        if (
            length > self.bounds.decoded_per_frame
            or self.decoded_bytes + length > self.bounds.decoded_bytes
        ):
            raise DiscoveryError("capacity")
        self._work[0] += length


def _frame(data: bytes, at: int = 0) -> Frame:
    try:
        return decode_frame(data, at, registry_version=REGISTRY)
    except (WireError, ItemFramingError) as error:
        raise DiscoveryError("structure") from error


def _payload(frame: Frame, role: int, stored_limit: int) -> _Decoder:
    if (
        frame.frame_type != SNAPSHOT
        or frame.critical
        or frame.transparent
        or bytes(frame.content) != b"\x80"
    ):
        raise DiscoveryError("structure")
    checked = PayloadBudget(
        stored_bytes_per_frame=stored_limit,
        decoded_bytes_per_frame=frame.decoded_length,
        decoded_bytes_per_read=frame.decoded_length,
    ).check(frame)
    if (
        checked.state != "verified"
        or checked.decoded is None
        or checked.stored_matches is False
    ):
        raise DiscoveryError("identity")
    dec = _Decoder(checked.decoded, 0, WireError)
    dec.record(2)
    dec.uint(minimum=role, maximum=role)
    return dec


@dataclass(frozen=True, slots=True)
class Location:
    """Local absolute coordinates; only the parent-relative form goes on the wire."""

    digest: bytes
    start: int
    encoded: int
    decoded: int

    def record(self, parent: int) -> list[object]:
        if not 0 <= self.start < self.start + self.encoded <= parent <= UINT_MAX:
            raise DiscoveryError("extent")
        return [self.digest, parent - self.start, self.encoded, self.decoded]

    @classmethod
    def parse(cls, dec: _Decoder, parent: int) -> Location:
        dec.record(4)
        digest, back, size, length = (
            bytes(dec.bytes(32)),
            dec.uint(),
            dec.uint(),
            dec.uint(),
        )
        if not 0 < size <= back <= parent:
            raise DiscoveryError("extent")
        return cls(digest, parent - back, size, length)

    def read(self, source: RangeRead, role: int) -> _Decoder:
        raw = source.read(
            self.start, self.encoded, decoded=self.decoded, block=role == BLOCK
        )
        frame = _frame(raw)
        if (
            frame.next_offset != len(raw)
            or frame.payload_digest != self.digest
            or frame.decoded_length != self.decoded
        ):
            raise DiscoveryError("identity")
        return _payload(frame, role, len(raw))


@dataclass(frozen=True, slots=True)
class Binding:
    state: bytes
    variant: int
    manifest: Location
    authority: Location | None = None

    def __post_init__(self) -> None:
        if self.manifest.decoded > PAGE_LIMIT:
            raise DiscoveryError("structure")

    def record(self, parent: int) -> list[object]:
        authority = (
            [1] if self.authority is None else [2, self.authority.record(parent)]
        )
        return [self.state, self.variant, self.manifest.record(parent), authority]

    @classmethod
    def parse(cls, dec: _Decoder, parent: int) -> Binding:
        dec.record(4)
        return cls(
            bytes(dec.bytes(32)),
            dec.uint(minimum=1, maximum=2),
            Location.parse(dec, parent),
            dec.option(lambda: Location.parse(dec, parent)),
        )


@dataclass(frozen=True, slots=True)
class Offer:
    """A previously certified public source and a located native layout manifest."""

    binding: Binding
    dataset: bytes
    position: tuple[int, int]


@dataclass(frozen=True, slots=True)
class Selector:
    kind: Literal["state", "dataset", "manifest"]
    name: bytes
    variant: int = 1

    def key(self) -> bytes:
        if (
            self.kind not in ("state", "dataset", "manifest")
            or type(self.variant) is not int
            or self.variant not in (1, 2)
            or len(self.name) != 32
        ):
            raise ValueError("unsupported public snapshot selector")
        return (
            bytes([{"state": 1, "dataset": 2, "manifest": 3}[self.kind], self.variant])
            + self.name
        )


class _PageWriter:
    """Emit native blocks in order and keep their absolute output position."""

    def __init__(self, start: int, emit: Callable[[bytes], None]):
        self.end = start
        self.emit = emit
        self.head = opener()
        self.append(HEADER)

    def append(self, data: bytes) -> None:
        if not 0 <= self.end <= UINT_MAX - len(data):
            raise DiscoveryError("extent")
        self.emit(data)
        self.end += len(data)

    def put(self, body: object, *, page_limit: int | None = None) -> Location:
        encoded = snapshot_frame(self.head, BLOCK, body)
        frame = _frame(encoded)
        ref = Location(
            frame.payload_digest, self.end, len(encoded), frame.decoded_length
        )
        if page_limit is not None and max(ref.encoded, ref.decoded) > page_limit:
            raise ValueError("directory page exceeds its byte limit")
        self.append(encoded)
        self.head = frame.identifier
        return ref

    def tree(self, entries: dict[bytes, Binding]) -> Location:
        children: list[tuple[bytes, Binding | Location]] = sorted(entries.items())
        level = 0
        while True:
            parents: list[tuple[bytes, Binding | Location]] = []
            for off in range(0, max(1, len(children)), FANOUT):
                group = children[off : off + FANOUT]
                parent = self.end
                links = [[key, child.record(parent)] for key, child in group]
                ref = self.put(["catalog", level, links], page_limit=PAGE_LIMIT)
                parents.append((group[0][0] if group else b"", ref))
            if len(parents) == 1:
                return ref
            children = parents
            level += 1


class Arena(_PageWriter):
    """Collect a native block segment for a fixture that needs its bytes."""

    def __init__(self, start: int = 0):
        self.data = bytearray()
        super().__init__(start, self.data.extend)


def closing(
    start: int, default: Binding | None, directory: Location
) -> tuple[bytes, bytes]:
    at = start + len(HEADER)
    direct = [1] if default is None else [2, default.record(at)]
    root = snapshot_frame(opener(), ROOT, [1, direct, directory.record(at)])
    head = _frame(root).identifier
    tree = RangeAccumulator(opener())
    tree.append(head)
    commit = encode_plain_frame(head, 14, [1, tree.root().digest], b"")
    segment = HEADER + root + commit
    if len(segment) > CLOSE_LIMIT:
        raise ValueError("publication exceeds the closed segment bound")
    return segment + LOCATOR + len(segment).to_bytes(8, "big"), _frame(
        commit
    ).identifier


def preference(
    binding: Binding,
) -> tuple[bytes, bytes, int, int, int, tuple[int, bytes, int, int, int]]:
    m = binding.manifest
    a = binding.authority
    authority = (
        (1, b"", 0, 0, 0) if a is None else (0, a.digest, a.start, a.encoded, a.decoded)
    )
    return m.digest, binding.state, m.start, m.encoded, m.decoded, authority


def publish_to(
    write: Callable[[memoryview], int],
    start: int,
    offers: Iterable[Offer],
    *,
    max_offers: int = UINT_MAX,
) -> bytes:
    """Append catalog pages and the close. Return the pin after its last byte.

    A failure after output begins may leave a partial appendage in the sink.
    """

    def emit(data: bytes) -> None:
        pending = memoryview(data)
        while pending:
            count = write(pending)
            if type(count) is not int or not 1 <= count <= len(pending):
                raise OSError("publication sink reported an invalid write count")
            pending = pending[count:]

    if type(start) is not int or not 0 <= start <= UINT_MAX:
        raise ValueError("publication start must be an unsigned 64-bit integer")
    if type(max_offers) is not int or not 0 <= max_offers <= UINT_MAX:
        raise ValueError("offer capacity must be an unsigned 64-bit integer")
    inventory: list[Offer] = []
    for offer in offers:
        if len(inventory) == max_offers:
            raise DiscoveryError("capacity")
        inventory.append(offer)
    inventory.sort(key=lambda o: preference(o.binding))
    entries: dict[bytes, Binding] = {}
    default: Binding | None = None
    if inventory:
        # Position is the first eligible occurrence of this certified source name.
        position = max(o.position for o in inventory)
        default = min(
            (o.binding for o in inventory if o.position == position),
            key=lambda b: (b.variant, preference(b)),
        )
    for offer in inventory:
        b = offer.binding
        for selector in (
            Selector("state", b.state, b.variant),
            Selector("dataset", offer.dataset, b.variant),
            Selector("manifest", b.manifest.digest, b.variant),
        ):
            entries.setdefault(selector.key(), b)
    arena = _PageWriter(start, emit)
    root = arena.tree(entries)
    suffix, commit = closing(arena.end, default, root)
    arena.append(suffix)
    return commit


def publish(start: int, offers: Iterable[Offer]) -> tuple[bytes, bytes]:
    """Return appendable publication bytes and its pin; start is the prior length."""
    sink = BytesIO()
    commit = publish_to(sink.write, start, offers)
    return sink.getvalue(), commit


@dataclass(frozen=True, slots=True)
class Catalog:
    publication: bytes
    default: Binding | None
    root: Location

    @classmethod
    def open(
        cls, source: RangeRead, pin: bytes | None = None, *, prefetch: bool = False
    ) -> Catalog:
        if source.size < LOCATOR_SIZE:
            raise DiscoveryError("not_published")
        end = source.size - LOCATOR_SIZE
        suffix_len = min(source.size, CLOSE_LIMIT + LOCATOR_SIZE)
        if (
            not prefetch
            or suffix_len > source.bounds.bytes_per_request
            or suffix_len + source.physical_bytes > source.bounds.physical_bytes
        ):
            suffix_len = LOCATOR_SIZE
        suffix = source.read(source.size - suffix_len, suffix_len)
        locator = suffix[-LOCATOR_SIZE:]
        if not locator.startswith(LOCATOR):
            raise DiscoveryError("not_published")
        back = int.from_bytes(locator[len(LOCATOR) :], "big")
        if not 0 < back <= min(end, CLOSE_LIMIT):
            raise DiscoveryError("extent")
        raw = (
            source.read(end - back, back)
            if suffix_len == LOCATOR_SIZE
            else suffix[-back - LOCATOR_SIZE : -LOCATOR_SIZE]
        )
        return cls.from_segment(source, end - back, raw + locator, pin)

    @classmethod
    def from_segment(
        cls, source: RangeRead, start: int, segment: bytes, pin: bytes | None
    ) -> Catalog:
        # A forward reader calls this on item boundaries with a complete closing item.
        raw = segment[:-LOCATOR_SIZE]
        if (
            len(raw) > CLOSE_LIMIT
            or start < 0
            or start + len(segment) > source.size
            or segment[-LOCATOR_SIZE:] != LOCATOR + len(raw).to_bytes(8, "big")
        ):
            raise DiscoveryError("extent")
        if not raw.startswith(HEADER):
            raise DiscoveryError("structure")
        at = len(HEADER)
        frame = _frame(raw, at)
        if (
            max(frame.next_offset - at, len(raw) - frame.next_offset)
            > source.bounds.encoded_per_frame
        ):
            raise DiscoveryError("capacity")
        if frame.signatures or frame.storage is not None:
            raise DiscoveryError("structure")
        if frame.computed_identifier(opener()) != frame.identifier:
            raise DiscoveryError("identity")
        if frame.decoded_length > CLOSE_LIMIT:
            raise DiscoveryError("extent")
        source.admit_decoded(frame.decoded_length)
        try:
            dec = _payload(frame, ROOT, len(raw))
            dec.record(3)
            dec.uint(minimum=1, maximum=1)
            parent = start + at
            default = dec.option(lambda: Binding.parse(dec, parent))
            root = Location.parse(dec, parent)
            if max(root.encoded, root.decoded) > PAGE_LIMIT:
                raise DiscoveryError("structure")
            if dec.offset != len(dec.data):
                raise DiscoveryError("structure")
        except WireError as error:
            raise DiscoveryError("structure") from error
        tree = RangeAccumulator(opener())
        tree.append(frame.identifier)
        expected = encode_plain_frame(
            frame.identifier, 14, [1, tree.root().digest], b""
        )
        if raw[frame.next_offset :] != expected:
            raise DiscoveryError("identity")
        commit = _frame(expected).identifier
        if pin is not None and pin != commit:
            raise DiscoveryError("identity")
        return cls(commit, default, root)

    def lookup(self, source: RangeRead, key: bytes) -> Binding | None:
        ref = self.root
        expected: int | None = None
        low: bytes | None = None
        high: bytes | None = None
        while True:
            if max(ref.encoded, ref.decoded) > PAGE_LIMIT:
                raise DiscoveryError("structure")
            try:
                dec = ref.read(source, BLOCK)
                dec.record(3)
                if dec.text_value() != "catalog":
                    raise DiscoveryError("structure")
                level = dec.uint(maximum=64)
                count = dec.array()
                if count > FANOUT or (count == 0 and (level or expected is not None)):
                    raise DiscoveryError("structure")
                keys: list[bytes] = []
                links: list[Location | Binding] = []
                for _ in range(count):
                    dec.record(2)
                    boundary = bytes(dec.bytes(34))
                    if (
                        boundary[0] not in (1, 2, 3)
                        or boundary[1] not in (1, 2)
                        or (keys and keys[-1] >= boundary)
                        or (high is not None and boundary >= high)
                    ):
                        raise DiscoveryError("structure")
                    keys.append(boundary)
                    links.append(
                        Location.parse(dec, ref.start)
                        if level
                        else Binding.parse(dec, ref.start)
                    )
                if (
                    dec.offset != len(dec.data)
                    or (expected is not None and level != expected)
                    or (low is not None and (not keys or keys[0] != low))
                ):
                    raise DiscoveryError("structure")
            except WireError as error:
                raise DiscoveryError("structure") from error
            i = bisect_right(keys, key) - 1
            if i < 0:
                return None
            child = links[i]
            if isinstance(child, Binding):
                return child if keys[i] == key else None
            ref = child
            low = keys[i]
            if i + 1 < count:
                high = keys[i + 1]
            expected = level - 1


@dataclass(frozen=True, slots=True)
class Selection:
    publication: bytes
    binding: Binding
    dataset: bytes
    quad_count: int
    descriptor_catalog: tuple[int, Location] | None = None


def _check_family_roots(dec: _Decoder, parent: int) -> None:
    families = dec.array()
    previous = -1
    for _ in range(families):
        dec.record(2)
        family = dec.uint()
        if family <= previous:
            raise DiscoveryError("structure")
        previous = family
        if dec.data[dec.offset : dec.offset + 1] == b"\x82":
            dec.record(2)
            dec.uint(minimum=3, maximum=3)
            for _ in range(dec.array()):
                dec.closed_item()
        else:
            Location.parse(dec, parent)


def discover(
    source: RangeRead,
    selector: Selector | None = None,
    *,
    publication: bytes | None = None,
    prefetch: bool = False,
) -> Selection | None:
    """Resolve a candidate; source/authority and query coverage have separate checks."""
    key = None if selector is None else selector.key()
    catalog = Catalog.open(source, publication, prefetch=prefetch)
    binding = catalog.default if key is None else catalog.lookup(source, key)
    if binding is None:
        return None
    try:
        dec = binding.manifest.read(source, BLOCK)
        width = dec.array()
        if width < 2:
            raise DiscoveryError("structure")
        dec.uint(maximum=0)
        revision = dec.uint()
        if revision not in (1, 2):
            raise DiscoveryError("unsupported/layout")
        if width not in (7, 8):
            raise DiscoveryError("structure")
        dataset = bytes(dec.bytes(32))
        dec.uint()
        quad_count = dec.uint()
        dec.uint()
        if revision == 1:
            _check_family_roots(dec, binding.manifest.start)
        else:
            dec.record(4)
            dec.uint(minimum=1, maximum=9)
            for _ in range(3):
                Location.parse(dec, binding.manifest.start)
        descriptors = None
        if width == 8:
            dec.record(2)
            required_classes = dec.uint()
            root = Location.parse(dec, binding.manifest.start)
            if max(root.encoded, root.decoded) > PAGE_LIMIT:
                raise DiscoveryError("structure")
            descriptors = (required_classes, root)
        if dec.offset != len(dec.data):
            raise DiscoveryError("structure")
    except WireError as error:
        raise DiscoveryError("structure") from error
    if selector is not None and (
        selector.variant != binding.variant
        or selector.name
        != {
            "state": binding.state,
            "dataset": dataset,
            "manifest": binding.manifest.digest,
        }[selector.kind]
    ):
        raise DiscoveryError("selector")
    return Selection(catalog.publication, binding, dataset, quad_count, descriptors)
