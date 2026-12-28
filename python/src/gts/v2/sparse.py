# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Reading by range: the access `sparse` of a GTS v2 file (P7 3.9).

A read by range reaches the frames of one segment's index through a byte range holder.
Every byte it reads is recorded as a range and charged to the total decoded length of
the
read before it is read (P7 3.9, CHARGES). The answer is a function of the bytes the
holder serves, the registry version, the capacity and the query.
"""

from __future__ import annotations

import io
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field, fields, is_dataclass
from typing import Any

import cbor2
import zstandard

from ._content import UnknownContentCode
from ._decode import WireError
from ._zstd import ZSTD_CODEC, zstd_header
from .content import ContentCapacity, ContentRead, _sealing_binding
from .dictionary import Iri, RowResolution, TermDictionary, TermPool
from .frame import CompressedStorage, Frame, decode_frame
from .graph import GraphContent, GraphFold, GraphFrame
from .header import DecodedHeader, decode_header
from .index import check_index_payload, last_indexed_frame_type
from .lines import LineFold
from .pack import MemberKind, PackMember, decode_pack
from .rebuild import unit_digest as rebuild_unit_digest
from .record_fold import RecordFrame, RecordLocation, RecordScope, _leaves, fold_records
from .records import decode_suppression
from .resync import DecodedResync, decode_resync
from .rows import DecodedRows, Row, remap_row
from .sealed import SealingInput
from .signatures import HeldKey
from .string_index import probe_string_index
from .summary import excludes
from .terms import FormedBudget, FormedCapacityError

# range_reason codes (P2, "Enumerations of the typed result").
REASON = {
    "locator": 1,
    "index_item": 2,
    "offsets": 3,
    "header": 4,
    "identifier": 5,
    "payload": 6,
    "index_claims": 7,
    "sealed": 8,
    "frame_type": 9,
    "contradiction": 10,
    "capacity": 11,
    "query": 12,
    "value": 13,
    "placement": 14,
    "read": 15,
}
ANSWERED = 1
UNKNOWN = 2
_LOCATOR_SIZE = 11


class RangeStop(Exception):
    """A step fails with a `range_reason`; the answer is `unknown` with that reason."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class Holder:
    """The byte-range holder of one read by range: it serves ranges and charges them."""

    def __init__(
        self,
        data: bytes,
        decoded_bytes_per_read: int,
        read_failure: tuple[int, int] | None = None,
    ) -> None:
        self._data = data
        self._budget = decoded_bytes_per_read
        # A range that the holder fails to serve, as `(offset, length)` (P7 3.9,
        # `read`).
        self._failure = read_failure
        # One byte per byte of the input: 1 once the byte has been read (P7 3.9,
        # CHARGES).
        self._known = bytearray(len(data))
        self.ranges: list[tuple[int, int]] = []
        self.charged = 0

    @property
    def length(self) -> int:
        return len(self._data)

    def read(self, offset: int, count: int) -> bytes:
        """Charge and serve one range (P7 3.9, CHARGES); a refused charge stops the
        read.

        Bytes that an earlier read has kept are not read or charged again; the bytes
        not yet read are charged as their own ranges, each before it is read.
        """
        if offset < 0 or count < 0 or offset + count > len(self._data):
            raise RangeStop("read")
        for start, length in self._unread(offset, count):
            if self.charged + length > self._budget:
                raise RangeStop("capacity")
            self.charged += length
            self.ranges.append((start, length))
            self._known[start : start + length] = b"\x01" * length
            if self._fails(start, length):
                raise RangeStop("read")
        return self._data[offset : offset + count]

    def charge(self, count: int) -> None:
        """Charge work that reads no range, such as the decoded length of a payload
        (CHARGES)."""
        if self.charged + count > self._budget:
            raise RangeStop("capacity")
        self.charged += count

    def _fails(self, start: int, length: int) -> bool:
        """Return whether the holder fails the range `[start, start + length)`."""
        if self._failure is None:
            return False
        fail_at, fail_length = self._failure
        return start < fail_at + fail_length and fail_at < start + length

    def _unread(self, offset: int, count: int) -> list[tuple[int, int]]:
        """Return the runs of `[offset, offset + count)` that no earlier read has
        kept."""
        end = offset + count
        runs: list[tuple[int, int]] = []
        pos = offset
        while pos < end:
            stop = self._known.find(1, pos, end)
            if stop == -1:
                stop = end
            if stop > pos:
                runs.append((pos, stop - pos))
            pos = self._known.find(0, stop, end)
            if pos == -1:
                pos = end
        return runs

    def head(self, offset: int) -> tuple[int, int, int]:
        """Read one CBOR head as its first byte and its argument as a range.

        Return `(major, value, next_offset)`. An argument of a length-prefixed string
        is returned as its value and is not read here.
        """
        first = self.read(offset, 1)[0]
        major, info = first >> 5, first & 0x1F
        if info < 24:
            return major, info, offset + 1
        if info not in (24, 25, 26, 27):
            raise RangeStop("payload")
        size = 1 << (info - 24)
        arg = self.read(offset + 1, size)
        return major, int.from_bytes(arg, "big"), offset + 1 + size


def _walk(holder: Holder, offset: int, limit: int, *, strings: bool) -> int:
    """Walk the CBOR heads of one item from `offset`, reading strings when asked.

    The walk never passes `limit`. A string whose content is not read is skipped by
    its declared length (P7 3.9, CHARGES: a walk skips the content it does not read).
    """
    major, value, cursor = holder.head(offset)
    if cursor > limit:
        raise RangeStop("payload")
    if major in (2, 3):
        if cursor + value > limit:
            raise RangeStop("payload")
        if strings and value:
            holder.read(cursor, value)
        return cursor + value
    if major == 4:
        for _ in range(value):
            cursor = _walk(holder, cursor, limit, strings=strings)
        return cursor
    if major == 5:
        for _ in range(2 * value):
            cursor = _walk(holder, cursor, limit, strings=strings)
        return cursor
    if major == 6:
        return _walk(holder, cursor, limit, strings=strings)
    return cursor


def _locator_distance(window: bytes) -> int | None:
    """Return the distance of a locator's 11 bytes, or None when they are not one (P1
    2.6)."""
    if window[:3] != b"\x82\x03\x1b":
        return None
    return int.from_bytes(window[3:11], "big")


def locate(holder: Holder, segment_end: int) -> int:
    """Return the offset `q` of the index that the locator before `segment_end`
    names."""
    if segment_end < _LOCATOR_SIZE or segment_end > holder.length:
        raise RangeStop("locator")
    p = segment_end - _LOCATOR_SIZE
    window = holder.read(p, _LOCATOR_SIZE)
    distance = _locator_distance(window)
    if distance is None or distance == 0 or distance > p:
        raise RangeStop("locator")
    return p - distance


def read_frame(holder: Holder, offset: int, limit: int) -> tuple[int, int, int]:
    """Read the head, payload and tail of the frame at `offset` whole (P7 3.9).

    Return `(payload_start, payload_stop, item_end)`. Elements 0 to 7 and the head of
    element 8 are the head of the frame: their strings are read as ranges. The payload
    is
    read as one range; elements 9 and 10 are the tail, walked with their strings read.
    """
    major, count, cursor = holder.head(offset)
    if major != 4 or count != 11:
        raise RangeStop("index_item")
    for _ in range(8):
        cursor = _walk(holder, cursor, limit, strings=True)
    major, size, payload_at = holder.head(cursor)
    if major != 2 or payload_at + size > limit:
        raise RangeStop("payload")
    if size:
        holder.read(payload_at, size)
    cursor = payload_at + size
    for _ in range(2):
        cursor = _walk(holder, cursor, limit, strings=True)
    return payload_at, payload_at + size, cursor


def walk_after_index(holder: Holder, cursor: int, limit: int) -> list[int]:
    """Walk the items from the end of the index to `limit` (P7 3.9, step INDEX).

    Each item gives its heads; a frame gives its head and its tail, and its payload is
    skipped. The last item is an `offsets` item, read whole. Return the offsets of the
    items, the index at its own offset excluded.
    """
    starts: list[int] = []
    while cursor < limit:
        starts.append(cursor)
        major, count, after = holder.head(cursor)
        if major == 4 and count == 11:
            cursor = after
            for _ in range(8):
                cursor = _walk(holder, cursor, limit, strings=False)
            major, size, payload_head = holder.head(cursor)
            if major != 2:
                raise RangeStop("payload")
            if payload_head + size > limit:
                raise RangeStop("index_item")
            cursor = payload_head + size
            for _ in range(2):
                cursor = _walk(holder, cursor, limit, strings=False)
        else:
            # Any other item is walked by its heads; its strings are not read.
            cursor = _walk(holder, cursor, limit, strings=False)
    if cursor != limit:
        raise RangeStop("index_item")
    return starts


def peek(holder: Holder, offset: int, count: int) -> bytes:
    """Return bytes the read has already charged, without charging them again (P7
    3.9)."""
    return holder._data[offset : offset + count]


def offsets_lengths(holder: Holder, start: int, end: int) -> list[int]:
    """Decode the lengths of the `offsets` item at `start` (P1, "The `offsets`
    item")."""
    try:
        value = cbor2.loads(peek(holder, start, end - start))
    except (ValueError, cbor2.CBORDecodeError) as error:
        raise RangeStop("offsets") from error
    if not (isinstance(value, list) and len(value) == 2 and value[0] == 4):
        raise RangeStop("offsets")
    lengths = value[1]
    if not isinstance(lengths, list) or any(
        type(length) is not int or length < 1 for length in lengths
    ):
        raise RangeStop("offsets")
    return lengths


@dataclass(slots=True)
class Layout:
    """The items of a segment by offset: the header at `h` and each item's offset."""

    h: int
    starts: list[int]


def layout_of(lengths: list[int], offsets_at: int) -> Layout:
    """Place the items from their lengths; the header ends where the first item
    begins."""
    h = offsets_at - sum(lengths)
    if h < 0:
        raise RangeStop("offsets")
    starts = []
    cursor = h
    for length in lengths:
        starts.append(cursor)
        cursor += length
    return Layout(h, starts)


def read_header(holder: Holder, h: int, length: int) -> bytes:
    """Read the header item of `length` bytes at `h` as one range (P7 3.9, step
    HEADER)."""
    return holder.read(h, length)


def _walk_or_identifier(
    holder: Holder, offset: int, limit: int, *, strings: bool
) -> int:
    """Walk one item for check 1 of READING A FRAME: a walk that fails is
    `identifier`."""
    try:
        return _walk(holder, offset, limit, strings=strings)
    except RangeStop as stop:
        if stop.reason != "payload":
            raise
        raise RangeStop("identifier") from stop


def _value(holder: Holder, start: int, end: int) -> Any:
    """Return the decoded value of the bytes `[start, end)`, already read (P7 3.9)."""
    try:
        return cbor2.loads(bytes(peek(holder, start, end - start)))
    except (ValueError, cbor2.CBORDecodeError) as error:
        raise RangeStop("identifier") from error


def _parity_content(holder: Holder, cursor: int, limit: int) -> tuple[bytes, int]:
    """Walk the content record of a `parity` frame and read its `anchor` (P5, 6.5).

    The content is `[geometry, first, end, anchor, table_digest]`: only the anchor's
    bytes are read; the other strings are skipped. Return the anchor and the end.
    """
    major, count, cursor = holder.head(cursor)
    if major != 4 or count != 5:
        raise RangeStop("identifier")
    anchor = b""
    for index in range(5):
        if index != 3:
            cursor = _walk_or_identifier(holder, cursor, limit, strings=False)
            continue
        major, size, body = holder.head(cursor)
        if major != 2 or body + size > limit:
            raise RangeStop("identifier")
        anchor = holder.read(body, size) if size else b""
        cursor = body + size
    return anchor, cursor


def read_before(holder: Holder, p: int, x: int) -> bytes:
    """Read the item before a frame at `x`; return its predecessor value (P7 3.9).

    The item at `p` ends at `x` (READING A FRAME, step 1, and LOCAL VERIFICATION, check
    1).
    Its heads are walked with their strings skipped, except the `anchor` of a `parity`
    frame. Its payload is skipped by its declared length and its tail, from the end of
    the payload to `x`, is read as one range. The predecessor value is the anchor of a
    `parity` frame or the stored identifier of an ordinary frame; any other item fails
    with the reason `identifier`, and an element 8 that is not a bytes item with
    `payload`.
    """
    try:
        major, count, cursor = holder.head(p)
    except RangeStop as stop:
        if stop.reason != "payload":
            raise
        raise RangeStop("identifier") from stop
    if major != 4 or count != 11:
        raise RangeStop("identifier")
    starts = [cursor]
    for _ in range(4):
        cursor = _walk_or_identifier(holder, cursor, x, strings=False)
        starts.append(cursor)
    if _value(holder, starts[0], starts[1]) != 2:
        raise RangeStop("identifier")
    frame_type = _value(holder, starts[1], starts[2])
    transparent = _value(holder, starts[3], starts[4])
    if frame_type == _PARITY_TYPE:
        if transparent is not True:
            raise RangeStop("identifier")
        predecessor, cursor = _parity_content(holder, cursor, x)
        if len(predecessor) != 32:
            raise RangeStop("identifier")
    else:
        if transparent is not False:
            raise RangeStop("identifier")
        cursor = _walk_or_identifier(holder, cursor, x, strings=False)
        predecessor = None
    for _ in range(3):
        cursor = _walk_or_identifier(holder, cursor, x, strings=False)
    major, size, payload_at = holder.head(cursor)
    if major != 2:
        raise RangeStop("payload")
    if payload_at + size > x:
        raise RangeStop("identifier")
    tail_at = payload_at + size
    if tail_at < x:
        holder.read(tail_at, x - tail_at)
    if predecessor is None:
        stored = cbor2.load(io.BytesIO(bytes(peek(holder, tail_at, x - tail_at))))
        if not isinstance(stored, bytes) or len(stored) != 32:
            raise RangeStop("identifier")
        predecessor = stored
    return predecessor


_TYPE_INDEX = 15
_TYPE_STRUCTURAL_INDEX = 21
_PARITY_TYPE = 16
_TYPE_CHUNK = 8
_TYPE_BLOB = 9
_TYPE_PACK = 13
_TYPE_EXTERNAL = 12
_TYPE_SUPPRESS = 7
_TYPE_COMMIT = 14
_TYPE_TERMS = 1
# The frame types of registry version 2 that a reader of version 1 does not hold (P8-5).
_KEYS_AND_SEALED = (17, 18)
# The span of a parity frame (P5, "The stream and the spans").
_SPAN = 4194304


@dataclass(frozen=True, slots=True)
class _IndexFields:
    """The positions of a closing index payload that a sparse read reads (P5 4.1, 4.1a).

    `length` is the number of fields of the payload's record. A structural index has
    no `statistics` and no `content_digest`, so a sparse read takes neither from it.
    """

    length: int
    type_runs: int
    directory: int
    members: int


_INDEX_FIELDS = _IndexFields(length=6, type_runs=0, directory=1, members=5)
_STRUCTURAL_FIELDS = _IndexFields(length=4, type_runs=0, directory=1, members=3)


def _index_fields(frame_type: int) -> _IndexFields:
    """Return the field positions of the payload of the closing index `frame_type`."""
    return _STRUCTURAL_FIELDS if frame_type == _TYPE_STRUCTURAL_INDEX else _INDEX_FIELDS


@dataclass(frozen=True, slots=True)
class Query:
    """The query of a read by range (P7 3.9, THE QUERY).

    `target` is `("graph", text_or_None)` for the rows of one graph, the default graph
    for `None`, or `("unit", digest)` for one unit.
    """

    segment_end: int
    target: tuple[str, Any]
    suppression: bool


@dataclass(slots=True)
class Scope:
    """The scope of an answer that passed step HEADER (P7 3.9, THE ANSWER)."""

    header_offset: int
    index_offset: int
    frame_count: int | None = None


@dataclass(slots=True)
class Answer:
    """The answer of a read by range: `reason` is `None` when it is answered."""

    scope: Scope | None = None
    reason: str | None = None
    items: list[list[Any]] = field(default_factory=list)


@dataclass(slots=True)
class _Head:
    """The head of a covered frame read by READING A FRAME (steps 1 and 2)."""

    starts: list[int]
    x: int
    end: int
    size: int
    payload_at: int
    before: bytes


@dataclass(slots=True)
class _Range:
    """One range of a `graph_directory` entry that is still to be fetched (P5)."""

    kind: int
    first: int
    row: int
    remaining: int


class _UnreadValues(Mapping):
    """The values of a read by range: no octet of a reference is read (P7 3.9,
    DICTIONARY).

    Every reference is present with no octets, so a term named by one is `by_reference`
    unless another item makes it unreadable (P3, "`literal_ref`").
    """

    def __contains__(self, key: object) -> bool:
        return True

    def __getitem__(self, key: object) -> None:
        return None

    def __iter__(self) -> Iterator[object]:
        return iter(())

    def __len__(self) -> int:
        return 0


_UNREAD_VALUES = _UnreadValues()


def _term_ids(leaf: object) -> Iterator[int]:
    """Yield the term IDs of a leaf of a record, at any depth (P3, "The hiding
    rule")."""
    if isinstance(leaf, bool):
        return
    if isinstance(leaf, int):
        yield leaf
    elif isinstance(leaf, tuple | list):
        for part in leaf:
            yield from _term_ids(part)
    elif is_dataclass(leaf) and not isinstance(leaf, type):
        for part in fields(leaf):
            yield from _term_ids(getattr(leaf, part.name))


def _payload_decoded(frame: Frame, holder: Holder) -> bytes:
    """Return the decoded payload of a frame whose envelope has passed (P7 3.9,
    CHARGES).

    A plain payload is its stored bytes. A `stored_compressed` payload is charged its
    `decoded_length` before it is decoded as one zstd frame of that length; any other
    storage, or a payload that does not decode, is `payload`.
    """
    if frame.storage is None:
        return bytes(frame.stored_payload)
    if (
        not isinstance(frame.storage, CompressedStorage)
        or frame.storage.codec != ZSTD_CODEC
    ):
        raise RangeStop("payload")
    length = frame.decoded_length
    if length == 0 or frame.check_storage() is not True:
        raise RangeStop("payload")
    holder.charge(length)
    payload = bytes(frame.stored_payload)
    header = zstd_header(length)
    if payload[: len(header)] != header:
        raise RangeStop("payload")
    try:
        decoded = zstandard.ZstdDecompressor().decompress(
            payload,
            max_output_size=length,
            read_across_frames=False,
            allow_extra_data=False,
        )
    except (zstandard.ZstdError, OverflowError, MemoryError) as error:
        raise RangeStop("payload") from error
    if len(decoded) != length:
        raise RangeStop("payload")
    return decoded


def _pool_id(dictionary: TermDictionary, term_id: int) -> int:
    """Return the pool ID of a term of the segment that a row names."""
    resolved = dictionary.resolved_id(term_id)
    if resolved is None:
        raise RangeStop("payload")
    return resolved


def _judged(graph_frame: GraphFrame) -> GraphFrame:
    """Return `graph_frame` when it passed its payload checks; a failure stops the
    read."""
    if graph_frame.error is None:
        return graph_frame
    if isinstance(graph_frame.error, FormedCapacityError):
        raise RangeStop("capacity") from graph_frame.error
    raise RangeStop("payload") from graph_frame.error


def _in_graph(row: Row, dictionary: TermDictionary, target_id: int | None) -> bool:
    """Return whether `row` is a row of the target graph (P3, "Columns and their fixed
    codings")."""
    graph = row.graph
    if graph is None:
        return target_id is None
    return target_id is not None and dictionary.resolved_id(graph) == target_id


def _decode_frame(data: bytes, registry_version: int, reason: str) -> Frame:
    """Decode the envelope of the item `data`; a failure has `reason` (P7 3.9)."""
    try:
        return decode_frame(data, 0, registry_version=registry_version)
    except WireError as error:
        raise RangeStop(reason) from error


class _Reader:
    """The state of one read by range: its holder, its registry and what it has read."""

    def __init__(
        self,
        data: bytes,
        capacity: ContentCapacity,
        query: Query,
        registry: int,
        read_failure: tuple[int, int] | None = None,
    ):
        self.holder = Holder(data, capacity.decoded_bytes_per_read, read_failure)
        self.capacity = capacity
        self.query = query
        self.registry = registry
        self.read_items: set[int] = set()
        # The predecessor value that each item leaves for the item after it (P1, "The
        # predecessor").
        self.values: dict[int, bytes] = {}
        self.scope: Scope | None = None

    def run(self) -> Answer:
        """Run the steps of THE PROCEDURE; a failing check gives `unknown` with its
        reason."""
        try:
            return self._steps()
        except RangeStop as stop:
            return Answer(scope=self.scope, reason=stop.reason)

    def _steps(self) -> Answer:
        h = self.holder
        seg_end = self.query.segment_end
        # LOCATE.
        q = locate(h, seg_end)
        limit = seg_end - _LOCATOR_SIZE
        # INDEX: the index whole, then the walk of the items after it.
        _, _, frame_end = read_frame(h, q, limit)
        index_frame = _decode_frame(
            peek(h, q, frame_end - q), self.registry, "index_item"
        )
        if not self._is_closing_index(index_frame.frame_type):
            raise RangeStop("index_item")
        fields = _index_fields(index_frame.frame_type)
        starts = walk_after_index(h, frame_end, limit)
        if not starts:
            raise RangeStop("index_item")
        # OFFSETS.
        offsets_at = starts[-1]
        lengths = self._offsets_lengths(offsets_at, limit)
        if len(lengths) + 1 > self.capacity.items_per_read:
            raise RangeStop("capacity")
        layout = layout_of(lengths, offsets_at)
        if q not in layout.starts:
            raise RangeStop("offsets")
        i_q = layout.starts.index(q)
        if lengths[i_q] != frame_end - q:
            raise RangeStop("offsets")
        if layout.starts[i_q + 1 :] != starts[:-1]:
            raise RangeStop("offsets")
        # HEADER.
        self.values[0] = self._check_header(read_header(h, layout.h, lengths[0]))
        if (
            index_frame.frame_type == _TYPE_STRUCTURAL_INDEX
            and self.segment_registry < 3
        ):
            # The segment's values are judged against its header's version (P1 2.7);
            # a structural index is a closing index only from version 3.
            raise RangeStop("index_item")
        self.read_items.add(0)
        self.scope = Scope(header_offset=layout.h, index_offset=q)
        # QUERY.
        if self.query.target[0] == "unit" and len(self.query.target[1]) != 32:
            raise RangeStop("query")
        # THE INDEX VERIFIED: the item before the index, the index's identifier, its
        # claims.
        if i_q == 0:
            raise RangeStop("placement")
        before = self._value_before(layout.starts, i_q)
        if index_frame.computed_identifier(before) != index_frame.identifier:
            raise RangeStop("identifier")
        payload = self._index_payload(index_frame)
        try:
            index = check_index_payload(
                payload,
                registry_version=self.segment_registry,
                structural=index_frame.frame_type == _TYPE_STRUCTURAL_INDEX,
            )
        except (WireError, UnknownContentCode) as error:
            # The index must pass local payload verification before its claims.
            raise RangeStop("payload") from error
        value = self._index_value(payload, fields)
        runs = index.type_runs
        frame_count = sum(count for _, count in runs)
        self.scope.frame_count = frame_count
        self._claims(value, fields)
        if any(kind in _KEYS_AND_SEALED for kind, _ in runs):
            raise RangeStop("sealed")
        # PLACE.
        items = self._place(layout.starts, lengths, i_q, frame_count)
        types = [kind for kind, count in runs for _ in range(count)]
        self.layout = layout
        self.lengths = lengths
        self.covered = list(zip(items, types, strict=True))
        if self.query.target[0] == "unit":
            return self._unit_answer(value, fields)
        return self._graph_answer(value, fields)

    def _is_closing_index(self, frame_type: int) -> bool:
        """Return whether a frame of `frame_type` is a closing index the read can use
        (P5 4.1, 4.1a: `structural_index` is one from registry version 3)."""
        if frame_type == _TYPE_STRUCTURAL_INDEX:
            return self.registry >= 3
        return frame_type == _TYPE_INDEX

    def _unit_answer(self, value: list[Any], fields: _IndexFields) -> Answer:
        """Return the units of the digest asked for (P7 3.9, the target `unit`)."""
        target = self.query.target[1]
        frame_count = len(self.covered)
        # FRAMES OF THE TARGET: the pack entries that name the digest are claims to
        # check first.
        named = [entry for entry in value[fields.members] if entry[0] == target]
        for _, position, _ in named:
            if position >= frame_count or self.covered[position][1] != _TYPE_PACK:
                raise RangeStop("index_claims")
        # The head of every covered chunk and blob frame, in item order.
        target_units: list[int] = []
        for j, kind in self.covered:
            if kind in (_TYPE_CHUNK, _TYPE_BLOB):
                head = self._head(j, kind, content_only=True, with_before=False)
                content = _value(self.holder, head.starts[4], head.starts[5])
                if content[0] == target:
                    target_units.append(j)
        out: list[tuple[int, int | None, int]] = []
        for j in target_units:
            body, decoded = self._frame(j, self._kind_of(j))
            if rebuild_unit_digest(decoded) != target:
                raise RangeStop("payload")
            out.append((j, None, 0))
        for position in sorted({position for _, position, _ in named}):
            j = self.covered[position][0]
            body, decoded = self._frame(j, _TYPE_PACK)
            members = self._pack_members(body, decoded)
            entries = [member for _, pos, member in named if pos == position]
            for member_index in entries:
                if member_index >= len(members):
                    raise RangeStop("contradiction")
                member = members[member_index]
                if (
                    member.kind not in (MemberKind.CHUNK, MemberKind.BLOB)
                    or member.digest != target
                ):
                    raise RangeStop("contradiction")
                if rebuild_unit_digest(member.body) != target:
                    raise RangeStop("payload")
                out.append((j, member_index, 0))
            for index, member in enumerate(members):
                if (
                    member.kind in (MemberKind.CHUNK, MemberKind.BLOB)
                    and member.digest == target
                    and index not in entries
                ):
                    raise RangeStop("contradiction")
        items = [
            [j, member, index, False, None]
            for j, member, index in sorted(
                out, key=lambda t: (t[0], -1 if t[1] is None else t[1], t[2])
            )
        ]
        return Answer(scope=self.scope, reason=None, items=items)

    def _pack_members(self, body: bytes, decoded: bytes) -> tuple[PackMember, ...]:
        """Decode the members of a fetched pack frame (P4, "The pack")."""
        content = cbor2.loads(body)
        try:
            return decode_pack(decoded, member_count=content[0], unit_length=content[1])
        except WireError as error:
            raise RangeStop("payload") from error

    def _kind_of(self, j: int) -> int:
        """Return the frame type that the covered item `j` is judged to hold."""
        return next(kind for item, kind in self.covered if item == j)

    def _graph_answer(self, value: list[Any], fields: _IndexFields) -> Answer:
        """Run DICTIONARY, FRAMES OF THE TARGET and FETCH for the target `graph` (P7
        3.9)."""
        pool = TermPool()
        content = GraphContent(
            FormedBudget(self.capacity.formed_bytes_per_read),
            registry_version=self.registry,
        )
        # DICTIONARY: every covered `terms` frame, in item order, judged over the ids
        # before it.
        terms: list[tuple[int, GraphFrame]] = []
        for j, kind in self.covered:
            if kind == _TYPE_TERMS:
                body, decoded = self._frame(j, kind)
                terms.append((j, _judged(content.read(kind, body, decoded))))
        full = GraphFold(pool, 0, LineFold())
        for _, graph_frame in terms:
            full.add(graph_frame, values=_UNREAD_VALUES)
        target = self.query.target[1]
        target_id = None if target is None else pool.lookup(Iri(str(target)))
        # FRAMES OF THE TARGET: the ranges of the entries kept (P5, "The index frame").
        kept: list[_Range] = []
        for name, ranges in value[fields.directory]:
            if name == [1]:
                keeps = target is None
            else:
                resolved = full.dictionary.resolved_id(name[1])
                keeps = target_id is not None and resolved == target_id
            if keeps:
                kept.extend(
                    _Range(kind, first, row, count)
                    for kind, first, row, count in ranges
                )
        for entry in kept:
            if (
                entry.first >= len(self.covered)
                or self.covered[entry.first][1] != entry.kind
            ):
                raise RangeStop("index_claims")
        pending = sorted(kept, key=lambda r: (r.first, r.row))
        return self._fetch_graph(
            terms, content, pool, full.dictionary, target_id, pending
        )

    def _fetch_graph(
        self,
        terms: list[tuple[int, GraphFrame]],
        content: GraphContent,
        pool: TermPool,
        dictionary: TermDictionary,
        target_id: int | None,
        pending: list[_Range],
    ) -> Answer:
        """Fetch the frames of the kept ranges in item order and return their rows (P7
        3.9)."""
        waiting: list[_Range] = []
        found: list[tuple[int, int, Row, bool]] = []
        items: list[list[Any]] = []
        for ordinal, (j, kind) in enumerate(self.covered):
            starting = [r for r in pending if r.first == ordinal]
            pending = [r for r in pending if r.first != ordinal]
            relevant = sorted(
                [r for r in waiting if r.kind == kind] + starting,
                key=lambda r: (r.first, r.row),
            )
            if not relevant:
                continue
            body, decoded = self._frame(j, kind)
            graph_frame = _judged(content.read(kind, body, decoded))
            # The ids defined at this frame are those that the terms frames before it
            # reserve.
            fold = GraphFold(pool, 0, LineFold())
            for tj, tgf in terms:
                if tj < j:
                    fold.add(tgf, values=_UNREAD_VALUES)
            result = fold.add(graph_frame)
            if not isinstance(result, RowResolution) or not isinstance(
                graph_frame.contribution, DecodedRows
            ):
                raise RangeStop("payload")
            outcomes = result.outcomes
            rows = graph_frame.contribution.rows
            assigned: set[int] = set()
            for r in relevant:
                if r.row >= len(rows):
                    raise RangeStop("contradiction")
                take = min(len(rows) - r.row, r.remaining)
                claimed = set(range(r.row, r.row + take))
                if claimed & assigned:
                    raise RangeStop("contradiction")
                assigned |= claimed
                r.remaining -= take
                r.row = 0
                if r.remaining == 0:
                    waiting = [w for w in waiting if w is not r]
                elif r not in waiting:
                    waiting.append(r)
            own = {
                index
                for index, row in enumerate(rows)
                if _in_graph(row, dictionary, target_id)
            }
            if own != assigned:
                raise RangeStop("contradiction")
            for index in sorted(assigned):
                if outcomes[index] in ("folded", "by_reference"):
                    found.append(
                        (j, index, rows[index], outcomes[index] == "by_reference")
                    )
        if waiting or pending:
            raise RangeStop("contradiction")
        if self.query.suppression:
            items = self._suppressed(terms, pool, dictionary, found)
        else:
            items = [[j, None, index, by_ref, None] for j, index, _, by_ref in found]
        return Answer(scope=self.scope, reason=None, items=items)

    def _suppressed(
        self,
        terms: list[tuple[int, GraphFrame]],
        pool: TermPool,
        dictionary: TermDictionary,
        found: list[tuple[int, int, Row, bool]],
    ) -> list[list[Any]]:
        """Apply the covered suppress frames to the rows of the answer (P7 3.9,
        SUPPRESSION)."""
        frames: list[RecordFrame] = []
        for j, kind in self.covered:
            if kind != _TYPE_SUPPRESS:
                continue
            body, decoded = self._frame(j, kind)
            try:
                entries = decode_suppression(
                    body, decoded, registry_version=self.registry
                )
            except (WireError, UnknownContentCode) as error:
                raise RangeStop("payload") from error
            # The ids defined at this frame are those that the terms frames before it
            # reserve.
            prefix = GraphFold(pool, 0, LineFold())
            for tj, tgf in terms:
                if tj < j:
                    prefix.add(tgf, values=_UNREAD_VALUES)
            frames.append(
                RecordFrame(RecordLocation(0, j), entries, prefix.dictionary.next_id)
            )
        visible = [[j, None, index, by_ref, 1] for j, index, _, by_ref in found]
        if not frames:
            return visible
        scope = RecordScope(
            dictionaries={0: dictionary},
            holders={},
            blobs=set(),
            frames=set(),
            states=set(),
            commits=set(),
        )
        lines = [
            remap_row(row, lambda term: _pool_id(dictionary, term))
            for _, _, row, _ in found
        ]
        # An entry that names a term by reference is neither dropped nor held, and it
        # needs
        # a rebuild to be applied (P7 3.9, SUPPRESSION).
        for frame in frames:
            for entry in frame.entries:
                for leaf in _leaves(entry):
                    for term in _term_ids(leaf):
                        if dictionary.term_status(term) == "by_reference":
                            raise RangeStop("value")
        records = fold_records(frames, scope, pool, lines)
        if not records.suppression:
            return visible
        out: list[list[Any]] = []
        for (j, index, _, by_ref), line in zip(found, lines, strict=True):
            if by_ref:
                raise RangeStop("value")
            out.append(
                [j, None, index, by_ref, 2 if line in records.hidden_lines else 1]
            )
        return out

    def _head(
        self,
        j: int,
        kind: int,
        *,
        content_only: bool = False,
        with_before: bool = True,
    ) -> _Head:
        """Read the head of the covered frame at item `j` (READING A FRAME, step 2).

        With `with_before` the item before it is read first when that has not been read
        (step 1); a read of the head alone makes check 2 and nothing else (P7 3.9). The
        frame type is judged after element 1, before the rest of the head is read; the
        head of element 8 is read last, and the payload is not. With `content_only` the
        strings of the head are not read except those of its content record (element 4).
        """
        h = self.holder
        x = self.layout.starts[j]
        end = x + self.lengths[j]
        before = self._value_before(self.layout.starts, j) if with_before else b""
        major, count, cursor = h.head(x)
        if major != 4 or count != 11:
            raise RangeStop("placement")
        starts = [cursor]
        for _ in range(2):
            cursor = _walk(h, cursor, end, strings=True)
            starts.append(cursor)
        if self._value_at(starts, 0) != 2:
            raise RangeStop("placement")
        frame_type = self._value_at(starts, 1)
        if type(frame_type) is not int:
            raise RangeStop("placement")
        last = last_indexed_frame_type(self.registry)
        if not 1 <= frame_type <= last:
            raise RangeStop("frame_type")
        if frame_type != kind:
            raise RangeStop("placement")
        for index in range(2, 8):
            strings = not content_only or index == 4
            cursor = _walk(h, cursor, end, strings=strings)
            starts.append(cursor)
        major, size, payload_at = h.head(starts[8])
        if major != 2 or payload_at + size > end:
            raise RangeStop("payload")
        self._envelope(starts, frame_type)
        return _Head(starts, x, end, size, payload_at, before)

    def _envelope(self, starts: list[int], frame_type: int) -> None:
        """Check the envelope rules that the head decides, before the payload (P1, P2).

        A compressed payload of length 0, a `commit` or `external` frame of a length
        above
        0, and a `chunk` of length 0 are `out_of_range` or `forbidden_combination`,
        which
        this read reports as `payload`.
        """
        decoded_length = self._value_at(starts, 5)
        storage = self._value_at(starts, 7)
        compressed = isinstance(storage, list) and bool(storage) and storage[0] == 2
        if (
            (compressed and decoded_length == 0)
            or (frame_type in (_TYPE_COMMIT, _TYPE_EXTERNAL) and decoded_length)
            or (frame_type == _TYPE_CHUNK and decoded_length == 0)
        ):
            raise RangeStop("payload")

    def _frame(self, j: int, kind: int) -> tuple[bytes, bytes]:
        """Read the covered frame at item `j` whole and verify it locally (P7 3.9).

        Return its content record and its decoded payload.
        """
        h = self.holder
        head = self._head(j, kind)
        if head.size > self.capacity.stored_bytes_per_frame:
            raise RangeStop("capacity")
        if self._value_at(head.starts, 5) > self.capacity.decoded_bytes_per_frame:
            raise RangeStop("capacity")
        if head.size:
            h.read(head.payload_at, head.size)
        stop = head.payload_at + head.size
        if stop < head.end:
            h.read(stop, head.end - stop)
        self.read_items.add(j)
        frame = _decode_frame(
            bytes(peek(h, head.x, head.end - head.x)), self.registry, "payload"
        )
        if frame.computed_identifier(head.before) != frame.identifier:
            raise RangeStop("identifier")
        decoded = _payload_decoded(frame, h)
        if not frame.check_decoded_payload(decoded):
            raise RangeStop("payload")
        self.values[j] = (
            cbor2.loads(bytes(frame.content))[3]
            if frame.frame_type == _PARITY_TYPE
            else frame.identifier
        )
        return bytes(frame.content), decoded

    def _value_at(self, starts: list[int], index: int) -> Any:
        """Return element `index` of an item whose element starts are `starts`."""
        return _value(self.holder, starts[index], starts[index + 1])

    def _check_header(self, data: bytes) -> bytes:
        """Check the opener at `h` as step HEADER states (P7 3.9, P1 "The header")."""
        try:
            opener: DecodedHeader | DecodedResync = decode_header(
                data, 0, reader_version=self.registry
            )
        except WireError:
            try:
                opener = decode_resync(data, 0, reader_version=self.registry)
            except WireError as error:
                raise RangeStop("header") from error
        if opener.next_offset != len(data):
            raise RangeStop("header")
        header = opener.header
        if header.registry_version > self.registry or opener.identifier is None:
            raise RangeStop("header")
        self.segment_registry = min(header.registry_version, self.registry)
        return opener.identifier

    def _index_value(self, payload: bytes, fields: _IndexFields) -> list[Any]:
        """Return the index payload as its record, read ahead of its claims check."""
        try:
            value = cbor2.loads(payload)
        except (ValueError, cbor2.CBORDecodeError) as error:
            raise RangeStop("index_claims") from error
        if not isinstance(value, list) or len(value) != fields.length:
            raise RangeStop("index_claims")
        return value

    def _claims(self, value: list[Any], fields: _IndexFields) -> None:
        """Check the structural claims of the index (P5, "The index frame"; THE INDEX
        VERIFIED)."""
        runs = value[fields.type_runs]
        for position, (kind, count) in enumerate(runs):
            if count < 1 or (position and runs[position - 1][0] == kind):
                raise RangeStop("index_claims")
        last_graph: tuple[int, Any] | None = None
        for name, ranges in value[fields.directory]:
            key = (0, 0) if name == [1] else (1, name[1])
            if last_graph is not None and key <= last_graph:
                raise RangeStop("index_claims")
            last_graph = key
            last_range = None
            for kind, first, row, count in ranges:
                if kind not in (2, 3, 4, 5) or count < 1:
                    raise RangeStop("index_claims")
                if last_range is not None and (first, row) <= last_range:
                    raise RangeStop("index_claims")
                last_range = (first, row)
        members = [tuple(member) for member in value[fields.members]]
        if len(set(members)) != len(members):
            raise RangeStop("index_claims")

    def _value_before(self, starts: list[int], j: int) -> bytes:
        """Return the predecessor value of item `j`, reading the item before it if
        needed."""
        if j - 1 in self.values:
            return self.values[j - 1]
        value = read_before(self.holder, starts[j - 1], starts[j])
        self.read_items.add(j - 1)
        self.values[j - 1] = value
        return value

    def _offsets_lengths(self, offsets_at: int, limit: int) -> list[int]:
        """Check the `offsets` item and return its lengths (P7 3.9, step OFFSETS)."""
        raw = peek(self.holder, offsets_at, limit - offsets_at)
        try:
            value = cbor2.loads(raw)
        except (ValueError, cbor2.CBORDecodeError) as error:
            raise RangeStop("index_item") from error
        if not (isinstance(value, list) and value and value[0] == 4):
            raise RangeStop("index_item")
        return offsets_lengths(self.holder, offsets_at, limit)

    def _index_payload(self, frame: Frame) -> bytes:
        """Return the decoded payload of the index (P7 3.9, check 4)."""
        return _payload_decoded(frame, self.holder)

    def _place(
        self,
        starts: list[int],
        lengths: list[int],
        i_q: int,
        frame_count: int,
    ) -> list[int]:
        """Return the item numbers of the covered frames in ordinary order (P7 3.9,
        PLACE)."""
        if i_q - 1 == frame_count:
            return list(range(1, i_q))
        s = lengths[0]
        e = _SPAN
        taken: list[int] = []
        for j in range(1, i_q):
            if s >= e:
                e += _SPAN
            else:
                taken.append(j)
                s += lengths[j]
        if len(taken) != frame_count:
            raise RangeStop("placement")
        return taken


def read_by_range(
    data: bytes,
    query: Query,
    capacity: ContentCapacity,
    *,
    registry_version: int = 1,
    read_failure: tuple[int, int] | None = None,
) -> tuple[Answer, Holder]:
    """Answer a read by range of `data`, returning the answer and its holder (P7
    3.9)."""
    reader = _Reader(data, capacity, query, registry_version, read_failure)
    return reader.run(), reader.holder


_OUTCOME = {"answered": 1, "unknown": 2}


def encode_answer(
    answer: Answer, query: Query, capacity: ContentCapacity, registry_version: int
) -> list[object]:
    """Return the record of an answer as P7 3.9 gives it (THE ANSWER)."""
    unknown = answer.reason is not None
    reason = [1] if answer.reason is None else [2, REASON[answer.reason]]
    scope: list[object] = [1]
    if answer.scope is not None:
        frame_count = (
            [1] if answer.scope.frame_count is None else [2, answer.scope.frame_count]
        )
        scope = [
            2,
            [answer.scope.header_offset, answer.scope.index_offset, frame_count],
        ]
    items = [
        [
            position,
            [1] if member is None else [2, member],
            index,
            by_reference,
            [1] if visibility is None else [2, visibility],
        ]
        for position, member, index, by_reference, visibility in answer.items
    ]
    target = query.target
    if target[0] == "graph":
        query_target: list[object] = [1, [1] if target[1] is None else [2, target[1]]]
    else:
        query_target = [2, target[1]]
    fields = [
        capacity.stored_bytes_per_frame,
        capacity.decoded_bytes_per_frame,
        capacity.labelling_units,
        capacity.cryptographic_units,
        capacity.labelled_lines,
        capacity.decoded_bytes_per_read,
        capacity.items_per_read,
        capacity.rebuilt_bytes_per_read,
        capacity.formed_bytes_per_read,
        capacity.labelled_bytes_per_read,
        int(capacity.access),
    ]
    return [
        registry_version,
        fields,
        [query.segment_end, query_target, query.suppression],
        _OUTCOME["unknown" if unknown else "answered"],
        reason,
        scope,
        [] if unknown else items,
    ]


def _same_offers[T](current: Iterable[T], admitted: tuple[T, ...]) -> bool:
    offered = iter(current)
    absent = object()
    return (
        all(next(offered, absent) == key for key in admitted)
        and next(offered, absent) is absent
    )


_SUMMARY_CAPACITY = ContentCapacity()


def select_summary(
    data: bytes,
    read: ContentRead | None,
    segment: int,
    position: int,
    kind: int,
    test: object,
    *,
    capacity: ContentCapacity = _SUMMARY_CAPACITY,
    registry_version: int = 3,
    trusted_keys: Iterable[bytes] = (),
    held_keys: Iterable[HeldKey] = (),
    sealing_input: SealingInput | None = None,
    credits: tuple[int, int] | None = None,
    first_and_second: bool = True,
    holds_reference_encoder: bool = False,
) -> list[object]:
    """Plan row selection using completed whole or forward evidence (P7 §3.9a).

    Supply the immutable bytes, current read inputs, segment ordinal and summary
    item position. A range test is [predicate IRI, low, high] with P3 typed values.
    A term test uses [1, text], [2, lexical, form, suffix], [0, ordinal, label]
    or [3, subject, predicate, object]. No sparse query or signature check runs.
    """
    full = [False, 0, 0, 0, [1], [1]]
    if (
        not isinstance(read, ContentRead)
        or not isinstance(data, bytes)
        or read._summary_binding is None
        or read.wire.reader_registry != registry_version
        or any(type(n) is not int or n < 0 for n in (segment, position, kind))
    ):
        return full
    binding = read._summary_binding
    if credits is None:
        credits = (capacity.labelling_units, capacity.cryptographic_units)
    if (
        data != binding.data
        or capacity != binding.capacity
        or credits != binding.credits
        or first_and_second != binding.first_and_second
        or holds_reference_encoder != binding.holds_reference_encoder
        or not _same_offers(trusted_keys, binding.offers[0])
        or not _same_offers(held_keys, binding.offers[1])
        or _sealing_binding(sealing_input) != binding.sealing
    ):
        return full
    for summary in read.summaries:
        if (summary.segment, summary.position) != (segment, position):
            continue
        negative = excludes(summary, kind, test)
        if negative is None:
            return full
        match = [summary.first, summary.count, kind, [2, summary.identifier]]
        if negative:
            for _, results in read.authentication[segment].signatures:
                for signature in results:
                    if (
                        signature.authenticated
                        and signature.coverage_first == 0
                        and signature.coverage_end > summary.ordinary
                    ):
                        return [True, *match, [2, signature.key_id]]
        return [False, *match, [1]]
    return full


def _string_index_target(
    target: object,
) -> tuple[int, int | None, tuple[int, bytes], int]:
    """Return a P7 §3.9b target tuple as `(position, member, name, length)`."""
    match target:
        case [
            int(position),
            [1] | [2, int()] as option,
            [int(algorithm), bytes(digest)],
            int(length),
        ] if position >= 0 and length >= 0 and (len(option) == 1 or option[1] >= 0):
            member = option[1] if len(option) == 2 else None
            return position, member, (algorithm, digest), length
    raise ValueError("invalid string index target tuple")


def select_string_index(
    data: bytes,
    read: ContentRead | None,
    segment: int,
    target: list[object],
    literal: bytes,
    probe_limit: int,
    *,
    capacity: ContentCapacity = _SUMMARY_CAPACITY,
    registry_version: int = 3,
    trusted_keys: Iterable[bytes] = (),
    held_keys: Iterable[HeldKey] = (),
    sealing_input: SealingInput | None = None,
    credits: tuple[int, int] | None = None,
    first_and_second: bool = True,
    holds_reference_encoder: bool = False,
) -> list[object]:
    """Probe one occurrence with retained whole or forward evidence (P7 §3.9b).

    Supply the immutable bytes, the current read inputs, the segment ordinal, the
    target `[target_position, member, [algorithm, digest], length]` with `member`
    as the P2 option `[1]` or `[2, index]`, the literal and the probe limit. The
    sealing input stands for the authorized audience. Return
    `[decision, target, index_id, signer]` with `decision` one of `exclude`,
    `possible` and `unknown` and both identifiers as P2 options. No target body
    is read, no signature is checked and no key outside the evidence is used.
    Raise `ValueError` for a target that is not a well-formed tuple.
    """
    position, member, name, length = _string_index_target(target)
    absent: list[object] = [1]
    unknown: list[object] = ["unknown", target, absent, absent]
    if (
        not isinstance(read, ContentRead)
        or not isinstance(data, bytes)
        or not isinstance(literal, bytes)
        or read._summary_binding is None
        or read.wire.reader_registry != registry_version
        or type(segment) is not int
        or segment < 0
    ):
        return unknown
    binding = read._summary_binding
    if credits is None:
        credits = (capacity.labelling_units, capacity.cryptographic_units)
    if (
        data != binding.data
        or capacity != binding.capacity
        or credits != binding.credits
        or first_and_second != binding.first_and_second
        or holds_reference_encoder != binding.holds_reference_encoder
        or not _same_offers(trusted_keys, binding.offers[0])
        or not _same_offers(held_keys, binding.offers[1])
        or _sealing_binding(sealing_input) != binding.sealing
    ):
        return unknown
    for index in read.string_indexes:
        if (
            index.segment != segment
            or index.content.target_position != position
            or index.content.member != member
        ):
            continue
        if (index.content.name, index.content.length) != (name, length):
            return unknown
        signer = next(
            (
                signature.key_id
                for _, results in read.authentication[segment].signatures
                for signature in results
                if signature.authenticated
                and signature.coverage_first == 0
                and signature.coverage_end > index.ordinary
            ),
            None,
        )
        decision, reported = probe_string_index(
            index,
            literal,
            probe_limit,
            literal_limit=capacity.decoded_bytes_per_frame,
            signer=signer,
        )
        return [
            decision,
            target,
            [2, index.identifier] if reported else absent,
            [2, signer] if decision == "exclude" and signer is not None else absent,
        ]
    return unknown
