# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Validate the grammar of a decoded GTS v2 index (P5 §§4.1, 4.3)."""

from collections.abc import Mapping, Sequence, Set
from dataclasses import dataclass
from typing import Literal

import cbor2

from ._content import ContentError, UnknownContentCode, content_code
from ._decode import _Decoder
from .frame import (
    _LAST_FRAME_TYPE,
    _REGISTRY_2_LAST_FRAME_TYPE,
    Frame,
)
from .index_claims import IndexStatistics, _IndexClaims
from .pack import PackMember
from .range import RangeAccumulator
from .reader import WireFrame
from .rows import _PAYLOAD_SIZES, Row, _graph


@dataclass(frozen=True, slots=True)
class IndexPayload:
    type_runs: tuple[tuple[int, int], ...]
    graph_directory: memoryview
    graph_directory_size: tuple[int, int]
    statistics: memoryview
    range_root: bytes
    content_digest: bytes | None
    pack_members: memoryview
    pack_member_count: int
    structural: bool = False


# Frame types that registry versions 2 and 3 add (P8 3.1, P2 9b).
_LAST_INDEXED_FRAME_TYPE = 26  # P2 §9b, source_index
_FRAME_TYPE_INTRODUCED = {
    17: 2,
    18: 2,
    **dict.fromkeys(range(19, _LAST_INDEXED_FRAME_TYPE + 1), 3),
}


def last_indexed_frame_type(registry_version: int) -> int:
    """Return the highest assigned frame type in a P5 index or sparse frame head."""
    if registry_version >= 3:
        return _LAST_INDEXED_FRAME_TYPE
    return _REGISTRY_2_LAST_FRAME_TYPE if registry_version == 2 else _LAST_FRAME_TYPE


def check_index_payload(
    payload: bytes | memoryview,
    *,
    registry_version: int = 1,
    newer: bool = False,
    after_stop: bool = False,
    structural: bool = False,
) -> IndexPayload:
    """Check the index payload grammar and retain its prefix and digest claims.

    A structural index (P5 4.1a) states no statistics and no content digest, so its
    payload has four fields and a payload that carries either is malformed.
    `registry_version` is the version the segment is read at. In a segment of a `newer`
    version than the reader's, a code above it is unknown (P2-62).
    """
    # Every code above version 1 is unknown to `content_code` (P1 2.7).
    judged_at = max(registry_version, 2) if newer else registry_version
    view = memoryview(payload)
    reader = _Decoder(view, 0, ContentError)

    def frame_type() -> int:
        if after_stop:
            return reader.uint(minimum=1, reason="unregistered_value")
        # Registry version 2 adds the types `keys` and `sealed` (P8-5, P2-57). A code
        # above the last type of the version is judged by P1 2.7.
        last = last_indexed_frame_type(registry_version)
        return content_code(reader, last, judged_at, _FRAME_TYPE_INTRODUCED)

    reader.record(4 if structural else 6)
    runs = []
    for _ in range(reader.array()):
        reader.record(2)
        runs.append((frame_type(), reader.uint()))

    directory_at = reader.offset
    graph_count = reader.array()
    range_count = 0
    for _ in range(graph_count):
        reader.record(2)
        graph_at = reader.offset
        try:
            _graph(reader, judged_at)
        except UnknownContentCode:
            if not after_stop:
                raise
            reader.offset = graph_at
            fields = reader.array()
            reader.uint()
            for _ in range(fields - 1):
                reader.closed_item()
        graph_ranges = reader.array()
        range_count += graph_ranges
        for _ in range(graph_ranges):
            reader.record(4)
            frame_type()
            reader.uint()
            reader.uint()
            reader.uint()

    directory = view[directory_at : reader.offset]
    statistics = view[reader.offset : reader.offset]
    digest = None
    if not structural:
        statistics_at = reader.offset
        reader.record(4)
        reader.uint()
        reader.uint()
        reader.uint()
        for _ in range(reader.array()):
            reader.record(2)
            reader.uint()
            reader.uint()
        statistics = view[statistics_at : reader.offset]
    root = bytes(reader.bytes(32))
    if not structural:
        digest = reader.option(lambda: bytes(reader.bytes(32)))
    members_at = reader.offset
    member_count = reader.array()
    for _ in range(member_count):
        reader.record(3)
        reader.bytes(32)
        reader.uint()
        reader.uint()
    if reader.offset != len(payload):
        raise ContentError("wrong_length", reader.offset)
    return IndexPayload(
        tuple(runs),
        directory,
        (graph_count, range_count),
        statistics,
        root,
        digest,
        view[members_at:],
        member_count,
        structural,
    )


type IndexReason = Literal[
    "index_head", "index_root", "index_directory", "index_members", "index_digest"
]


@dataclass(frozen=True, slots=True)
class ClosingIndex:
    position: int
    claim: IndexPayload
    directory_failed: bool

    def disagrees(
        self,
        statistics: IndexStatistics,
        predicates: tuple[tuple[int, int], ...],
        digest: bytes | None,
    ) -> tuple[IndexReason, ...]:
        reasons: list[IndexReason] = []
        if not self.directory_failed and self.claim.statistics != cbor2.dumps(
            statistics.record(predicates)
        ):
            reasons.append("index_directory")
        if self.claim.content_digest != digest:
            reasons.append("index_digest")
        return tuple(reasons)


def check_prefix_claims(
    opener: bytes,
    frames: Sequence[WireFrame],
    indexes: Mapping[int, IndexPayload],
    rows: Mapping[int, tuple[Row, ...]],
    packs: Mapping[int, tuple[PackMember, ...]],
    opaque: Set[int],
    *,
    forward: bool = False,
) -> tuple[list[tuple[int, IndexReason]], ClosingIndex | None]:
    """Check structural claims wherever an index stands and locate its own fold.

    A `forward` read compares `frame_count`, `head` and `range_root` alone and has no
    closing index to judge (P7 3.7, R19).
    """
    findings: list[tuple[int, IndexReason]] = []
    if not indexes:
        return findings, None
    history = RangeAccumulator(opener)
    head = opener
    claims = _IndexClaims()
    last = next(
        (frame.position for frame in reversed(frames) if not frame.transparent), None
    )
    last_index = max(indexes)
    closing = None
    graph_available = packs_available = fold_available = True
    for frame in frames:
        position = frame.position
        if position in indexes:
            payload = indexes[position]
            envelope = frame.envelope
            assert isinstance(envelope, Frame)
            content = _Decoder(envelope.content, 0, ContentError)
            content.record(2)
            count, claimed_head = content.uint(), content.bytes(32)
            root = history.root()
            if count != root.count - 1 or claimed_head != head:
                findings.append((position, "index_head"))
            if payload.range_root != root.digest:
                findings.append((position, "index_root"))
            directory_failed = not forward and (
                claims.type_runs != list(payload.type_runs)
                or graph_available
                and (
                    payload.graph_directory_size != claims.graph_directory_size
                    or payload.graph_directory != cbor2.dumps(claims.graph_directory())
                )
            )
            if directory_failed:
                findings.append((position, "index_directory"))
            if (
                not forward
                and packs_available
                and (
                    payload.pack_member_count != claims.pack_member_count
                    or payload.pack_members != cbor2.dumps(claims.pack_members())
                )
            ):
                findings.append((position, "index_members"))
            if (
                not forward
                and position == last
                and fold_available
                and not payload.structural
            ):
                closing = ClosingIndex(position, payload, directory_failed)
            if position == last_index:
                break
        if not frame.transparent and position in opaque:
            fold_available = False
        if (identifier := frame.link.effective_identifier) is not None:
            head = identifier
            history.append(identifier)
            if forward:
                continue
            kind = frame.frame_type
            if kind in _PAYLOAD_SIZES and position not in rows:
                graph_available = False
            if kind == 13 and position not in packs:
                packs_available = False
            claims.observe(kind, rows.get(position, ()), packs.get(position, ()))
    return findings, closing
