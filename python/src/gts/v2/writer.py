# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Write a header-led GTS v2 segment with its links and closing items."""

from ._zstd import reference_compressor
from .frame import _COMMIT, _PARITY, _STATE_PAGE, _check_depth, _encode_frame
from .framing import NESTING_LIMIT, ItemFramingError, item_end
from .header import _WRITER_REGISTRY_VERSION, Header, decode_header, encode_header
from .index_claims import IndexStatistics, _IndexClaims
from .items import encode_locator, encode_offsets
from .parity_write import _place_parity
from .range import RangeAccumulator
from .resync import RESYNC_MAX

_INDEX = 15
_STRUCTURAL_INDEX = 21
_ZERO_BYTE = b"\x00"


def filler(data: bytes, start: int) -> bytes | None:
    """Return the filler that completes the incomplete item of `data` at `start`.

    The filler is the shortest run of the byte `00` whose addition makes the walk of
    the item (P1 section 6) end exactly at the end of the run, with no malformation
    (P1-108). The walk is deterministic, so the first completion point is the run's
    length. A complete item returns `b""`. The function returns None when the walk
    meets malformation, when it meets an item deeper than the nesting limit, which no
    writer writes (P1-120), when no run of at most `RESYNC_MAX` bytes completes the
    item (the tears that no filler completes, P1 section 6), and when `start` is 0:
    the first item of a file takes no filler.
    """
    if start == 0:
        return None
    try:
        item_end(data, start, NESTING_LIMIT)
    except ItemFramingError as error:
        if error.reason != "torn_tail":
            return None
    else:
        return b""
    padded = bytes(data) + _ZERO_BYTE * RESYNC_MAX
    try:
        end = item_end(padded, start, NESTING_LIMIT)
    except ItemFramingError:
        return None
    return padded[len(data) : end]


class SegmentWriter:
    """Assemble a new segment of unsigned v2 frames.

    The writer derives wire links, commit counts and roots, and byte offsets.
    The caller supplies the records and payloads defined by each frame type.
    Enable compression to apply the P7 size threshold with the runtime's encoder.
    The byte-for-byte reference form requires the encoder defined in P7.
    """

    def __init__(
        self,
        header: Header | None = None,
        *,
        collect_index: bool = False,
        compress: bool = False,
    ) -> None:
        header = Header() if header is None else header
        self._registry_version = _WRITER_REGISTRY_VERSION
        encoded = encode_header(header)
        identifier = decode_header(encoded).identifier
        if identifier is None:
            raise ValueError("segment writer requires a supported hash algorithm")
        self._items = [encoded]
        self._opener = identifier
        self._head = identifier
        self._range = RangeAccumulator(identifier)
        self._last_index: int | None = None
        self._index_claims = _IndexClaims() if collect_index else None
        self._compressor = reference_compressor() if compress else None

    @property
    def head(self) -> bytes:
        """The segment head after the frames written so far."""
        return self._head

    def _append(self, frame_type: int, content: list[object], payload: bytes) -> bytes:
        encoded, identifier = _encode_frame(
            self._head,
            frame_type,
            content,
            payload,
            compressor=self._compressor,
            registry_version=self._registry_version,
        )
        if frame_type not in (_PARITY, _STATE_PAGE):
            if self._index_claims is not None:
                self._index_claims.add(frame_type, content, payload)
            self._range.append(identifier)
            self._head = identifier
        if frame_type in (_INDEX, _STRUCTURAL_INDEX):
            self._last_index = len(self._items)
        self._items.append(encoded)
        return identifier

    def append(self, frame_type: int, content: list[object], payload: bytes) -> bytes:
        """Append an envelope using this segment's predecessor and return its ID."""
        if frame_type == _COMMIT:
            raise ValueError("use commit to append a commit frame")
        _check_depth(frame_type, content, payload)
        return self._append(frame_type, content, payload)

    def commit(self) -> bytes:
        """Append a commit over the opener and all preceding ordinary frames."""
        root = self._range.root()
        return self._append(_COMMIT, [root.count - 1, root.digest], b"")

    def append_index(
        self, statistics: IndexStatistics, *, content_digest: bytes | None
    ) -> bytes:
        """Append a P5 index for this prefix with statistics from its folded content."""
        if self._index_claims is None:
            raise ValueError("set collect_index when constructing the segment writer")
        root = self._range.root()
        payload = self._index_claims.payload(statistics, root.digest, content_digest)
        return self._append(_INDEX, [root.count - 1, self._head], payload)

    def append_structural_index(self) -> bytes:
        """Append a registry version 3 structural index for this prefix (P5 4.1a)."""
        if self._registry_version != 3:
            raise ValueError("a structural index needs a registry version 3 header")
        if self._index_claims is None:
            raise ValueError("set collect_index when constructing the segment writer")
        root = self._range.root()
        payload = self._index_claims.structural_payload(root.digest)
        return self._append(_STRUCTURAL_INDEX, [root.count - 1, self._head], payload)

    def to_bytes(
        self, *, offsets: bool = False, locator: bool = False, parity: bool = False
    ) -> bytes:
        """Materialize a segment snapshot with optional parity and closing items.

        Enable parity when writing a new segment or rewriting a whole segment.
        For a persisted append, preserve the existing parity frames.
        """
        if locator and self._last_index is None:
            raise ValueError("a locator requires an index frame")
        items, index = (
            _place_parity(
                self._items, self._opener, self._last_index, self._registry_version
            )
            if parity
            else (self._items, self._last_index)
        )
        closing = []
        if offsets:
            closing.append(encode_offsets([len(item) for item in items]))
        if locator:
            assert index is not None
            distance = sum(map(len, items[index:])) + sum(map(len, closing))
            closing.append(encode_locator(distance))
        return b"".join([*items, *closing])
