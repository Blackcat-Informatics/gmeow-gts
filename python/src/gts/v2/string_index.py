# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""P5 §4.6 unit substring indexes and the P7 §3.9b probe over their filters."""

from dataclasses import dataclass
from typing import Literal

from ._content import UINT_MAX, ContentError, content_code
from ._decode import _Decoder
from .blobs import BlobContent
from .pack import MemberKind, PackMember
from .rebuild import unit_digest

type Verdict = Literal["verified", "unverified", "contradicted"]
type Decision = Literal["exclude", "possible", "unknown"]

_MASK = (1 << 64) - 1
_BLAKE3_256 = 1
_BINARY_FUSE16_W11 = 1
_EXCLUSION_ATTESTED = 2
_MIN_SEGMENT = 4
_MAX_SEGMENT = 262144
_WINDOW = 16
_WINDOW_GRAMS = 11
_BLOB_FRAMES = (8, 9)
_PACK_FRAME = 13
_LAST_KNOWN = 26


def _mix(x: int, a: int, b: int, c: int, m: int, n: int) -> int:
    x = ((x ^ (x >> a)) * m) & _MASK
    x = ((x ^ (x >> b)) * n) & _MASK
    return x ^ (x >> c)


def _rank(key: int) -> int:
    return _mix(key, 30, 27, 31, 0xBF58476D1CE4E5B9, 0x94D049BB133111EB)


def _gram(data: bytes | memoryview, start: int, size: int) -> int:
    return (size << 48) | int.from_bytes(data[start : start + size], "big")


def unit_keys(data: bytes | memoryview) -> list[int]:
    """Return the distinct P5-23e keys of `data` in ascending order.

    The keys are the overlapping three-byte grams and, for each complete
    16-byte window, the least of its eleven six-byte grams by `(rank, key)`.
    """
    keys = {_gram(data, i, 3) for i in range(len(data) - 2)}
    if len(data) >= _WINDOW:
        ranked = [
            (_rank(key), key)
            for key in (_gram(data, i, 6) for i in range(len(data) - 5))
        ]
        keys.update(
            min(ranked[i : i + _WINDOW_GRAMS])[1]
            for i in range(len(data) - _WINDOW + 1)
        )
    return sorted(keys)


def probe_count(length: int) -> int:
    """Return the number of filter tests that a literal of `length` bytes needs."""
    return max(0, length - 2) + max(0, length - 15)


@dataclass(frozen=True, slots=True)
class UnitFilter:
    """A `binary_fuse16_w11` filter over the keys of one unit."""

    seed: int
    segment_length: int
    segment_count: int
    fingerprints: memoryview

    def contains(self, key: int) -> bool:
        """Test one key with the P5-23d lookup."""
        length = self.segment_length
        h = _mix(
            (key + self.seed) & _MASK,
            33,
            33,
            33,
            0xFF51AFD7ED558CCD,
            0xC4CEB9FE1A85EC53,
        )
        i = (h * self.segment_count * length) >> 64
        j = (i + length) ^ ((h >> 18) & (length - 1))
        k = (i + 2 * length) ^ (h & (length - 1))
        slots = self.fingerprints
        return (
            int.from_bytes(slots[2 * i : 2 * i + 2], "little")
            ^ int.from_bytes(slots[2 * j : 2 * j + 2], "little")
            ^ int.from_bytes(slots[2 * k : 2 * k + 2], "little")
        ) == ((h ^ (h >> 32)) & 0xFFFF)


def check_string_index_payload(payload: bytes | memoryview) -> UnitFilter:
    """Check the P5-23d grammar of a decoded `string_index` payload.

    Raise `ContentError` with `out_of_range` or `wrong_length`. No count is
    trusted for an allocation: the fingerprints are a view of the payload.
    """
    reader = _Decoder(payload, 0, ContentError)
    reader.record(4)
    seed = reader.uint()
    start = reader.offset
    length = reader.uint()
    if not _MIN_SEGMENT <= length <= _MAX_SEGMENT or length & (length - 1):
        raise ContentError("out_of_range", start)
    start = reader.offset
    count = reader.uint(minimum=1)
    if count > ((1 << 32) - 1) // length - 2:
        raise ContentError("out_of_range", start)
    start = reader.offset
    fingerprints = reader.bytes()
    if len(fingerprints) != 2 * (count + 2) * length:
        raise ContentError("wrong_length", start)
    if reader.offset != len(payload):
        raise ContentError("wrong_length", reader.offset)
    return UnitFilter(seed, length, count, fingerprints)


@dataclass(frozen=True, slots=True)
class StringIndexContent:
    target_position: int
    member: int | None
    name: tuple[int, bytes]
    length: int
    scheme: int
    law: int

    @property
    def order(self) -> tuple[int, int]:
        """The P5-23d order of the binding: absent members precede present ones."""
        return self.target_position, -1 if self.member is None else self.member


def check_string_index_content(content: bytes | memoryview) -> StringIndexContent:
    """Check the P1 §3.2 content values of a `string_index` in field order."""
    reader = _Decoder(content, 0, ContentError)
    reader.record(6)
    position = reader.uint()
    start = reader.offset
    size = reader.array()
    if not size:
        raise ContentError("wrong_length", start)
    # A later version may add an option tag (P2-62), so the tag is judged as a code.
    tag = content_code(reader, 2, 3)
    if size != tag:
        raise ContentError("wrong_length", start)
    member = reader.uint() if tag == 2 else None
    reader.record(2)
    algorithm = content_code(reader, _BLAKE3_256, 3)
    digest = bytes(reader.bytes(32))
    length = reader.uint()
    scheme = content_code(reader, _BINARY_FUSE16_W11, 3)
    law = content_code(reader, 2, 3)
    return StringIndexContent(
        position, member, (algorithm, digest), length, scheme, law
    )


@dataclass(frozen=True, slots=True)
class StringIndex:
    """One admitted index with the verdict of its P5-23f comparison."""

    segment: int
    position: int
    ordinary: int
    identifier: bytes
    content: StringIndexContent
    filter: UnitFilter
    status: Verdict


@dataclass(frozen=True, slots=True)
class _Occurrence:
    # None for a type outside the registry, and for any frame after a lost item.
    frame_type: int | None
    unit: BlobContent | None


class StringIndexStore:
    """Admit the string indexes of one segment and compare them as they arrive.

    Every ordinary occurrence is retained by reference as it arrives, so a
    comparison needs no second read of the target.
    """

    def __init__(self, segment: int) -> None:
        self.segment = segment
        self.ordinary = 0
        self.last: tuple[int, int] | None = None
        self.occurrences: list[_Occurrence] = []
        self.indexes: list[StringIndex] = []

    def observe(
        self, frame_type: int | None, unit: BlobContent | None, doubt: bool
    ) -> None:
        """Advance one ordinary position, retaining a decoded blob, chunk or pack.

        A frame is in `doubt` when a lost item stands before it.
        """
        known = frame_type is not None and 0 < frame_type <= _LAST_KNOWN and not doubt
        self.occurrences.append(_Occurrence(frame_type if known else None, unit))
        self.ordinary += 1

    def admit(
        self,
        position: int,
        identifier: bytes,
        content: bytes | memoryview,
        payload: bytes | memoryview,
        *,
        doubt: bool = False,
    ) -> StringIndex:
        """Check, order and compare one index; raise `ContentError` on a fault.

        `doubt` states that a lost item stands before the index.
        """
        binding = check_string_index_content(content)
        unit_filter = check_string_index_payload(payload)
        if self.last is not None and binding.order <= self.last:
            raise ContentError("unordered_or_repeated", 0)
        self.last = binding.order
        index = StringIndex(
            self.segment,
            position,
            self.ordinary,
            identifier,
            binding,
            unit_filter,
            self._compare(binding, unit_filter, doubt),
        )
        self.indexes.append(index)
        return index

    def _compare(
        self, binding: StringIndexContent, unit_filter: UnitFilter, doubt: bool
    ) -> Verdict:
        if binding.target_position >= self.ordinary:
            # A lost frame can have held the target.
            return "unverified" if doubt else "contradicted"
        occurrence = self.occurrences[binding.target_position]
        kind = occurrence.frame_type
        if kind is None:
            return "unverified"
        if kind in _BLOB_FRAMES:
            if binding.member is not None:
                return "contradicted"
        elif kind != _PACK_FRAME or binding.member is None:
            return "contradicted"
        unit = occurrence.unit
        if unit is None:
            return "unverified"
        if isinstance(unit, PackMember):
            member = unit
        elif isinstance(unit, tuple) and binding.member is not None:
            if binding.member >= len(unit):
                return "contradicted"
            member = unit[binding.member]
        else:
            return "unverified"
        if member.kind not in (MemberKind.CHUNK, MemberKind.BLOB):
            return "contradicted"
        body = member.body
        if unit_digest(body) != member.digest:
            return "unverified"
        if binding.name != (_BLAKE3_256, member.digest) or binding.length != len(body):
            return "contradicted"
        if all(unit_filter.contains(key) for key in unit_keys(body)):
            return "verified"
        return "contradicted"


def probe_string_index(
    index: StringIndex,
    literal: bytes,
    probe_limit: int,
    *,
    literal_limit: int,
    signer: bytes | None,
) -> tuple[Decision, bool]:
    """Decide one literal against a verified index (P7 §3.9b rules 1 to 4).

    `signer` is the key identifier of the first qualifying signature, if any.
    Return the decision and whether the index identifier is reported.
    """
    count = len(literal)
    if (
        index.status != "verified"
        or count < 3
        or count > literal_limit
        or type(probe_limit) is not int
        or not 0 <= probe_limit <= UINT_MAX
        or probe_limit < probe_count(count)
    ):
        return "unknown", False
    if all(index.filter.contains(key) for key in unit_keys(literal)):
        return "possible", True
    if index.content.law == _EXCLUSION_ATTESTED and signer is not None:
        return "exclude", True
    return "unknown", True
