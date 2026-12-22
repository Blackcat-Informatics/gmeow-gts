# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""P12 deterministic records and fixed-width state images."""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import cbor2

from ._decode import WireError, _Decoder
from .rebuild import unit_digest

MAX = (1 << 64) - 1
# The list of a record that P12 section 1 limits to 4096 entries: the resource name and
# the member of the record that is the list, or None for the record itself.
FIELDS = ("fields", None)
PAGES = ("pages", 7)


class InvalidState(ValueError):
    """An invalid state field, record or image."""


class InvalidContinuation(InvalidState):
    """A definition that does not continue its admitted predecessor."""


class InvalidMigration(InvalidState):
    """A migration record that does not bind the admitted predecessor pins."""


class StateOverflow(InvalidState):
    """Layout arithmetic that leaves the unsigned 64-bit range (P12 section 1)."""


class UnsupportedState(ValueError):
    """An operation outside the supported view."""


def require(condition: object) -> None:
    if not condition:
        raise InvalidState("invalid state record")


def _within(resource: str, count: int, ceiling: int) -> None:
    """Refuse a count above a ceiling of P12 section 1 as a capacity."""
    if count > ceiling:
        raise OverflowError(resource, count)


def number(value: Any, maximum: int = MAX) -> int:
    require(type(value) is int and 0 <= value <= maximum)
    return value


def octets(value: Any, size: int = 32) -> bytes:
    require(type(value) is bytes and len(value) == size)
    return value


def label(value: Any) -> str:
    require(type(value) is str and 0 < len(value.encode()) <= 255)
    return value


def fields(value: Any, size: int) -> list[Any]:
    require(type(value) is list and len(value) == size)
    return value


def _check_count(raw: bytes, resource: str, member: int | None) -> None:
    """Judge the count of a limited list from its head, before any of its entries."""
    decoder = _Decoder(raw, 0, WireError)
    count = decoder.array()
    if member is not None:
        require(count > member)
        for _ in range(member):
            decoder.closed_item()
        count = decoder.array()
    _within(resource, count, 4096)


def record(raw: bytes, limited: tuple[str, int | None] | None = None) -> list[Any]:
    """Admit a complete P1 record without accepting CBOR tags or trailing data.

    `limited` is the list of the record that has a ceiling. Raise OverflowError when the
    record or that list exceeds its ceiling of P12 section 1.
    """
    require(raw)
    _within("record_bytes", len(raw), 1 << 20)
    try:
        if limited is not None:
            _check_count(raw, *limited)
        decoder = _Decoder(raw, 0, WireError)
        decoder.closed_item()
        require(decoder.offset == len(raw))
        value = cbor2.loads(raw, max_depth=32)
    except (WireError, cbor2.CBORDecodeError, RecursionError) as error:
        raise InvalidState("invalid P1 encoding") from error
    require(type(value) is list)
    return value


@dataclass(frozen=True, slots=True)
class Pin:
    digest: bytes
    size: int

    def __post_init__(self) -> None:
        octets(self.digest)
        number(self.size)

    @classmethod
    def parse(cls, value: Any) -> "Pin":
        name, size = fields(value, 2)
        algorithm, digest = fields(name, 2)
        require(number(algorithm) == 1)
        return cls(digest, size)

    @classmethod
    def of(cls, body: bytes) -> "Pin":
        return cls(unit_digest(body), len(body))


def _optional(value: Any) -> Any:
    if value == [1]:
        number(value[0])
        return None
    tag, body = fields(value, 2)
    require(number(tag) == 2 and body is not None)
    return body


@dataclass(frozen=True, slots=True)
class Field:
    kind: str
    count: int
    start: int
    width: int
    stride: int
    presence: int | None
    low: int = 0
    high: int = 0
    codes: frozenset[int] = frozenset()

    def address(self, index: int) -> int:
        return self.start + number(index, self.count - 1) * self.stride

    def last_bit(self) -> int:
        """Return the last value bit. Raise StateOverflow beyond 64 unsigned bits."""
        last = self.address(self.count - 1) + self.width - 1
        presence = 0 if self.presence is None else self.presence + self.count - 1
        if max(last, presence) > MAX:
            raise StateOverflow("state layout arithmetic")
        return last

    def decode(self, image: bytes, index: int) -> int | bytes | None:
        start = self.address(index)
        shift = start % 8
        raw = image[start // 8 : (start + self.width + 7) // 8]
        if self.kind in ("bytes", "object"):
            value: int | bytes = raw
        else:
            value = (int.from_bytes(raw, "little") >> shift) & ((1 << self.width) - 1)
            if self.kind == "int" and value >> (self.width - 1):
                value -= 1 << self.width
        if self.presence is not None:
            bit = self.presence + index
            if not image[bit // 8] & (1 << (bit % 8)):
                require(not (any(value) if isinstance(value, bytes) else value))
                return None
        if isinstance(value, int):
            require(self.low <= value <= self.high)
            if self.kind == "enum":
                require(value in self.codes)
        return value


def _field(
    schema: Any, layout: Any, asset: Callable[[Pin], bytes]
) -> tuple[int, Field]:
    key, name, unit, kind, count, low, high, dictionary = fields(schema, 8)
    ident, start, width, stride, presence = fields(layout, 5)
    require(number(key) == number(ident) > 0 and number(count) > 0)
    label(name)
    label(unit)
    require(number(stride) >= number(width) > 0)
    number(start)
    presence = _optional(presence)
    if presence is not None:
        number(presence)
    low, high, dictionary = map(_optional, (low, high, dictionary))
    if kind in ("object", "bytes"):
        require(low is None and high is None and dictionary is None)
        require(start % 8 == 0 and width % 8 == 0 and (count == 1 or stride % 8 == 0))
        require(width == 256 if kind == "object" else width <= 65536 * 8)
        return key, Field(kind, count, start, width, stride, presence)
    require(kind in ("int", "uint", "enum") and width <= 64)
    signed = kind == "int"
    lower = int.from_bytes(octets(low, 8), "little", signed=signed)
    upper = int.from_bytes(octets(high, 8), "little", signed=signed)
    bound = 1 << (width - int(signed))
    require((-bound if signed else 0) <= lower <= upper < bound)
    codes: set[int] = set()
    if kind == "enum":
        pairs = record(asset(Pin.parse(dictionary)))
        names: set[str] = set()
        last = -1
        for pair in pairs:
            code, text = fields(pair, 2)
            require(last < number(code) and lower <= code <= upper)
            require(label(text) not in names)
            last = code
            names.add(text)
            codes.add(code)
        require(codes)
    else:
        require(dictionary is None)
    return key, Field(
        kind, count, start, width, stride, presence, lower, upper, frozenset(codes)
    )


def _occupy(used: bytearray, first: int, end: int) -> None:
    require(first < end <= len(used) * 8)
    for byte in range(first // 8, (end + 7) // 8):
        lo = max(0, first - byte * 8)
        hi = min(8, end - byte * 8)
        mask = (1 << hi) - (1 << lo)
        require(not used[byte] & mask)
        used[byte] |= mask


def validate_image(
    image: bytes,
    pages: list[int],
    schema: bytes,
    layout: bytes,
    asset: Callable[[Pin], bytes],
    objects: set[bytes],
    *,
    max_elements: int,
    debit: Callable[[str, int], None],
) -> dict[int, Field]:
    """Validate page boundaries, field values, presence and all unused bits.

    Raise StateOverflow when layout arithmetic leaves the unsigned 64-bit range and
    OverflowError when a count exceeds a ceiling or the element capacity.
    """
    from bisect import bisect_right
    from itertools import accumulate

    require(type(pages) is list and pages)
    _within("pages", len(pages), 4096)
    for size in pages:
        require(number(size) > 0)
        _within("page_bytes", size, 65536)
    require(len(image) == sum(pages))
    limits = [8 * n for n in accumulate(pages)]
    definitions, locations = record(schema, FIELDS), record(layout, FIELDS)
    require(0 < len(definitions) == len(locations))
    debit("fields", len(definitions))
    used = bytearray(len(image))
    result: dict[int, Field] = {}
    last = 0
    for spec, location in zip(definitions, locations, strict=True):
        key, field = _field(spec, location, asset)
        require(key > last)
        last = key
        result[key] = field
        require(field.last_bit() < limits[-1])
        debit("field_elements", field.count)
        max_elements -= field.count
        if max_elements < 0:
            raise OverflowError("state field element capacity")
        if field.presence is not None:
            _occupy(used, field.presence, field.presence + field.count)
        for i in range(field.count):
            start = field.address(i)
            end = start + field.width
            require(end <= limits[bisect_right(limits, start)])
            _occupy(used, start, end)
            value = field.decode(image, i)
            if value is not None and field.kind == "object":
                require(value in objects)
    require(all(not b & ~mask for b, mask in zip(image, used, strict=True)))
    return result
