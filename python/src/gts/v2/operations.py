# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Inert P12 frame and operation grammar for P7 R11."""

from dataclasses import dataclass

from ._content import ContentError, UnknownContentCode, content_code
from ._decode import _Decoder
from .frame import Frame
from .framing import ItemFramingError, item_end
from .state_image import Pin

_CERTIFICATION = 20
_CERTIFICATION_BYTES = 1 << 20

type Grant = tuple[int, int, int]
type Parameter = tuple[str, str, str, int]


@dataclass(frozen=True, slots=True)
class Descriptor:
    operation: str
    code: tuple[str, Pin]
    entry: str
    runtime: str
    abi: int
    definition: tuple[str, Pin]
    schema: Pin
    layout: Pin
    inputs: tuple[Parameter, ...]
    outputs: tuple[Parameter, ...]
    imports: tuple[str, ...]
    reads: tuple[Grant, ...]
    writes: tuple[Grant, ...]
    effects: tuple[str, ...]
    limits: tuple[int, ...]


def _pin(cursor: _Decoder) -> Pin:
    cursor.record(2)
    cursor.record(2)
    cursor.uint(minimum=1, maximum=1)
    return Pin(bytes(cursor.bytes(32)), cursor.uint())


def _text(cursor: _Decoder, limit: int = 255) -> str:
    offset = cursor.offset
    text = cursor.text_value()
    if not 0 < len(text.encode()) <= limit:
        raise ContentError("out_of_range", offset)
    return text


def _asset(cursor: _Decoder) -> tuple[str, Pin]:
    cursor.record(2)
    return _text(cursor, 4096), _pin(cursor)


def _members(cursor: _Decoder) -> range:
    offset = cursor.offset
    count = cursor.array()
    if count > 1024:
        raise ContentError("out_of_range", offset)
    return range(count)


def _labels(cursor: _Decoder) -> tuple[str, ...]:
    previous = b""
    labels = []
    for _ in _members(cursor):
        offset = cursor.offset
        labels.append(_text(cursor))
        encoded = bytes(cursor.data[offset : cursor.offset])
        if previous >= encoded:
            raise ContentError("unordered_or_repeated", offset)
        previous = encoded
    return tuple(labels)


def _parameters(cursor: _Decoder) -> tuple[Parameter, ...]:
    names: set[str] = set()
    parameters = []
    for _ in _members(cursor):
        cursor.record(4)
        offset = cursor.offset
        name = _text(cursor)
        if name in names:
            raise ContentError("unordered_or_repeated", offset)
        names.add(name)
        offset = cursor.offset
        kind = _text(cursor)
        if kind not in ("int", "uint", "bytes", "object"):
            raise ContentError("forbidden_combination", offset)
        unit = _text(cursor)
        offset = cursor.offset
        width = cursor.uint(minimum=1, maximum=65536)
        if (kind == "object" and width != 32) or (
            kind in ("int", "uint") and width not in (1, 2, 4, 8)
        ):
            raise ContentError("out_of_range", offset)
        parameters.append((name, kind, unit, width))
    return tuple(parameters)


def _ranges(cursor: _Decoder) -> tuple[Grant, ...]:
    end = (0, 0)
    grants = []
    for _ in _members(cursor):
        cursor.record(3)
        offset = cursor.offset
        key = cursor.uint(minimum=1)
        index = cursor.uint()
        if (key, index) < end:
            raise ContentError("unordered_or_repeated", offset)
        count = cursor.uint(minimum=1)
        end = key, index + count
        grants.append((key, index, count))
    return tuple(grants)


def _limits(cursor: _Decoder) -> tuple[int, ...]:
    cursor.record(5)
    return tuple(cursor.uint() for _ in range(5))


def descriptor(payload: bytes | memoryview, size: int | None = None) -> Descriptor:
    """Read a closed operation descriptor without loading its assets or runtime.

    `size` is the length of the whole payload where `payload` is its first bytes.
    """
    if (len(payload) if size is None else size) > 1 << 20:
        raise ContentError("out_of_range", 0)
    cursor = _Decoder(payload, 0, ContentError)
    cursor.record(15)
    result = Descriptor(
        _text(cursor, 4096),
        _asset(cursor),
        _text(cursor),
        _text(cursor),
        cursor.uint(minimum=1),
        _asset(cursor),
        _pin(cursor),
        _pin(cursor),
        _parameters(cursor),
        _parameters(cursor),
        _labels(cursor),
        _ranges(cursor),
        _ranges(cursor),
        _labels(cursor),
        _limits(cursor),
    )
    if cursor.offset != len(payload):
        raise ContentError("wrong_length", cursor.offset)
    return result


def check_snapshot_payload(payload: bytes | memoryview) -> None:
    """Check the pair, the role and the closed grammar of a snapshot (P10 4.1)."""
    cursor = _Decoder(payload, 0, ContentError)
    cursor.record(2)
    cursor.uint(minimum=1, maximum=3, reason="unregistered_value")
    cursor.closed_item()
    if cursor.offset != len(payload):
        raise ContentError("wrong_length", cursor.offset)


def check_extension(frame: Frame, payload: bytes | memoryview) -> None:
    """Check only the carrier of a snapshot or certification frame.

    The envelope check has judged the flags and the empty content record. The
    operation that uses the frame judges the evidence it carries.
    """
    if frame.frame_type != _CERTIFICATION:
        check_snapshot_payload(payload)
        return
    if frame.storage is not None or frame.signatures:
        raise ContentError("forbidden_combination", 0)
    try:
        whole = item_end(bytes(payload)) == len(payload)
    except ItemFramingError:
        whole = False
    if not whole:
        raise ContentError("wrong_length", 0)
    _Decoder(payload, 0, ContentError).closed_item()
    cursor = _Decoder(payload, 0, ContentError)
    if len(payload) > _CERTIFICATION_BYTES:
        raise ContentError("out_of_range", 0)
    cursor.record(4)
    cursor.bytes()
    _byte_strings(cursor, 1, 2)
    cursor.option(cursor.bytes)
    _byte_strings(cursor, 0, 16)


def _byte_strings(cursor: _Decoder, minimum: int, maximum: int) -> None:
    offset = cursor.offset
    count = cursor.array()
    if not minimum <= count <= maximum:
        raise ContentError("out_of_range", offset)
    for _ in range(count):
        cursor.bytes()


def check_operation(
    kind: int,
    content: bytes | memoryview,
    payload: bytes | memoryview,
    *,
    newer: bool = False,
    size: int | None = None,
) -> None:
    """Check only the local P12-4 constraints on an admitted envelope.

    `size` is the length of the whole payload where `payload` is its first bytes.
    """
    size = len(payload) if size is None else size
    cursor = _Decoder(content, 0, ContentError)
    cursor.record(1 if kind == 24 else 6)
    offset = cursor.offset
    revision = cursor.uint(minimum=1)
    if revision > (2 if kind == 23 else 1):
        if newer:
            raise UnknownContentCode(revision, offset)
        raise ContentError("out_of_range", offset)
    if kind == 24:
        descriptor(payload, size)
        return
    cursor.bytes(32)
    cursor.record(2)
    cursor.record(2)
    content_code(cursor, 1, 3)
    cursor.bytes(32)
    cursor.uint()
    cursor.uint(maximum=1)
    cursor.uint(maximum=4096)
    offset = cursor.offset
    if cursor.uint(minimum=9, maximum=65872) != size:
        raise ContentError("inconsistent_counts", offset)
