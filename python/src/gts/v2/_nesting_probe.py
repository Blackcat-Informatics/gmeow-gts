# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Shallow typed findings of a payload that nests too deep (P1 6.3a).

A frame whose decoded payload holds an item deeper than the bound is refused
for its depth unless the typed grammar of the frame type fails on bytes before
that item. The grammar runs in byte order over the bytes before the refusal
point; no finding that depends on a byte at or after it is made.
"""

from collections.abc import Callable

from ._content import UnknownContentCode, judged
from ._decode import WireError, _Decoder
from .blobs import decode_blob_content
from .frame import Frame, _is_cbor_root
from .framing import depth_refusal
from .index import check_index_payload
from .operations import check_operation, check_snapshot_payload
from .records import decode_bindings, decode_suppression
from .rows import _PAYLOAD_SIZES, decode_rows
from .string_index import check_string_index_payload
from .summary import check_summary_payload
from .terms import FormedBudget, FormedCapacityError, decode_terms

_Grammar = Callable[[bytes], object]

# The `keys`, `certification` and `source_index` payloads. Their grammars name every
# item, none as deep as the bound, and an unknown `cipher` or `suite` does not end the
# judging of `keys` (P8-59), so a payload that is judged fails before the refusal point.
_SHALLOW_GRAMMARS = frozenset((17, 20, 26))
_SNAPSHOT = 19


def _stated_base(frame: Frame) -> int:
    record = _Decoder(bytes(frame.content), 0, WireError)
    try:
        record.record(4)
        return record.uint()
    except WireError:
        return 0


def _terms_grammar(frame: Frame, registry_version: int) -> _Grammar:
    # The base of the frame's own content stands for the running term count,
    # which only the content stage holds; `content_precedes_payload` judges it.
    base = _stated_base(frame)
    budget = FormedBudget((1 << 64) - 1)
    return lambda payload: decode_terms(
        frame.content,
        payload,
        expected_base=base,
        budget=budget,
        registry_version=registry_version,
    )


def _grammar(frame: Frame, segment_version: int, reader_version: int) -> _Grammar:
    """Return the payload grammar of a frame's type, content record first.

    The grammars take the version that the segment declares, under which a code that no
    version registers is unknown above version 1; `judged` then decides it by the
    reader's version (P1 2.7).
    """
    kind = frame.frame_type
    if kind == 1:
        return _terms_grammar(frame, segment_version)
    if kind in _PAYLOAD_SIZES:
        return lambda payload: decode_rows(
            kind, frame.content, payload, registry_version=segment_version
        )
    if kind in (6, 7):
        decode_records = decode_bindings if kind == 6 else decode_suppression
        return lambda payload: decode_records(
            frame.content, payload, registry_version=segment_version
        )
    if kind == _SNAPSHOT:
        return check_snapshot_payload
    if kind == 24:
        return lambda payload: check_operation(kind, frame.content, payload)
    if kind == 22:
        return check_summary_payload
    if kind == 25:
        return check_string_index_payload
    if kind in (15, 21):
        return lambda payload: check_index_payload(
            payload,
            registry_version=min(segment_version, reader_version),
            newer=segment_version > reader_version,
            structural=kind == 21,
        )
    return lambda payload: decode_blob_content(
        frame, payload, registry_version=segment_version
    )


def _failure(
    grammar: _Grammar, payload: bytes, segment_version: int, reader_version: int
) -> tuple[str, int | None] | None:
    try:
        grammar(payload)
    except WireError as error:
        return error.reason, error.offset
    except UnknownContentCode as error:
        # P1 2.7: a segment above the reader's version is judged by the table of 3.3,
        # which calls nothing malformed for being unknown, so it is no typed failure.
        judgement = judged(error, segment_version, reader_version)
        if isinstance(judgement, WireError):
            return judgement.reason, judgement.offset
        return None
    except FormedCapacityError:
        return None
    return None


def _fails_before_refusal(
    frame: Frame,
    decoded: bytes | memoryview,
    refusal: int,
    segment_version: int,
    reader_version: int,
) -> bool:
    """Whether the typed grammar of a frame fails before byte `refusal` of its payload.

    The grammar runs over the payload bytes before the refusal point, so a
    decision that needs the refused item or a later byte is not made: the walk
    ends there with an offset at or after the refusal point. A failure of the
    content record is decided before any payload byte and always counts; it
    repeats with an empty payload, which tells it from a payload failure. A code the
    segment's registry version does not hold is judged by P1 2.7 against the
    reader's version.
    """
    grammar = _grammar(frame, segment_version, reader_version)
    first = _failure(grammar, bytes(decoded[:refusal]), segment_version, reader_version)
    if first is None:
        return False
    if first[1] is not None and first[1] < refusal:
        return True
    return _failure(grammar, b"", segment_version, reader_version) == first


def refused_for_depth(
    frame: Frame,
    decoded: bytes | memoryview,
    segment_version: int,
    reader_version: int,
) -> bool:
    """Whether the decoded payload of `frame` is refused for depth (P1 6.3a, form 2).

    A clear frame and the inner frame of a sealed frame are both judged here, so
    the same content record and payload give the same outcome (P8 7.2, DEPTH). The
    content stage lifts the refusal where `content_precedes_payload` holds.
    """
    if (
        not _is_cbor_root(frame.frame_type, reader_version)
        or frame.frame_type in _SHALLOW_GRAMMARS
    ):
        return False
    refusal = depth_refusal(decoded)
    return refusal is not None and not _fails_before_refusal(
        frame, decoded, refusal, segment_version, reader_version
    )


def content_precedes_payload(
    frame: Frame, segment_version: int, reader_version: int, expected_base: int
) -> bool:
    """Whether a value of the content record decides a frame refused for depth.

    The values of the content record are judged before the payload (P3 1.4, step 1).
    Two of them are not typed failures that `refused_for_depth` sees: an `id_base`
    that differs from the running term count `expected_base`, and an enumeration
    value of a registry version above the reader's. The grammar reads the content
    first, so with an empty payload only a content value raises the unknown code.
    """
    if frame.frame_type == 1 and _stated_base(frame) != expected_base:
        return True
    try:
        _grammar(frame, segment_version, reader_version)(b"")
    except UnknownContentCode as error:
        return judged(error, segment_version, reader_version) is error
    except (WireError, FormedCapacityError):
        pass
    return False
