# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Shallow typed findings of a payload that nests too deep (P1 6.3a).

A frame whose decoded payload holds an item deeper than the bound is refused for its
depth unless the content record or the typed grammar of the frame fails on bytes
before that item. Only the content phase holds what such a finding needs: the final
link, the running term count and the end of the fold. The payload check records the
refusal, and the content phase settles it here with the checks that judge every other
frame.
"""

from ._content import UnknownContentCode, judged
from ._decode import WireError
from .blobs import decode_blob_content
from .frame import Frame, _is_index_accelerator
from .framing import depth_refusal
from .index import check_index_payload
from .operations import check_operation, check_snapshot
from .records import decode_bindings, decode_suppression
from .rows import _PAYLOAD_SIZES, decode_rows
from .string_index import check_string_index_content, check_string_index_payload
from .summary import check_summary_payload
from .terms import FormedBudget, FormedCapacityError, decode_terms

_STRUCTURAL_INDEX = 21
_SNAPSHOT = 19
_SUMMARY = 22
_EXECUTABLE = 24
_STRING_INDEX = 25
# The grammars of `keys`, `certification` and `source_index` name every item of the
# payload, none of them as deep as the bound, so they fail before any refused item.
_CLOSED_TYPES = frozenset((17, 20, 26))


def _check(
    frame: Frame,
    payload: bytes,
    size: int,
    segment_version: int,
    registry: int,
    expected_base: int,
    stopped: bool,
) -> None:
    """Judge the content record and `payload`, the first bytes of `size` bytes."""
    kind, content = frame.frame_type, frame.content
    # The lower version `registry` holds the frame types; the segment's own version
    # decides whether a code above version 1 is unknown (P1 2.7).
    if _is_index_accelerator(kind, registry):
        check_index_payload(
            payload,
            registry_version=registry,
            newer=segment_version > registry,
            after_stop=stopped,
            structural=kind == _STRUCTURAL_INDEX,
        )
    elif kind == 1:
        decode_terms(
            content,
            payload,
            expected_base=expected_base,
            # Terms are formed only from a complete payload, which this one is not.
            budget=FormedBudget((1 << 64) - 1),
            registry_version=segment_version,
        )
    elif kind in _PAYLOAD_SIZES:
        decode_rows(kind, content, payload, registry_version=segment_version)
    elif kind == 6:
        decode_bindings(content, payload, registry_version=segment_version)
    elif kind == 7:
        decode_suppression(content, payload, registry_version=segment_version)
    elif kind == _SNAPSHOT:
        check_snapshot(payload)
    elif kind == _SUMMARY:
        check_summary_payload(payload, size)
    elif kind == _EXECUTABLE:
        check_operation(
            kind, content, payload, newer=segment_version > registry, size=size
        )
    elif kind == _STRING_INDEX:
        check_string_index_content(content)
        check_string_index_payload(payload)
    else:
        decode_blob_content(frame, payload, registry_version=segment_version)


def fails_before_refusal(
    frame: Frame,
    decoded: bytes | memoryview,
    *,
    segment_version: int,
    reader_version: int,
    expected_base: int,
    stopped: bool,
) -> bool:
    """Whether a typed failure of a frame stands before the refused item of `decoded`.

    `expected_base` is the count of the terms before the frame and `stopped` is whether
    the fold of the segment has ended. The checks run over the payload bytes before the
    refusal point, so a decision that needs a later byte fails at or after that point
    and is not made. A failure of the content record is decided before any payload byte:
    it repeats with an empty payload, which tells it from a payload failure. An unknown
    value of a segment above the reader's version is no failure (P1 2.7), so the refusal
    stands over it.
    """
    if frame.frame_type in _CLOSED_TYPES:
        return True
    refusal = depth_refusal(decoded)
    assert refusal is not None
    registry = min(segment_version, reader_version)

    def failure(payload: bytes) -> tuple[str, int] | None:
        try:
            _check(
                frame,
                payload,
                len(decoded),
                segment_version,
                registry,
                expected_base,
                stopped,
            )
        except (WireError, UnknownContentCode) as error:
            if isinstance(error, UnknownContentCode):
                error = judged(error, segment_version, reader_version)
            if isinstance(error, WireError):
                return error.reason, error.offset
        except FormedCapacityError:
            # The formed length is charged after the whole payload is read (P3 1.4,
            # step 3), so no byte before the refused item decides its refusal and
            # the depth refusal stands (P1 6.3a, SHALLOW FINDINGS).
            pass
        return None

    first = failure(bytes(decoded[:refusal]))
    return first is not None and (first[1] < refusal or failure(b"") == first)
