# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Rebuild stored reader inputs whose openers declare a registry version other than 3.

A writer sets registry version 3 in every new opener (P2-15), and the package
offers no option to change that. Readers still read stored segments that
declare version 1 or 2 (P2 section 3), and the corpus also keeps segments that
declare a later version than a reader implements. The fixture generators
rebuild those inputs byte for byte with the builders here. They are fixture
tools: nothing in `gts` uses them.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace

import cbor2

from gts.v2.header import Header, decode_header, encode_header
from gts.v2.range import RangeAccumulator
from gts.v2.resync import _computed_identifier, decode_resync, encode_resync
from gts.v2.writer import SegmentWriter

# The minimal opener of a stored registry 1 segment.
REGISTRY_1 = Header(registry_version=1)


def _historical_version(header: Header) -> int:
    version = header.registry_version
    if type(version) is not int or version < 1:
        raise ValueError(f"registry version must be a positive integer: {version!r}")
    if version == 3:
        raise ValueError("write a registry version 3 segment with SegmentWriter")
    return version


def historical_opener(header: Header) -> bytes:
    """Encode `header` as an opener that declares its registry version.

    The package encoder checks every other field; only the declared version
    differs from the opener a writer would write.
    """
    version = _historical_version(header)
    fields = cbor2.loads(encode_header(replace(header, registry_version=3)))
    fields[2] = version
    encoded = cbor2.dumps(fields)
    assert decode_header(encoded).header == header
    return encoded


def historical_resync(
    header: Header,
    *,
    offset: int,
    past: bytes | None = None,
    marks: Sequence[list[object]] = (),
) -> bytes:
    """Encode a resync opener that declares the registry version of `header`.

    The package encoder checks the arguments and orders the marks first.
    """
    version = _historical_version(header)
    current = cbor2.loads(
        encode_resync(
            replace(header, registry_version=3), offset=offset, past=past, marks=marks
        )
    )
    current[3] = version
    body = cbor2.dumps(current[:10])
    encoded = b"\x8b" + body[1:] + cbor2.dumps(_computed_identifier(body[1:]))
    decoded = decode_resync(encoded)
    assert decoded.header == header and not decoded.marks_ignored
    return encoded


class HistoricalSegmentWriter(SegmentWriter):
    """A segment writer whose opener declares a registry version other than 3.

    Frames are encoded and checked at the declared version, as the stored
    segment was.
    """

    def __init__(
        self,
        header: Header,
        *,
        collect_index: bool = False,
        compress: bool = False,
    ) -> None:
        version = _historical_version(header)
        super().__init__(
            replace(header, registry_version=3),
            collect_index=collect_index,
            compress=compress,
        )
        encoded = historical_opener(header)
        identifier = decode_header(encoded).identifier
        assert identifier is not None
        self._registry_version = version
        self._items = [encoded]
        self._opener = identifier
        self._head = identifier
        self._range = RangeAccumulator(identifier)
