# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""The registry version by which a version 3 reader judges a value (P2-57 to P2-64)."""

from __future__ import annotations

import cbor2
import pytest
from blake3 import blake3

from gts.v2.access import Access
from gts.v2.content import ContentCapacity
from gts.v2.header import Header
from gts.v2.read_result import ReadDeclaration, read_result
from gts.v2.resync import RESYNC_PATTERN, encode_resync

_UNREGISTERED = (7, 7)
_FORBIDDEN = (7, 10)
_PLAIN = "8101"
_BLOB = "815820" + blake3(b"a", derive_key_context="gts2 unit").hexdigest()
_CODEC_2 = (
    "83020250"
    + blake3(b"\x81\x02a", derive_key_context="gts2 stored").hexdigest(32)[:32]
)
_GEOMETRY_2 = "85020001" + "5820" + "00" * 32 + "5820" + "00" * 32


def _header(
    version: int, algorithm: int = 1, canonical: str = "8101", lineage: str = "8101"
) -> bytes:
    return bytes((0x87, 1, 2, version, algorithm, 0x81, 1)) + bytes.fromhex(
        canonical + lineage
    )


def _file(
    version: int,
    kind: str = "08",
    flags: str = "f5f4",
    content: str = _BLOB,
    storage: str = _PLAIN,
    payload: bytes = b"a",
    canonical: str = "8101",
) -> bytes:
    """A header and one linked frame."""
    header = _header(version, canonical=canonical)
    identity = (
        bytes.fromhex(kind + flags + content)
        + cbor2.dumps(len(payload))
        + b"\x58\x20"
        + blake3(payload, derive_key_context="gts2 payload").digest()
    )
    opener = blake3(header, derive_key_context="gts2 header").digest()
    identifier = blake3(
        b"\x87\x58\x20" + opener + identity, derive_key_context="gts2 frame"
    ).digest()
    return (
        header
        + b"\x8b\x02"
        + identity
        + bytes.fromhex(storage)
        + cbor2.dumps(payload)
        + b"\x58\x20"
        + identifier
        + b"\x80"
    )


# The input at a segment version, then the finding at versions 2, 3 and 4.
_CASES = {
    "storage tag": (
        lambda v: _file(v, storage="820400"),
        (_UNREGISTERED, _UNREGISTERED, (5, 1)),
    ),
    "codec": (
        lambda v: _file(v, storage=_CODEC_2),
        (_UNREGISTERED, _UNREGISTERED, (5, 1)),
    ),
    "frame type": (
        lambda v: _file(v, "1863", "f4f4"),
        (_UNREGISTERED, _UNREGISTERED, (5, 2)),
    ),
    "critical frame type": (
        lambda v: _file(v, "1863"),
        (_UNREGISTERED, _UNREGISTERED, (6, None)),
    ),
    "snapshot frame with a storage tag": (
        lambda v: _file(v, "13", "f4f4", "80", "820400", bytes.fromhex("820283030180")),
        (_FORBIDDEN, _UNREGISTERED, (5, 1)),
    ),
    "critical source index frame": (
        lambda v: _file(v, "181a", "f5f4", "850101010001"),
        (_FORBIDDEN, _FORBIDDEN, _FORBIDDEN),
    ),
    "hash algorithm": (
        lambda v: _header(v, algorithm=7),
        (_UNREGISTERED, _UNREGISTERED, None),
    ),
    "canonical form": (
        lambda v: _header(v, canonical="820207"),
        (_UNREGISTERED, _UNREGISTERED, None),
    ),
    "term order": (
        lambda v: _file(v, "01", "f5f4", "8400818201010901", payload=b""),
        (_UNREGISTERED, _UNREGISTERED, (6, None)),
    ),
    "item kind": (
        lambda v: _file(v) + b"\x82\x09\x00",
        (_UNREGISTERED, _UNREGISTERED, (5, 84)),
    ),
    "parity geometry": (
        lambda v: _file(v, "10", "f4f5", _GEOMETRY_2),
        ((30, None), (30, None), (5, 2)),
    ),
}


def _segments(data: bytes, access: Access) -> list:
    record = read_result(
        data, ContentCapacity(access=access), ReadDeclaration(registry_version=3)
    )
    assert isinstance(record, list)
    return record[6][1]


def _findings(data: bytes, access: Access) -> list[tuple[int, int | None]]:
    """The code and reason of each finding, those of the version and the tail aside."""
    segment = _segments(data, access)[0]
    listed = [*segment[17], *(found for frame in segment[16] for found in frame[10])]
    pairs = [(found[0], found[1][1] if len(found[1]) > 1 else None) for found in listed]
    return [pair for pair in pairs if pair[0] not in (4, 17, 44)]


@pytest.mark.parametrize("access", [Access.WHOLE, Access.FORWARD])
@pytest.mark.parametrize("name", _CASES)
def test_a_value_is_unknown_only_above_the_version_of_the_reader(
    name: str, access: Access
) -> None:
    build, expected = _CASES[name]
    for version, finding in zip((2, 3, 4), expected, strict=True):
        wanted = [] if finding is None else [finding]
        assert _findings(build(version), access) == wanted, version


def _blob(version: int, payload: bytes, canonical: str = "8101") -> bytes:
    unit = blake3(payload, derive_key_context="gts2 unit").hexdigest()
    return _file(version, content="815820" + unit, payload=payload, canonical=canonical)


def _broken(data: bytes) -> bytes:
    """The file with another identifier in its last frame."""
    return data[:-33] + bytes(32) + b"\x80"


# A file that holds a resync item, then the extents of its segments. The item states its
# place, so a reader that has lost the framing at an item that holds it accepts it.
_HELD = {
    "in a frame before a header with an unknown hash": (
        lambda v, resync: _blob(v, resync) + _header(v, algorithm=7),
        lambda size, at: [(0, size - 11), (size - 11, 11)],
    ),
    "in a first header with an unknown hash": (
        lambda v, resync: _header(
            v, algorithm=7, lineage="820282" + cbor2.dumps(resync).hex() + "01"
        ),
        lambda size, at: [(0, size)],
    ),
    "in a broken frame after a header with an unknown canonical form": (
        lambda v, resync: _broken(_blob(v, resync, canonical="820207")),
        lambda size, at: [(0, 12), (at, size - at)],
    ),
    "in a frame of a later type with malformed content": (
        lambda v, resync: _file(v, "16", "f4f4", "80", payload=resync),
        lambda size, at: [(0, size)],
    ),
}


@pytest.mark.parametrize("access", [Access.WHOLE, Access.FORWARD])
@pytest.mark.parametrize("name", _HELD)
def test_framing_is_lost_where_a_reader_of_version_1_loses_it(
    name: str, access: Access
) -> None:
    """The framing test of P1 6.7 holds no value of a later version (P1-100)."""
    build, extents = _HELD[name]
    for version in (2, 3, 4):
        at = build(version, encode_resync(Header(), offset=0)).find(RESYNC_PATTERN)
        resync = encode_resync(Header(), offset=at)
        data = build(version, resync)
        assert data.find(RESYNC_PATTERN) == at
        found = [(segment[1], segment[2]) for segment in _segments(data, access)]
        assert found == extents(len(data), at), version
