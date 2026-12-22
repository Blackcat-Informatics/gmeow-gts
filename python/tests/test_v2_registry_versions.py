# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""The registry version by which a version 3 reader judges a value (P2-57 to P2-64)."""

from __future__ import annotations

import pytest
from blake3 import blake3

from gts.v2.access import Access
from gts.v2.content import ContentCapacity
from gts.v2.read_result import ReadDeclaration, read_result

_UNREGISTERED = (7, 7)
_FORBIDDEN = (7, 10)
_PLAIN = "8101"
_BLOB = "815820" + blake3(b"a", derive_key_context="gts2 unit").hexdigest()
_CODEC_2 = (
    "83020250"
    + blake3(b"\x81\x02a", derive_key_context="gts2 stored").hexdigest(32)[:32]
)
_GEOMETRY_2 = "85020001" + "5820" + "00" * 32 + "5820" + "00" * 32


def _header(version: int, algorithm: int = 1, canonical: str = "8101") -> bytes:
    return bytes((0x87, 1, 2, version, algorithm, 0x81, 1)) + bytes.fromhex(
        canonical + "8101"
    )


def _file(
    version: int,
    kind: str = "08",
    flags: str = "f5f4",
    content: str = _BLOB,
    storage: str = _PLAIN,
    payload: bytes = b"a",
) -> bytes:
    """A header and one linked frame."""
    header = _header(version)
    identity = (
        bytes.fromhex(kind + flags + content)
        + bytes((len(payload), 0x58, 32))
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
        + bytes((0x40 + len(payload),))
        + payload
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


def _findings(data: bytes, access: Access) -> list[tuple[int, int | None]]:
    """The code and reason of each finding, those of the version and the tail aside."""
    record = read_result(
        data, ContentCapacity(access=access), ReadDeclaration(registry_version=3)
    )
    assert isinstance(record, list)
    segment = record[6][1][0]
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
