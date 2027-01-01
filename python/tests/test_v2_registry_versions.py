# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""The registry version by which a version 3 reader judges a value (P2-57 to P2-64)."""

from __future__ import annotations

import cbor2
import pytest
from blake3 import blake3

from gts.v2.access import Access
from gts.v2.content import ContentCapacity, read_content
from gts.v2.findings import frame_findings, segment_findings, sort_findings
from gts.v2.header import Header
from gts.v2.items import encode_offsets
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
_STRING_INDEX = "8600810182015820" + "00" * 32 + "010101"
_GEOMETRY_2 = "85020001" + "5820" + "00" * 32 + "5820" + "00" * 32


_SEALED_CONTENT = "8300005820" + "00" * 32


def _descriptor(algorithm: int) -> bytes:
    """An executable payload whose code pin names its digest by `algorithm`."""
    return cbor2.dumps(["a", ["a", [[algorithm, bytes(32)], 1]], *[0] * 13])


def _page_content(algorithm: int) -> str:
    """A page record whose definition pin names its digest by `algorithm`."""
    digest = "5820" + "00" * 32
    return f"8601{digest}8282{algorithm:02x}{digest}01000009"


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
    length: int | None = None,
) -> bytes:
    """A header and one linked frame, by default with its true decoded length."""
    header = _header(version, canonical=canonical)
    identity = (
        bytes.fromhex(kind + flags + content)
        + cbor2.dumps(len(payload) if length is None else length)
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
    "certification frame with a storage tag": (
        lambda v: _file(v, "14", "f4f4", "80", "820400"),
        (_FORBIDDEN, _UNREGISTERED, (5, 1)),
    ),
    "keys frame with a storage tag": (
        lambda v: _file(v, "11", "f4f4", "820100", "820400"),
        (_UNREGISTERED, _UNREGISTERED, (5, 1)),
    ),
    "string index frame with a storage tag": (
        lambda v: _file(v, "1819", "f4f4", _STRING_INDEX, "820400"),
        (_FORBIDDEN, _UNREGISTERED, (5, 1)),
    ),
    "compressed string index frame": (
        lambda v: _file(v, "1819", "f4f4", _STRING_INDEX, _CODEC_2),
        (_FORBIDDEN, _UNREGISTERED, _FORBIDDEN),
    ),
    "snapshot role": (
        lambda v: _file(v, "13", "f4f4", "80", payload=bytes.fromhex("820480")),
        (_FORBIDDEN, _UNREGISTERED, _UNREGISTERED),
    ),
    "snapshot payload of another type that is cut short": (
        lambda v: _file(v, "13", "f4f4", "80", payload=b"b"),
        (_FORBIDDEN, (7, 4), (7, 4)),
    ),
    "page definition pin": (
        lambda v: _file(v, "17", "f4f5", _page_content(9), payload=bytes(9)),
        (_FORBIDDEN, _UNREGISTERED, (5, 2)),
    ),
    "executable code pin": (
        lambda v: _file(v, "1818", "f4f4", "8101", payload=_descriptor(9)),
        (_FORBIDDEN, _UNREGISTERED, (5, 2)),
    ),
    "source index family": (
        lambda v: _file(v, "181a", "f4f4", "850901010001", payload=b"\x80"),
        (_FORBIDDEN, _UNREGISTERED, (5, 2)),
    ),
    "source index interval": (
        lambda v: _file(v, "181a", "f4f4", "850101010001", payload=b"\x80"),
        (_FORBIDDEN, (7, 6), (7, 6)),
    ),
    "snapshot locator in another place": (
        lambda v: _file(v) + bytes.fromhex("82061b") + bytes(8),
        (_FORBIDDEN, (7, 8), (7, 8)),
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


def _segments(data: bytes, access: Access, reader: int = 3) -> list:
    record = read_result(
        data, ContentCapacity(access=access), ReadDeclaration(registry_version=reader)
    )
    assert isinstance(record, list)
    return record[6][1]


def _findings(
    data: bytes, access: Access, reader: int = 3
) -> list[tuple[int, int | None]]:
    """The code and reason of each finding, those of the version and the tail aside."""
    segment = _segments(data, access, reader)[0]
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


# A frame whose content record or payload holds a code of no version, then its finding
# in a segment above version 1.
_LATER_CODES = {
    "pack member kind": (
        "0d",
        "820101",
        bytes.fromhex("82818308" + "81" + _BLOB[2:] + "014161"),
        (6, None),
    ),
    "suppression target": ("07", "8101", bytes.fromhex("81820900"), (6, None)),
    "binding referent": (
        "06",
        "8101",
        bytes.fromhex("818282010082" + "0900"),
        (6, None),
    ),
    "row order": ("02", "820901", b"\x80", (6, None)),
    "frame type in an index": (
        "0f",
        "82015820" + "00" * 32,
        cbor2.dumps([[[99, 1]], [], [0, 0, 0, []], bytes(32), [1], []]),
        (5, 2),
    ),
}


@pytest.mark.parametrize("access", [Access.WHOLE, Access.FORWARD])
@pytest.mark.parametrize("name", _LATER_CODES)
def test_a_reader_of_version_1_knows_a_later_version_by_its_header(
    name: str, access: Access
) -> None:
    """A code of a later version makes the frame one of unknown type (P2-62)."""
    kind, content, payload, later = _LATER_CODES[name]
    flags = "f5f4" if later[0] == 6 else "f4f4"
    for version in (1, 2, 3, 4):
        data = _file(version, kind, flags, content, payload=payload)
        wanted = _UNREGISTERED if version == 1 else later
        assert _findings(data, access, 1) == [wanted], version


def _blob(version: int, payload: bytes, canonical: str = "8101") -> bytes:
    unit = blake3(payload, derive_key_context="gts2 unit").hexdigest()
    return _file(version, content="815820" + unit, payload=payload, canonical=canonical)


def _empty_chunk(predecessor: bytes) -> bytes:
    unit = cbor2.dumps([blake3(b"", derive_key_context="gts2 unit").digest()])
    digest = blake3(b"", derive_key_context="gts2 payload").digest()
    identity = b"\x08\xf5\xf4" + unit + b"\x00\x58\x20" + digest
    identifier = blake3(
        b"\x87\x58\x20" + predecessor + identity, derive_key_context="gts2 frame"
    ).digest()
    tail = b"\x81\x01\x40\x58\x20" + identifier + b"\x80"
    return b"\x8b\x02" + identity + tail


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
    "in a commit with a payload": (
        lambda v, resync: _file(
            v, "0e", "f4f4", "82015820" + "00" * 32, payload=resync
        ),
        lambda size, at: [(0, size)],
    ),
    "in an external declaration with a payload": (
        lambda v, resync: _file(
            v, "0c", "f5f4", "8382015820" + "00" * 32 + "018101", payload=resync
        ),
        lambda size, at: [(0, size)],
    ),
    "in a frame before an empty chunk": (
        lambda v, resync: _blob(v, resync) + _empty_chunk(_blob(v, resync)[-33:-1]),
        lambda size, at: [(0, size)],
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


@pytest.mark.parametrize("access", [Access.WHOLE, Access.FORWARD])
def test_a_sealed_content_of_another_shape_breaks_the_link(access: Access) -> None:
    """The shape of a content record is a field rule at every version (P1-42)."""
    for version in (2, 3, 4):
        data = _file(version, "12", "f5f5", "80")
        wire = read_content(data, ContentCapacity(access=access), registry_version=3)
        (frame,) = wire.wire.segments[0].frames
        assert frame.link.state == "broken", version
        assert _findings(data, access) == [_FORBIDDEN], version


@pytest.mark.parametrize("access", [Access.WHOLE, Access.FORWARD])
def test_a_region_at_the_item_limit_runs_to_the_end_of_the_input(
    access: Access,
) -> None:
    """The candidates of a region that reaches the limit are not tested (P1 6.7)."""
    at = len(_header(3)) + 1
    data = _header(3) + b"\x1c" + encode_resync(Header(), offset=at)
    for limit, extents in ((2, [(0, at - 1)]), (3, [(0, at), (at, len(data) - at)])):
        record = read_result(
            data,
            ContentCapacity(access=access, items_per_read=limit),
            ReadDeclaration(registry_version=3),
        )
        assert isinstance(record, list)
        assert [(s[1], s[2]) for s in record[6][1]] == extents
        assert 20 not in [finding[0] for finding in record[6][2]]


# The storage of a sealed frame, then its finding at versions 2, 3 and 4, and the first
# version whose envelope passes with it. P8-19 judges the storage of such a frame only
# after its payload check (P8 7.2, step 1).
_SEALED_STORAGE = {
    "codec": (_CODEC_2, (_UNREGISTERED, _UNREGISTERED, _FORBIDDEN), 4),
    "tag 0": ("820000", (_UNREGISTERED, _UNREGISTERED, _UNREGISTERED), 5),
    "tag 3": ("820300", (_FORBIDDEN, _FORBIDDEN, _FORBIDDEN), 3),
    "tag 4": ("820400", (_UNREGISTERED, _UNREGISTERED, _FORBIDDEN), 4),
}


@pytest.mark.parametrize("access", [Access.WHOLE, Access.FORWARD])
@pytest.mark.parametrize("name", _SEALED_STORAGE)
def test_the_payload_of_a_sealed_frame_is_checked_whatever_its_storage(
    name: str, access: Access
) -> None:
    """The stored bytes are compared with length and digest alone (P8 7.2, step 1)."""
    storage, expected, passes = _SEALED_STORAGE[name]
    for version, finding in zip((2, 3, 4), expected, strict=True):
        for length, state, damage in (
            (None, "verified", []),
            (2, "damaged", [(13, 13)]),
        ):
            data = _file(version, "12", "f5f4", _SEALED_CONTENT, storage, length=length)
            read = read_content(
                data, ContentCapacity(access=access), registry_version=3
            )
            (frame,) = read.wire.segments[0].frames
            assert frame.payload.finish().state == state, (version, length)
            wanted = [] if damage and version >= passes else [finding]
            assert _findings(data, access) == wanted + damage, (version, length)


@pytest.mark.parametrize("access", [Access.WHOLE, Access.FORWARD])
def test_a_reader_of_version_1_checks_type_18_as_an_unknown_type(
    access: Access,
) -> None:
    """The container check of P8 7.2 needs a reader that holds the type (P1 3.3)."""
    for version, state in ((1, "damaged"), (2, "unchecked")):
        data = _file(version, "12", "f5f4", _SEALED_CONTENT, "820400")
        read = read_content(data, ContentCapacity(access=access), registry_version=1)
        (frame,) = read.wire.segments[0].frames
        assert frame.payload.finish().state == state, version


@pytest.mark.parametrize("access", [Access.WHOLE, Access.FORWARD])
def test_visible_counts_every_sealed_frame_that_is_not_folded(access: Access) -> None:
    """The count holds for every opener, version and stop (P7 R3, P8 7.2)."""

    def visible(data: bytes, reader: int = 3, items: int = 1 << 26) -> list:
        record = read_result(
            data,
            ContentCapacity(access=access, items_per_read=items),
            ReadDeclaration(registry_version=reader),
        )
        assert isinstance(record, list)
        return record[6][4]

    one, none = [2, 0, 1, 0], [1, 0]
    for version in (1, 2, 3, 4):
        sealed = _file(version, "12", "f5f4", _SEALED_CONTENT)
        header = _header(version, algorithm=7)
        assert visible(sealed) == one, version
        assert visible(header + sealed[len(header) :]) == one, version
        assert visible(sealed + b"\x80", items=2) == one, version
        assert visible(sealed, reader=1) == none, version

    # A resync item inside the complete item before the failing item leaves it an item;
    # one inside the failing item leaves a damaged region (P1-102). A type 18 fails the
    # framing test in a segment of version 1 only.
    for version, wanted in ((1, none), (2, one)):

        def build(offset: int, version: int = version) -> bytes:
            resync = encode_resync(Header(), offset=offset)
            frame = _file(version, "12", "f5f4", _SEALED_CONTENT, payload=resync)
            return frame + b"\x00"

        assert visible(build(build(0).find(RESYNC_PATTERN))) == wanted, version


@pytest.mark.parametrize("access", [Access.WHOLE, Access.FORWARD])
def test_findings_of_items_stand_before_those_of_later_steps(access: Access) -> None:
    """An unknown type and an offsets claim are judged by the step ITEMS (P7 1.4)."""
    data = _file(4, "1863", storage="820400")
    assert _findings(data, access) == [(6, None), (5, 1)]
    read = read_content(
        _file(3) + encode_offsets([1, 1]),
        ContentCapacity(access=access),
        registry_version=3,
    )
    (frame,) = read.wire.segments[0].frames
    records = (*frame_findings(read, 0, frame), *segment_findings(read, 0))
    assert [record.code for record in sort_findings(records)][:2] == [18, 17]


def test_findings_of_one_fold_step_stand_in_the_order_of_their_codes() -> None:
    """A missing value and a forward reference are both judged by FOLD (P7 R16)."""
    content = cbor2.dumps([0, [[7, 1], [4, 1]], 2, 1]).hex()
    payload = cbor2.dumps([[[7, [bytes(32)], [3]], [4, [9], [9], [9]]], []])
    data = _file(3, "01", "f5f4", content, payload=payload)
    assert [code for code, _ in _findings(data, Access.WHOLE)] == [19, 22]


@pytest.mark.parametrize("access", [Access.WHOLE, Access.FORWARD])
@pytest.mark.parametrize("version", [1, 2, 3])
def test_a_segment_that_holds_a_seal_has_no_canonical_form_and_no_index(
    version: int, access: Access
) -> None:
    """The rule holds at every version, and a faulty index keeps its fault (P8-28)."""
    header = len(_header(version))
    for content, reason in (("82015820" + "00" * 32, 10), ("80", 5)):
        index = _file(version, "0f", "f4f4", content)[header:]
        data = _file(version, "12", "f5f4", _SEALED_CONTENT, canonical="820201") + index
        (segment,) = _segments(data, access)
        assert [f[1][1] for f in segment[17] if f[0] == 7] == [10], reason
        assert segment[8] == 3
        frame = segment[16][1]
        assert [f[1][1] for f in frame[10] if f[0] == 7] == [reason]
        assert frame[8] == [3, 2]
        # The first difference is the sealed frame: the finding of the header is none
        # (P7-41). The header itself differs only at version 2.
        read = read_content(data, ContentCapacity(access=access), registry_version=3)
        violated = [f.position for f in read.findings if f.code == "canonical_violated"]
        placed = [0 if version == 2 else 1]
        assert violated == (placed if access is Access.WHOLE else [])


def test_a_blob_that_is_not_folded_names_no_unit() -> None:
    """A chunk that only an opaque blob names is unreferenced (P4-41)."""
    data = _file(3) + _file(3, "09", content="82" + _BLOB[2:] + _PLAIN)[11:]
    (segment,) = _segments(data, Access.WHOLE)
    chunk, blob = segment[16]
    assert 44 in [finding[0] for finding in chunk[10]]
    assert blob[8] == [3, 6]
