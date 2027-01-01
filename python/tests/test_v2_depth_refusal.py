# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""A payload with an item deeper than the nesting bound (P1 6.3a, P8 7.2 DEPTH).

A typed failure that is decided before the refusal point stands and leaves no refusal.
Otherwise a reader of registry version 3 refuses the frame, whatever version its segment
declares. Each case is read with both accesses and is stated on the read result.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass
from pathlib import Path

import cbor2
import pytest

from gts.v2._certification_wire import HEADER
from gts.v2._zstd import zstd_header
from gts.v2.access import Access
from gts.v2.content import ContentCapacity, read_content
from gts.v2.file_result import FoldState, OpaqueFold, UncheckedPayload
from gts.v2.findings import FINDING_CODES, REASON_CODES
from gts.v2.frame import _identifier, _payload_digest, _stored_check
from gts.v2.framing import (
    NESTING_LIMIT,
    ItemFramingError,
    depth_refusal,
    item_end,
)
from gts.v2.header import decode_header
from gts.v2.rebuild import unit_digest
from gts.v2.sealed import SealingInput, SegmentKey
from gts.v2.summary import check_summary_payload
from gts.v2.typed_file import FileResult, IncompleteVisibility, file_result
from gts.v2.writer import filler

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from state_release import _Segment, header  # noqa: E402

ZERO = "5820" + "00" * 32
OTHER = "5820" + "11" * 32
# A row frame of one folded quad.
QUADS, ONE_QUAD = "820101", "8481828101018182020181018101"
KEYS_CONTENT = "820100"
IRI = "http://www.w3.org/2001/XMLSchema#"
DEPTH = ("exceeds_capacity", "nesting_depth")
BROKEN = ("chain_break", None)
UNKNOWN_TYPE = ("unknown_enumeration_value", "unknown_frame_type")


def chain(levels: int) -> str:
    """`levels` arrays around a scalar, which stands `levels` below the first item."""
    return "81" * levels + "00"


def bindings(outer: str, inner: str) -> str:
    """One binding of a triple nested through its objects.

    Its deepest item stands at depth 1024, or at depth 1025 where `inner` is a blank
    node.
    """
    triples = "820383820100820100" * 509
    return "8182820383" + outer + "820100" + triples + inner + "8202" + ZERO


BLANK, TERM = "820282" + ZERO + "4162", "820100"
DEEP, INSIDE = bindings(TERM, BLANK), bindings(TERM, TERM)
# A graph tag that only a newer registry version can hold, before an item at depth 1025.
NEWER_ROWS = "8481828109" + chain(1023) + "8080"
# A graph run that is an empty array, before an item at depth 1025.
SHALLOW_ROWS = "848180" + chain(1023) + "8080"
DEEP_INDEX = "8681821863" + chain(1023) + "80808080"


def raw_block_frame(payload: bytes) -> bytes:
    """A `zstd` frame of `payload` in one raw block (P7 3.5)."""
    block = (len(payload) << 3 | 1).to_bytes(3, "little")
    return zstd_header(len(payload)) + block + payload


def malformed(reason: str) -> tuple[str, str]:
    return "malformed_value", reason


@dataclass(frozen=True)
class Clear:
    """A clear frame; the content and the payload are the hex of their CBOR."""

    kind: int
    content: str
    payload: str
    critical: bool | None = None
    transparent: bool | None = None
    target: int | None = None  # The ordinary position a stored reference names.
    broken: bool = False  # Whether another identifier than the computed one is stored.
    digest: bytes | None = None
    compressed: bool = False

    def after(self, previous: bytes) -> tuple[bytes, bytes]:
        payload = bytes.fromhex(self.payload)
        critical = self.kind < 14 or self.kind == 18
        fields = b"".join(
            (
                cbor2.dumps(self.kind),
                cbor2.dumps(critical if self.critical is None else self.critical),
                cbor2.dumps(
                    self.kind in (16, 23)
                    if self.transparent is None
                    else self.transparent
                ),
                bytes.fromhex(self.content),
                cbor2.dumps(len(payload)),
                cbor2.dumps(self.digest or _payload_digest(payload)),
            )
        )
        identifier = _identifier(previous, fields)
        storage, stored = [1], payload
        if self.target is not None:
            storage, stored = [3, self.target], b""
        elif self.compressed:
            stored = raw_block_frame(payload)
            storage = [2, 1, _stored_check(1, stored)]
        named = bytes([identifier[0] ^ self.broken]) + identifier[1:]
        tail = b"".join(cbor2.dumps(v) for v in (storage, stored, named, []))
        return b"\x8b\x02" + fields + tail, identifier


def encoded(version: int, *frames: Clear) -> bytes:
    data = bytearray(header(version))
    previous = decode_header(bytes(data)).identifier
    assert previous is not None
    for frame in frames:
        item, previous = frame.after(previous)
        data += item
    return bytes(data)


_CODES = {code: name for name, code in FINDING_CODES.items()}
_REASONS = {code: name for name, code in REASON_CODES.items()}


def results(
    data: bytes, reader: int = 3, *, sealing: SealingInput | None = None, **limits: int
) -> list[FileResult]:
    """The result of reading `data` with access `whole` and with access `forward`."""
    found = []
    for access in (Access.WHOLE, Access.FORWARD):
        capacity = ContentCapacity(access=access, **limits)
        read = read_content(
            data, capacity, registry_version=reader, sealing_input=sealing
        )
        file = file_result(read, data, capacity)
        assert isinstance(file, FileResult)
        found.append(file)
    return found


def reason_of(fold: FoldState) -> str | None:
    return fold.reason if isinstance(fold, OpaqueFold) else None


def check(
    data: bytes,
    at: int,
    state: str,
    opaque: str | None,
    want: list[tuple[str, str | None]],
    reader: int = 3,
    segment: int = 0,
    **reading: object,
) -> None:
    """Require the payload state, the opaque reason and the findings of one frame."""
    for file in results(data, reader, **reading):  # type: ignore[arg-type]
        frame = file.segments[segment].frames[at]
        listed = [
            (_CODES[f.code], None if f.reason is None else _REASONS[f.reason])
            for f in frame.findings
        ]
        ignored = ("uncommitted_tail", "forward_reference", "missing_dependency")
        assert [f for f in listed if f[0] not in ignored] == want
        payload = frame.result.payload
        payload = "unchecked" if isinstance(payload, UncheckedPayload) else payload
        assert (payload, reason_of(frame.result.fold)) == (state, opaque)
        for finding, named in zip(frame.findings, listed, strict=True):
            if named == DEPTH:
                assert finding.position == frame.result.position
                assert finding.offset == frame.result.offset
                assert finding.length == frame.result.length
                assert finding.count == NESTING_LIMIT + 1


_CHAIN = chain(1023)
_ID_BASE = "8407818201010101"


@pytest.mark.parametrize(
    "version, kind, content, payload, reason",
    [
        (3, 1, _ID_BASE, "828180" + _CHAIN, "inconsistent_counts"),
        (4, 1, _ID_BASE, "828180" + _CHAIN, "inconsistent_counts"),
        # The base is judged against the count of the terms before the frame, and a term
        # kind of a newer version in the payload is no failure of its own.
        (4, 1, _ID_BASE, "8281" + "8209" + _CHAIN + "80", "inconsistent_counts"),
        (3, 3, QUADS, "838180" + _CHAIN + "80", "wrong_length"),
        (3, 4, QUADS, "858180" + _CHAIN + "808080", "wrong_length"),
        (3, 5, "8101", "818260" + _CHAIN, "wrong_type"),
        (3, 10, "84" + ZERO + "0582030001", "81" + _CHAIN, "unregistered_value"),
        (3, 10, "84" + ZERO + "02810102", "8280" + _CHAIN, "wrong_length"),
        (3, 11, "83" + ZERO + "0101", "8280" + _CHAIN, "wrong_length"),
        (3, 13, "820100", "828180" + _CHAIN, "wrong_length"),
        # The role of a snapshot is judged before its body, and the body is any item.
        (3, 19, "80", "8200" + _CHAIN, "unregistered_value"),
        (4, 19, "80", "8204" + _CHAIN, "unregistered_value"),
        (3, 19, "80", "820182a0" + _CHAIN, "wrong_type"),
        # A summary of no frame, of a later one, and one of a wrong payload.
        (3, 22, "820000", "81" + chain(1100), "out_of_range"),
        (3, 22, "820001", "81" + chain(1100), "out_of_range"),
        (3, 24, "8102", "81" + _CHAIN, "out_of_range"),
        (3, 24, "8101", "81" + _CHAIN, "wrong_length"),
        (3, 24, "8101", "8f" + _CHAIN, "wrong_type"),
        (
            3,
            25,
            "860081018201" + ZERO + "010901",
            "81" + _CHAIN,
            "unregistered_value",
        ),
        # The rule that one keys frame names a sealed frame does not hide the grammar,
        # which goes on past a cipher and a suite that the reader does not hold (P8-59).
        (3, 17, KEYS_CONTENT, "8281" + chain(1100), "wrong_length"),
        (4, 17, "820100", "828183" + ZERO + "09" + _CHAIN + "80", "wrong_type"),
        (4, 17, "820001", "8280818509" + _CHAIN + "404040", "wrong_type"),
        (3, 17, "820000", "8281" + chain(1100), "out_of_range"),
        # The byte after the one item of the payload stands before the refusal point.
        (3, 2, QUADS, ONE_QUAD + chain(1024), "wrong_length"),
    ],
)
def test_a_typed_failure_before_the_refusal_point_stands(
    version: int, kind: int, content: str, payload: str, reason: str
) -> None:
    assert depth_refusal(bytes.fromhex(payload)) is not None
    data = encoded(version, Clear(kind, content, payload))
    check(data, 0, "verified", "malformed", [malformed(reason)])


def test_a_summary_payload_failure_stands_after_an_admitted_interval() -> None:
    quad = Clear(2, QUADS, ONE_QUAD)
    summary = Clear(22, "820001", "8180" + chain(1100))
    data = encoded(3, quad, summary)
    check(data, 1, "verified", "malformed", [malformed("wrong_length")])


def carrier(payload: str) -> bytes:
    """A certification in its place: after the minimal header of a second segment."""
    previous = decode_header(HEADER).identifier
    assert previous is not None
    item, _ = Clear(20, "80", payload).after(previous)
    return header(3) + HEADER + item


def check_carrier(payload: str, reason: str) -> None:
    check(
        carrier(payload),
        0,
        "verified",
        "malformed",
        [malformed(reason)],
        segment=1,
    )


def test_the_placement_of_a_certification_is_judged_before_its_payload() -> None:
    """No payload byte decides the placement, the first check of P11 1.1."""
    data = encoded(3, Clear(20, "80", chain(1100)))
    check(data, 0, "verified", "malformed", [malformed("forbidden_combination")])


@pytest.mark.parametrize("tail", ("", "00", "a0", "f6", "1801"))
def test_no_byte_after_the_refusal_point_decides_a_certification(tail: str) -> None:
    """The record has four elements, so its first byte decides (P11 1.1)."""
    check_carrier("81" * 1100 + (tail or "00"), "wrong_length")


def test_a_certification_is_judged_in_the_order_of_its_bytes() -> None:
    # A statement of the wrong type stands before a map and before a trailing byte.
    check_carrier("8400a0810180" + "00", "wrong_type")
    # The size limit is judged before the payload is parsed.
    check_carrier("00" * ((1 << 20) + 1), "out_of_range")


@pytest.mark.parametrize("version", (3, 4))
@pytest.mark.parametrize("member", ("8100", "820000", "8103", "83030000"))
@pytest.mark.parametrize("payload", (chain(1101), "80"))
def test_an_option_tag_of_a_string_index_is_judged_by_its_part(
    version: int, member: str, payload: str
) -> None:
    """The envelope check judges the shape, so the link holds (P1 3.1 and 5.1)."""
    content = "8600" + member + "8201" + ZERO + "010101"
    data = encoded(version, Clear(25, content, payload))
    if version == 3 or member in ("8100", "820000"):
        check(data, 0, "verified", "malformed", [malformed("unregistered_value")])
    elif payload == "80":
        # A tag of a newer version is unknown (P1 2.7 and P2-62).
        check(data, 0, "verified", "unknown_frame_type", [UNKNOWN_TYPE])
    else:
        check(data, 0, "unchecked", "exceeds_capacity", [DEPTH])
    for file in results(data):
        assert file.segments[0].frames[0].result.link == "linked"


STOP = Clear(2, "820901", ONE_QUAD)
KEYS = Clear(17, KEYS_CONTENT, "828183" + OTHER + "014080")


@pytest.mark.parametrize(
    "version, at, frames, opaque, want",
    [
        (3, 0, [Clear(19, "80", "8201" + _CHAIN)], "exceeds_capacity", [DEPTH]),
        (3, 0, [Clear(6, "8101", DEEP)], "exceeds_capacity", [DEPTH]),
        (
            3,
            0,
            [Clear(6, "8101", DEEP, compressed=True)],
            "exceeds_capacity",
            [DEPTH],
        ),
        # A value of a newer version in the payload or in a summary entry is no failure.
        (
            4,
            0,
            [Clear(2, QUADS, "84818281098280" + chain(1022) + "8080")],
            "exceeds_capacity",
            [DEPTH],
        ),
        (
            4,
            1,
            [Clear(2, QUADS, ONE_QUAD), Clear(22, "820001", "81830901" + chain(1022))],
            "exceeds_capacity",
            [DEPTH],
        ),
        # The content of a frame with a broken link is not judged.
        (
            4,
            0,
            [Clear(2, "820100", NEWER_ROWS, broken=True)],
            "chain_break",
            [BROKEN, DEPTH],
        ),
        (
            3,
            0,
            [Clear(2, QUADS, SHALLOW_ROWS, broken=True)],
            "chain_break",
            [BROKEN, DEPTH],
        ),
        (
            3,
            0,
            [Clear(17, KEYS_CONTENT, "8281" + chain(1100), broken=True)],
            "chain_break",
            [BROKEN, DEPTH],
        ),
        # The reader holds the type of a source index (P2-58), so it is not unknown.
        (
            3,
            0,
            [Clear(26, "850101010001", chain(1024), broken=True)],
            "chain_break",
            [BROKEN, DEPTH],
        ),
        (
            4,
            1,
            [STOP, Clear(26, "850101010001", chain(1024))],
            "stopped",
            [DEPTH],
        ),
        # Neither is that of a frame whose envelope breaks a field rule.
        (
            3,
            0,
            [Clear(2, QUADS, SHALLOW_ROWS, critical=False)],
            "malformed",
            [malformed("forbidden_combination"), DEPTH],
        ),
        (
            3,
            0,
            [Clear(17, KEYS_CONTENT, "81" + chain(1024), critical=True)],
            "malformed",
            [malformed("forbidden_combination"), DEPTH],
        ),
        (
            3,
            0,
            [Clear(19, "80", "8200" + _CHAIN, critical=True)],
            "malformed",
            [malformed("forbidden_combination"), DEPTH],
        ),
        (
            2,
            0,
            [Clear(22, "820000", chain(1024))],
            "malformed",
            [malformed("forbidden_combination"), DEPTH],
        ),
        (
            3,
            0,
            [Clear(19, "8100", "8201" + _CHAIN)],
            "malformed",
            [malformed("wrong_length"), DEPTH],
        ),
        (
            3,
            0,
            [Clear(24, "80", "81" + chain(1024))],
            "malformed",
            [malformed("wrong_length"), DEPTH],
        ),
        # After the fold has stopped only an index is judged, and not for a type code.
        (4, 1, [STOP, Clear(2, QUADS, SHALLOW_ROWS)], "stopped", [DEPTH]),
        (
            4,
            1,
            [STOP, Clear(15, "8201" + ZERO, "868081828209" + _CHAIN + "80808080")],
            "stopped",
            [DEPTH],
        ),
        # The refusal and the rule of P8-28 stand together.
        (
            4,
            1,
            [KEYS, Clear(15, "8201" + ZERO, DEEP_INDEX)],
            "malformed",
            [DEPTH, malformed("forbidden_combination")],
        ),
        (
            4,
            0,
            [Clear(15, "8200" + ZERO, DEEP_INDEX), KEYS],
            "malformed",
            [DEPTH, malformed("forbidden_combination")],
        ),
    ],
)
def test_a_refusal_stands_where_no_typed_finding_of_the_payload_is_made(
    version: int,
    at: int,
    frames: list[Clear],
    opaque: str,
    want: list[tuple[str, str | None]],
) -> None:
    check(encoded(version, *frames), at, "unchecked", opaque, want)


def test_an_index_after_a_stop_keeps_its_shallow_failure() -> None:
    index = Clear(15, "8201" + ZERO, "8681" + "8180" + _CHAIN)
    data = encoded(4, STOP, index)
    check(data, 1, "verified", "malformed", [malformed("wrong_length")])


def test_a_reference_has_the_outcome_that_its_target_has_in_the_end() -> None:
    refused = Clear(6, "8101", DEEP)
    # The refusal of the target stands, and the reference repeats no finding of it.
    data = encoded(3, refused, Clear(6, "8101", DEEP, target=0))
    check(data, 0, "unchecked", "exceeds_capacity", [DEPTH])
    check(data, 1, "unchecked", "exceeds_capacity", [])
    # The target is malformed, so the reference has a verified payload of its own.
    rows = Clear(2, QUADS, SHALLOW_ROWS)
    data = encoded(3, rows, Clear(2, QUADS, SHALLOW_ROWS, target=0))
    for at in (0, 1):
        check(data, at, "verified", "malformed", [malformed("wrong_length")])
    # The content record of the target alone is malformed: the reference is refused for
    # the depth of its own payload, and has the finding.
    target = Clear(2, "820100", NEWER_ROWS)
    data = encoded(4, target, Clear(2, QUADS, NEWER_ROWS, target=0))
    check(data, 0, "verified", "malformed", [malformed("out_of_range")])
    check(data, 1, "unchecked", "exceeds_capacity", [DEPTH])


def test_a_reference_to_an_unknown_codec_repeats_no_finding() -> None:
    body = encoded(4, Clear(6, "8101", DEEP))
    opener = len(header(4))
    # Storage form 2 with the codec 9 and its stored check.
    stored = b"unread"
    fields_end = body.rindex(b"\x81\x01" + cbor2.dumps(bytes.fromhex(DEEP)))
    identifier = _identifier(
        decode_header(header(4)).identifier or b"", body[opener + 2 : fields_end]
    )
    target = body[:fields_end] + b"".join(
        cbor2.dumps(v)
        for v in ([2, 9, _stored_check(9, stored)], stored, identifier, [])
    )
    reference, _ = Clear(6, "8101", DEEP, target=0).after(identifier)
    data = target + reference
    codec = ("unknown_enumeration_value", "unknown_codec")
    check(data, 0, "unchecked", "unknown_codec", [codec])
    check(data, 1, "unchecked", "unknown_codec", [])


def test_a_payload_without_a_refusal_keeps_its_outcome() -> None:
    # An entry that hides one binding holds its term at depth 4, so the blank node of
    # the innermost triple ends at depth 1024.
    nested = "820383820100820100" * 508 + "820383" + BLANK + TERM * 2
    hidden = "81820882" + nested + "8202" + ZERO
    assert depth_refusal(bytes.fromhex(hidden), NESTING_LIMIT - 1) is not None
    check(encoded(3, Clear(7, "8101", hidden)), 0, "verified", None, [])
    damaged = Clear(6, "8101", DEEP, digest=bytes(32))
    want = [("damaged_frame", "payload_digest")]
    check(encoded(3, damaged), 0, "damaged", "damaged", want)


def test_a_healed_frame_is_judged_before_its_refusal() -> None:
    first = Clear(2, QUADS, SHALLOW_ROWS, broken=True)
    data = encoded(3, first, Clear(2, QUADS, ONE_QUAD))
    want = [("healed_link", None), malformed("wrong_length")]
    check(data, 0, "verified", "malformed", want)


# The frame types whose decoded payload is one CBOR record or list.
_CBOR_TYPES = {1, 2, 3, 4, 5, 6, 7, 10, 11, 13, 15, 17, 19, 20, 21, 22, 24, 25, 26}
_CONTENTS = {
    1: "8400818201010101",
    2: QUADS,
    3: QUADS,
    4: QUADS,
    5: "8101",
    6: "8101",
    7: "8101",
    8: "81" + ZERO,
    9: "82" + ZERO + "8101",
    10: "84" + ZERO + "05810102",
    11: "83" + ZERO + "0501",
    12: "838201" + ZERO + "058101",
    13: "820101",
    14: "8200" + ZERO,
    15: "8200" + ZERO,
    17: KEYS_CONTENT,
    18: "8200" + ZERO,
    19: "80",
    20: "80",
    21: "8200" + ZERO,
    22: "820001",
    23: "8601" + ZERO + "828201" + ZERO + "01000001",
    24: "8101",
    25: "860081018201" + ZERO + "010101",
    26: "850101010001",
    27: "80",
}


@pytest.mark.parametrize("kind", _CONTENTS)
def test_only_a_reader_of_version_3_refuses_and_only_a_payload_that_is_cbor(
    kind: int,
) -> None:
    """The version that the reader declares, and not that of the segment, decides."""
    # A broken link leaves the content unjudged, so the refusal has no other outcome.
    frame = Clear(kind, _CONTENTS[kind], chain(1024), broken=True)
    for version in (1, 2, 3):
        for reader in (1, 2, 3):
            for file in results(encoded(version, frame), reader):
                refused = [
                    f
                    for f in file.segments[0].frames[0].findings
                    if f.reason == REASON_CODES["nesting_depth"]
                ]
                assert len(refused) == (reader == 3 and kind in _CBOR_TYPES)


@pytest.mark.parametrize("version", (1, 2, 3))
def test_the_reader_version_bounds_the_wire_framing_of_every_segment(
    version: int,
) -> None:
    opener = header(version)
    # The item is an array of two whose second element is not reached.
    data = opener + b"\x82" + bytes.fromhex(_CHAIN) + b"\x00"
    for reader in (1, 2, 3):
        for file in results(data, reader):
            depth = [
                (f.position, f.subject, f.offset, f.length, f.count)
                for f in file.findings
                if f.reason == REASON_CODES["nesting_depth"]
            ]
            refusal = (None, None, len(opener) + 1024, 1, NESTING_LIMIT + 1)
            assert depth == ([refusal] if reader == 3 else [])


def _seed_entry(kind: str) -> str:
    return "8302" + kind + "840801480000000000000000" + "4100"


@pytest.mark.parametrize(
    "version, payload, want",
    [
        # The kind is the tag of the entry: it is judged before the entry's length.
        (4, "81820900", UNKNOWN_TYPE),
        (3, "81820900", malformed("unregistered_value")),
        (3, "81820100", malformed("wrong_length")),
        (3, "8180", malformed("wrong_length")),
        (3, "8183090180", malformed("unregistered_value")),
        (3, "82" + _seed_entry("01") * 2, malformed("unordered_or_repeated")),
    ],
)
def test_the_kind_of_a_summary_entry_is_read_before_its_length(
    version: int, payload: str, want: tuple[str, str]
) -> None:
    data = encoded(version, Clear(2, QUADS, ONE_QUAD), Clear(22, "820001", payload))
    opaque = "malformed" if want[0] == "malformed_value" else "unknown_frame_type"
    check(data, 1, "verified", opaque, [want])


def test_the_size_limit_of_a_summary_payload_is_that_of_the_whole_payload() -> None:
    with pytest.raises(ValueError, match="out_of_range"):
        check_summary_payload(b"\x81", 65537)
    data = encoded(
        3, Clear(2, QUADS, ONE_QUAD), Clear(22, "820001", "81" + chain(70000))
    )
    check(data, 1, "verified", "malformed", [malformed("out_of_range")])


@pytest.mark.parametrize("algorithm, length", ((1, 32), (2, 48)))
def test_the_digest_length_of_a_state_page_pin_is_that_of_its_algorithm(
    algorithm: int, length: int
) -> None:
    """The text gives a length to the digests of algorithm 1 alone."""
    pin = f"8282{algorithm:02x}" + cbor2.dumps(bytes(length)).hex() + "01"
    content = "8601" + ZERO + pin + "000009"
    data = encoded(3, Clear(23, content, "00" * 9))
    if algorithm == 1:
        check(data, 0, "verified", None, [])
    else:
        want = [malformed("unregistered_value")]
        check(data, 0, "verified", "malformed", want)


def test_a_state_page_with_a_broken_link_has_a_result() -> None:
    content = "8601" + ZERO + "828201" + ZERO + "01000009"
    data = encoded(3, Clear(23, content, "00" * 9, broken=True))
    for file in results(data):
        assert file.segments[0].frames[0].result.link == "broken"


KEY = SegmentKey(bytes([1]) + bytes(31), bytes([2]) + bytes(31))
HELD = SealingInput(segment_keys=(KEY,))


def sealed(version: int, inner: bytes) -> bytes:
    """A segment of a keys frame, a sealed frame of `inner` and a blob frame."""
    segment = _Segment(KEY, b"", version)
    segment.put(17, [1, 0], cbor2.dumps([[[KEY.key_id, 1, b""]], []]))
    segment.seal_encoded(inner)
    segment.put(8, [unit_digest(b"a")], b"a")
    return bytes(segment.data)


def inner_record(
    kind: int,
    content: str,
    payload: str,
    *,
    digest: bytes | None = None,
) -> bytes:
    decoded = bytes.fromhex(payload)
    return b"".join(
        (
            b"\x86",
            cbor2.dumps(kind),
            bytes.fromhex(content),
            cbor2.dumps(len(decoded)),
            cbor2.dumps(digest or _payload_digest(decoded)),
            b"\x81\x01",
            cbor2.dumps(decoded),
        )
    )


@pytest.mark.parametrize(
    "version, reader, kind, content, payload, opaque, want",
    [
        # The record: its content stands at depth 2.
        (
            4,
            3,
            12,
            chain(1022),
            "80",
            "unsupported_critical",
            ("unsupported_critical", None),
        ),
        (4, 3, 12, chain(1023), "80", "exceeds_capacity", DEPTH),
        (3, 3, 6, chain(1100), "80", "malformed", malformed("wrong_type")),
        (
            3,
            3,
            8,
            "83820240008203" + chain(1100),
            "",
            "exceeds_capacity",
            DEPTH,
        ),
        # The decoded payload.
        (3, 3, 6, "8101", INSIDE, "malformed", malformed("forbidden_combination")),
        (3, 3, 6, "8101", DEEP, "exceeds_capacity", DEPTH),
        (2, 3, 6, "8101", DEEP, "exceeds_capacity", DEPTH),
        (2, 2, 6, "8101", DEEP, None, None),
        (3, 3, 11, "80", "8201" + _CHAIN, "exceeds_capacity", DEPTH),
        (
            3,
            3,
            6,
            "8102",
            "8280" + chain(1100),
            "malformed",
            malformed("wrong_length"),
        ),
        (4, 3, 2, "820100", NEWER_ROWS, "malformed", malformed("out_of_range")),
        (
            4,
            3,
            1,
            _ID_BASE,
            "828180" + chain(1100),
            "malformed",
            malformed("inconsistent_counts"),
        ),
        (
            3,
            3,
            10,
            "820001",
            "81" + chain(1100),
            "malformed",
            malformed("wrong_length"),
        ),
    ],
)
def test_the_two_roots_of_a_sealed_frame_are_bounded_on_their_own(
    version: int,
    reader: int,
    kind: int,
    content: str,
    payload: str,
    opaque: str | None,
    want: tuple[str, str | None] | None,
) -> None:
    data = sealed(version, inner_record(kind, content, payload))
    state = "unchecked" if want == DEPTH else "verified"
    check(data, 1, state, opaque, [] if want is None else [want], reader, sealing=HELD)
    after = "stopped" if opaque == "unsupported_critical" else None
    for file in results(data, reader, sealing=HELD):
        assert reason_of(file.segments[0].frames[2].result.fold) == after
        visible = file.visible
        unopened = (
            visible.unopened_sealed if isinstance(visible, IncompleteVisibility) else 0
        )
        assert unopened == (opaque is not None)


def test_a_refusal_counts_no_failed_opening_and_leaves_the_segment_unchecked() -> None:
    data = sealed(3, inner_record(6, "8101", DEEP))
    for file in results(data, sealing=HELD):
        assert file.segments[0].result.integrity == "intact_unchecked"


def test_a_damaged_inner_payload_is_not_judged_for_its_depth() -> None:
    data = sealed(3, inner_record(6, "8101", DEEP, digest=bytes([1]) * 32))
    want = [("damaged_frame", "payload_digest")]
    check(data, 1, "damaged", "damaged", want, sealing=HELD)


@pytest.mark.parametrize(
    "limit, reason",
    (
        ("decoded_bytes_per_frame", "decoded_size"),
        ("decoded_bytes_per_read", "total_decoded"),
    ),
)
def test_an_inner_payload_above_the_capacity_leaves_the_segment_unchecked(
    limit: str, reason: str
) -> None:
    # The declared length decides at step 9 before the stored bytes are decoded.
    record = "8606" + "8101" + "1a00100000" + ZERO + "820201" + "4100"
    data = sealed(3, bytes.fromhex(record))
    reading = {"sealing": HELD, limit: 1 << 16}
    want = [("exceeds_capacity", reason)]
    check(data, 1, "unchecked", "exceeds_capacity", want, **reading)
    for file in results(data, **reading):
        assert file.segments[0].result.integrity == "intact_unchecked"


@pytest.mark.parametrize(
    "version, reader, record, reason",
    [
        # The record is judged in the order of its bytes up to its first item too deep.
        (3, 3, "8606821801818181" + chain(1100), "wrong_length"),
        # A storage tag that the reader does not hold ends no judgement (P8-32).
        (
            4,
            3,
            "8606810101" + ZERO + "820900" + chain(1100),
            "wrong_type",
        ),
        # A stored_reference stands in no sealed frame (P1-40b).
        (3, 3, "8606810101" + ZERO + "82030040", "forbidden_combination"),
        (2, 2, "8606810101" + ZERO + "82030040", "unregistered_value"),
        # The type 11 belongs to registry version 3 (P8 6.8, P2-57).
        (2, 3, "860b8000" + ZERO + "810140", "forbidden_combination"),
        (2, 2, "860b8000" + ZERO + "810140", "unregistered_value"),
        (3, 3, "860c8000" + ZERO + "810140", "unregistered_value"),
        (3, 3, "860b810000" + ZERO + "810140", "wrong_length"),
        # A compressed snapshot is refused at step 8: its bytes are no zstd frame, and
        # no decoding reports that (P8-66).
        (3, 3, "860b8001" + ZERO + "820201" + "4100", "forbidden_combination"),
        (4, 3, "860b8001" + ZERO + "820209" + "4100", "forbidden_combination"),
        # A compressed payload has a decoded length of at least 1 (P1-35).
        (3, 3, "8606810100" + ZERO + "820201" + "40", "forbidden_combination"),
        (2, 2, "8606810100" + ZERO + "820201" + "40", "forbidden_combination"),
    ],
)
def test_an_inner_record_is_judged_in_the_order_of_its_bytes(
    version: int, reader: int, record: str, reason: str
) -> None:
    data = sealed(version, bytes.fromhex(record))
    want = [malformed(reason)]
    check(data, 1, "verified", "malformed", want, reader, sealing=HELD)


def test_the_padding_is_judged_before_the_length_of_a_compressed_payload() -> None:
    # The byte after the item is no zero, and one byte more than the padding needs.
    record = bytes.fromhex("8606810100" + ZERO + "820201" + "40") + b"\x01" * 9
    data = sealed(3, record)
    want = [malformed("padding")]
    check(data, 1, "verified", "malformed", want, sealing=HELD)


def test_a_sealed_snapshot_is_folded_and_its_role_is_judged() -> None:
    data = sealed(3, inner_record(11, "80", "820180"))
    check(data, 1, "verified", None, [], sealing=HELD)
    data = sealed(3, inner_record(11, "80", "8204" + _CHAIN))
    want = [malformed("unregistered_value")]
    check(data, 1, "verified", "malformed", want, sealing=HELD)


def test_a_filler_writes_no_item_deeper_than_the_bound() -> None:
    open_at_limit = b"\x00" + b"\x81" * (NESTING_LIMIT - 1)
    assert filler(open_at_limit, 1) == b"\x00"
    assert filler(open_at_limit + b"\x81", 1) is None


def test_a_break_at_the_bound_closes_its_enclosure_and_is_no_item() -> None:
    outer = b"\x81" * (NESTING_LIMIT - 1)
    closed = outer + b"\x9f\xff"
    assert item_end(closed, 0, NESTING_LIMIT) == len(closed)
    # In an array of definite length the byte stands where an item is due.
    with pytest.raises(ItemFramingError) as error:
        item_end(outer + b"\x81\xff", 0, NESTING_LIMIT)
    assert (error.value.reason, error.value.examined_end) == (
        "nesting_depth",
        NESTING_LIMIT,
    )


def test_a_clear_frame_after_a_sealed_frame_settles_its_refusal() -> None:
    """A forward read decides the payloads after a sealed frame as the fold arrives."""
    segment = _Segment(KEY, b"", 3)
    segment.put(17, [1, 0], cbor2.dumps([[[KEY.key_id, 1, b""]], []]))
    segment.seal_encoded(inner_record(6, "8101", DEEP))
    segment.put(2, [1, 1], bytes.fromhex(SHALLOW_ROWS))
    segment.put(6, [1], bytes.fromhex(DEEP))
    data = bytes(segment.data)
    # The next segment has a frame of each outcome of its own.
    rows = Clear(2, QUADS, SHALLOW_ROWS)
    data += encoded(3, rows, Clear(6, "8101", DEEP))
    refused, failed = ("unchecked", [DEPTH]), ("verified", [malformed("wrong_length")])
    for file in results(data, sealing=HELD):
        for at, frames in enumerate(([refused, failed, refused], [failed, refused])):
            for frame, (state, want) in zip(
                file.segments[at].frames[-len(frames) :], frames, strict=True
            ):
                payload = frame.result.payload
                assert isinstance(payload, UncheckedPayload) == (state == "unchecked")
                assert [
                    (_CODES[f.code], _REASONS[f.reason])
                    for f in frame.findings
                    if f.reason is not None
                ] == want


@pytest.mark.parametrize(
    "plain",
    ("1c", "ff", "861c", "86ff", "bf00ff", "5f00", "8618021c", "861802"),
)
def test_a_sealed_plaintext_of_no_complete_item_is_of_the_wrong_length(
    plain: str,
) -> None:
    """The case stands before the order of the bytes (P8 7.2, step 8)."""
    data = sealed(3, bytes.fromhex(plain))
    for file in results(data, sealing=HELD):
        frame = file.segments[0].frames[1]
        found = [(_CODES[f.code], _REASONS.get(f.reason or 0)) for f in frame.findings]
        assert [f for f in found if f[0] == "malformed_value"] == [
            malformed("wrong_length")
        ]
        assert reason_of(frame.result.fold) == "malformed"


@pytest.mark.parametrize(
    "frame, opaque, want",
    [
        (
            Clear(99, "a0", "80", critical=True),
            "malformed",
            [("unsupported_critical", 4), ("malformed_value", 4)],
        ),
        (
            Clear(99, "80", "80", critical=True, broken=True),
            "chain_break",
            [("unsupported_critical", 4), ("chain_break", 5)],
        ),
        (
            Clear(99, "80", "80", critical=True, digest=bytes(32)),
            "damaged",
            [("unsupported_critical", 4), ("damaged_frame", 7)],
        ),
        # An unknown value of the content is judged at CONTENT.
        (STOP, "unsupported_critical", [("unsupported_critical", 11)]),
    ],
)
def test_an_unknown_critical_type_is_judged_at_the_items_step(
    frame: Clear, opaque: str, want: list[tuple[str, int]]
) -> None:
    """The step of a finding orders the list of its frame (P7 1.4 and R4)."""
    for file in results(encoded(4, frame)):
        read = file.segments[0].frames[0]
        found = [(_CODES[f.code], f.step) for f in read.findings]
        assert [f for f in found if f[0] != "uncommitted_tail"] == want
        assert reason_of(read.result.fold) == opaque


GOOD = Clear(2, QUADS, ONE_QUAD)


@pytest.mark.parametrize(
    "at, frames, step",
    [
        # A string index with an option tag of a newer version.
        (
            0,
            [Clear(25, "860081038201" + ZERO + "010101", "80", broken=True), GOOD],
            11,
        ),
        (1, [GOOD, Clear(22, "820001", "81820900", broken=True), GOOD], 11),
        (0, [Clear(24, "8102", "80", broken=True), GOOD], 11),
        (
            0,
            [Clear(15, "8200" + ZERO, "8680818282090080808080", broken=True), GOOD],
            11,
        ),
        # The type of an envelope is judged at ITEMS.
        (0, [Clear(99, "80", "80", critical=False, broken=True), GOOD], 4),
    ],
)
def test_an_unknown_value_is_ordered_by_the_step_that_judges_it(
    at: int, frames: list[Clear], step: int
) -> None:
    """A healing stands at LINKS, between ITEMS and CONTENT (P7 1.4)."""
    for file in results(encoded(4, *frames)):
        read = file.segments[0].frames[at]
        found = [(_CODES[f.code], f.step) for f in read.findings]
        unknown = ("unknown_enumeration_value", step)
        assert [f for f in found if f[0] != "uncommitted_tail"] == sorted(
            [("healed_link", 5), unknown], key=lambda f: f[1]
        )
        assert read.result.link == "healed"
        assert reason_of(read.result.fold) == "unknown_frame_type"
