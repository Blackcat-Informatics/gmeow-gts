# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""The generic reader checks of a certification carrier (P11 1.1).

They judge the placement of the carrier and the fields of its payload. They parse no
DER and verify no signature, which only a certification operation does.
"""

from ._certification_wire import HEADER, MAX_CRLS, MAX_PAYLOAD
from ._content import ContentError
from ._decode import _Decoder
from .frame import Frame
from .reader import WireFrame, WireSegment

_DOMAIN = "gts2 certification"
_COMMIT = 14
_DIGEST = 64
_ARCHIVE = 32
_ARCHIVAL = 2


def check_certification(
    data: bytes,
    segment: WireSegment,
    frame: WireFrame,
    payload: bytes | memoryview,
    *,
    open_end: bool,
) -> None:
    """Raise `ContentError` for the first violation in the order of P11 1.1.

    `open_end` is whether more items can still arrive in the segment. The closing commit
    is then judged only once an item stands in its place.
    """
    opener = segment.items[0]
    if (
        not opener.offset
        or data[opener.offset : opener.end] != HEADER
        or frame.position != 1
    ):
        raise ContentError("forbidden_combination", 0)
    if len(payload) > MAX_PAYLOAD:
        raise ContentError("out_of_range", 0)
    _check_payload(payload, opener.offset)
    if not (open_end and len(segment.items) == 2) and not _closes(segment):
        raise ContentError("forbidden_combination", 0)


def _closes(segment: WireSegment) -> bool:
    """Return whether a plain unsigned commit of count one ends the segment (step 4)."""
    if len(segment.items) != 3 or len(segment.frames) != 2:
        return False
    commit = segment.frames[1].envelope
    if not isinstance(commit, Frame) or commit.frame_type != _COMMIT:
        return False
    content = _Decoder(commit.content, 0, ContentError)
    content.record(2)
    return content.uint() == 1 and commit.storage is None and not commit.signatures


def _check_payload(payload: bytes | memoryview, header: int) -> None:
    fields = _Decoder(payload, 0, ContentError)
    fields.record(4)
    policy, signers = _check_statement(fields.bytes(), header)
    offset = fields.offset
    if fields.array() != signers:
        raise ContentError("inconsistent_counts", offset)
    for _ in range(signers):
        fields.bytes()
    offset = fields.offset
    if (fields.option(fields.bytes) is not None) != (policy == _ARCHIVAL):
        raise ContentError("forbidden_combination", offset)
    offset = fields.offset
    crls = fields.array()
    if crls > MAX_CRLS:
        raise ContentError("out_of_range", offset)
    if crls and policy != _ARCHIVAL:
        raise ContentError("inconsistent_counts", offset)
    for _ in range(crls):
        fields.bytes()
    if fields.offset != len(payload):
        raise ContentError("wrong_length", fields.offset)


def _check_statement(statement: memoryview, header: int) -> tuple[int, int]:
    """Check the embedded statement; return its policy and its count of signers."""
    fields = _Decoder(statement, 0, ContentError)
    fields.record(10)
    if fields.text_value() != _DOMAIN:
        raise ContentError("forbidden_combination", 0)
    fields.uint(minimum=1, maximum=1)
    policy = fields.uint(minimum=1, maximum=_ARCHIVAL, reason="unregistered_value")
    fields.bytes(_ARCHIVE)
    offset = fields.offset
    if not 1 <= len(fields.text_value().encode()) <= 255:
        raise ContentError("out_of_range", offset)
    offset = fields.offset
    sequence = fields.uint(minimum=1)
    if policy != _ARCHIVAL and sequence != 1:
        raise ContentError("forbidden_combination", offset)
    offset = fields.offset
    previous = fields.option(lambda: _check_previous(fields, header))
    if (previous is not None) != (sequence > 1):
        raise ContentError("forbidden_combination", offset)
    offset = fields.offset
    if fields.uint() != header:
        raise ContentError("inconsistent_counts", offset)
    _check_rows(fields, policy)
    _check_rows(fields, policy)
    if fields.offset != len(statement):
        raise ContentError("wrong_length", fields.offset)
    return policy, policy


def _check_previous(fields: _Decoder, header: int) -> bool:
    fields.record(4)
    start = fields.uint()
    offset = fields.offset
    if start + fields.uint(minimum=1) > header:
        raise ContentError("out_of_range", offset)
    fields.bytes(_DIGEST)
    fields.bytes(_DIGEST)
    return True


def _check_rows(fields: _Decoder, policy: int) -> None:
    """Check hash or signer rows: 1 under policy 1, then 1 and 2 under policy 2."""
    start = fields.offset
    count = fields.array()
    last = 0
    codes = 0
    for _ in range(count):
        fields.record(2)
        offset = fields.offset
        code = fields.uint(minimum=1, maximum=2, reason="unregistered_value")
        if code <= last:
            raise ContentError("unordered_or_repeated", offset)
        last = code
        codes += code
        fields.bytes(_DIGEST)
    if count != policy:
        raise ContentError("inconsistent_counts", start)
    if codes != (1 if policy == 1 else 3):
        raise ContentError("forbidden_combination", start)
