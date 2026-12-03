# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""The deterministic P11 statement, carrier and closing commit."""

from dataclasses import dataclass
from hashlib import sha3_512, sha512
from typing import Literal

import cbor2

from ._decode import WireError, _Decoder
from .frame import _identifier, _payload_digest, encode_plain_frame
from .header import decode_header
from .range import RangeAccumulator

HEADER = cbor2.dumps([1, 2, 3, 1, [1], [1], [1]])
FRAME_TYPE = 20
MAX_PAYLOAD = 1 << 20
MAX_CRLS = 16
type Policy = Literal[1, 2]


class CertificationError(ValueError):
    """Invalid P11 evidence."""


class CertificationUntrusted(CertificationError):
    """The caller cannot rely on the supplied authority or historical status."""


class CertificationRefusal(ValueError):
    """An unsupported policy, unavailable provider, or resource limit."""


@dataclass(frozen=True)
class ArchiveHead:
    sequence: int
    offset: int
    length: int
    sha512: bytes
    sha3_512: bytes

    def __post_init__(self) -> None:
        if any(
            type(v) is not int or not 0 <= v < 2**64
            for v in (self.sequence, self.offset, self.length)
        ) or not (self.sequence and self.length):
            raise ValueError("invalid certification head extent or sequence")
        if any(
            not isinstance(digest, bytes) or len(digest) != 64
            for digest in (self.sha512, self.sha3_512)
        ):
            raise ValueError("certification head requires two 64-byte digests")

    def reference(self) -> list[object]:
        return [self.offset, self.length, self.sha512, self.sha3_512]


@dataclass(frozen=True)
class Evidence:
    statement: bytes
    signatures: tuple[bytes, ...]
    timestamp: bytes | None
    crls: tuple[bytes, ...]

    def encode(self) -> bytes:
        stamp = [1] if self.timestamp is None else [2, self.timestamp]
        return cbor2.dumps([self.statement, self.signatures, stamp, self.crls])

    def timestamp_subject(self) -> bytes:
        return cbor2.dumps(
            ["gts2 certification time", self.statement, self.signatures, self.crls]
        )


def evidence(payload: bytes, *, max_crls: int = MAX_CRLS) -> Evidence:
    if len(payload) > MAX_PAYLOAD:
        raise CertificationRefusal("certification payload exceeds 1 MiB")
    fields = _Decoder(payload, 0, WireError)
    fields.record(4)
    statement = bytes(fields.bytes())
    count = fields.array()
    if count not in (1, 2):
        raise CertificationError("wrong number of CMS signatures")
    signatures = tuple(bytes(fields.bytes()) for _ in range(count))
    stamp = fields.option(lambda: bytes(fields.bytes()))
    count = fields.array()
    if count > min(max_crls, MAX_CRLS):
        raise CertificationRefusal("too many CRLs")
    crls = tuple(bytes(fields.bytes()) for _ in range(count))
    if fields.offset != len(payload):
        raise CertificationError("trailing evidence bytes")
    return Evidence(statement, signatures, stamp, crls)


@dataclass(frozen=True)
class Statement:
    policy: Policy
    archive: bytes
    purpose: str
    sequence: int
    previous: ArchiveHead | None
    length: int
    hashes: tuple[bytes, ...]
    signers: tuple[bytes, ...]

    def encode(self) -> bytes:
        previous = [1] if self.previous is None else [2, self.previous.reference()]
        return cbor2.dumps(
            [
                "gts2 certification",
                1,
                self.policy,
                self.archive,
                self.purpose,
                self.sequence,
                previous,
                self.length,
                list(enumerate(self.hashes, 1)),
                list(enumerate(self.signers, 1)),
            ]
        )


def parse_statement(raw: bytes) -> Statement:
    fields = _Decoder(raw, 0, WireError)
    fields.record(10)
    if fields.text_value() != "gts2 certification":
        raise CertificationError("wrong signing domain")
    if fields.uint() != 1:
        raise CertificationRefusal("unsupported certification revision")
    policy = fields.uint()
    if policy not in (1, 2):
        raise CertificationRefusal("unsupported certification policy")
    archive = bytes(fields.bytes(32))
    purpose = fields.text_value()
    if not 1 <= len(purpose.encode()) <= 255:
        raise CertificationError("invalid certification purpose")
    sequence = fields.uint(minimum=1)

    def parent() -> ArchiveHead:
        fields.record(4)
        return ArchiveHead(
            sequence - 1,
            fields.uint(),
            fields.uint(minimum=1),
            bytes(fields.bytes(64)),
            bytes(fields.bytes(64)),
        )

    previous = fields.option(parent)
    if (previous is None) != (sequence == 1) or (policy == 1 and sequence != 1):
        raise CertificationError("invalid certification sequence or predecessor")
    length = fields.uint()

    def tagged_rows() -> tuple[bytes, ...]:
        fields.record(policy)
        rows = []
        for tag in range(1, policy + 1):
            fields.record(2)
            if fields.uint() != tag:
                raise CertificationError(
                    "missing, repeated or substituted suite member"
                )
            rows.append(bytes(fields.bytes(64)))
        return tuple(rows)

    hashes, signers = tagged_rows(), tagged_rows()
    if fields.offset != len(raw):
        raise CertificationError("trailing statement bytes")
    return Statement(
        1 if policy == 1 else 2,
        archive,
        purpose,
        sequence,
        previous,
        length,
        hashes,
        signers,
    )


def carrier(payload: bytes) -> tuple[bytes, bytes]:
    """Return the unique frame and commit for a payload under the P11 opener."""
    if len(payload) > MAX_PAYLOAD:
        raise CertificationRefusal("certification payload exceeds 1 MiB")
    opener = decode_header(HEADER).identifier
    assert opener is not None
    fields = [FRAME_TYPE, False, False, [], len(payload), _payload_digest(payload)]
    identifier = _identifier(opener, b"".join(cbor2.dumps(x) for x in fields))
    frame = cbor2.dumps([2, *fields, [1], payload, identifier, []])
    tree = RangeAccumulator(opener)
    tree.append(identifier)
    commit = encode_plain_frame(identifier, 14, [1, tree.root().digest], b"")
    return frame, commit


def head(sequence: int, offset: int, frame: bytes, commit: bytes) -> ArchiveHead:
    sha2, sha3 = sha512(), sha3_512()
    for item in (HEADER, frame, commit):
        sha2.update(item)
        sha3.update(item)
    return ArchiveHead(
        sequence,
        offset,
        len(HEADER) + len(frame) + len(commit),
        sha2.digest(),
        sha3.digest(),
    )
