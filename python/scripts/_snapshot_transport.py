# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Range-oracle fixtures for explicitly declared P4 snapshot objects."""

from __future__ import annotations

from dataclasses import dataclass

from _snapshot_publication import DiscoveryError, RangeRead, _frame
from gts.v2._decode import WireError
from gts.v2.blobs import BlobContent, ExternalBlob, decode_blob_content
from gts.v2.pack import MemberKind, PackMember
from gts.v2.payload import PayloadBudget
from gts.v2.rebuild import unit_digest


@dataclass(frozen=True, slots=True)
class PhysicalFrame:
    """A certified frame occurrence in one immutable source representation."""

    start: int
    encoded: int
    decoded: int
    predecessor: bytes
    identifier: bytes
    segment: int
    position: int


@dataclass(frozen=True, slots=True)
class Member:
    frame: PhysicalFrame
    slot: int | None = None


class ObjectRange:
    """Retain the admitted declaration and the last physical frame in this session."""

    def __init__(
        self,
        source: RangeRead,
        declaration: Member,
        name: bytes,
        length: int,
        units: dict[bytes, Member],
        *,
        external: RangeRead | None = None,
    ):
        self.source = source
        self.declaration = declaration
        self.name = name
        self.length = length
        self.units = units
        self.external = external
        self.logical_bytes = 0
        self._declaration: PackMember | ExternalBlob | None = None
        self._held: tuple[PhysicalFrame, BlobContent] | None = None

    def native_reader(self) -> RangeRead:
        return self.source.logical(self.read, self.length)

    def _member(self, target: Member) -> PackMember | ExternalBlob:
        loc = target.frame
        if self._held is not None and self._held[0] == loc:
            content = self._held[1]
        else:
            self._held = None
            self.source.admit_decoded(loc.decoded)
            raw = self.source.read(loc.start, loc.encoded)
            frame = _frame(raw)
            if (
                frame.next_offset != len(raw)
                or frame.decoded_length != loc.decoded
                or frame.identifier != loc.identifier
                or frame.computed_identifier(loc.predecessor) != loc.identifier
            ):
                raise DiscoveryError("identity")
            if frame.frame_type not in (8, 9, 10, 12, 13):
                raise DiscoveryError("structure")
            checked = PayloadBudget(
                stored_bytes_per_frame=len(raw),
                decoded_bytes_per_frame=loc.decoded,
                decoded_bytes_per_read=loc.decoded,
            ).check(frame)
            if (
                checked.state != "verified"
                or checked.decoded is None
                or checked.stored_matches is False
            ):
                raise DiscoveryError("identity")
            try:
                content = decode_blob_content(frame, checked.decoded)
            except WireError as error:
                raise DiscoveryError("structure") from error
            self._held = (loc, content)
        if isinstance(content, tuple):
            if target.slot is None or not 0 <= target.slot < len(content):
                raise DiscoveryError("structure")
            return content[target.slot]
        if target.slot is not None:
            raise DiscoveryError("structure")
        return content

    @staticmethod
    def _unit(
        member: PackMember | ExternalBlob, digest: bytes, length: int
    ) -> memoryview:
        if (
            not isinstance(member, PackMember)
            or member.kind not in (MemberKind.CHUNK, MemberKind.BLOB)
            or member.digest != digest
            or len(member.body) != length
            or unit_digest(member.body) != digest
        ):
            raise DiscoveryError("identity")
        return member.body

    def read(self, start: int, length: int) -> bytes:
        if start < 0 or length < 0 or start + length > self.length:
            raise DiscoveryError("extent")
        self.logical_bytes += length
        if length == 0:
            return b""
        end = start + length
        if self._declaration is None:
            self._declaration = self._member(self.declaration)
        declaration = self._declaration
        if isinstance(declaration, ExternalBlob):
            if declaration.name != (1, self.name) or declaration.length != self.length:
                raise DiscoveryError("identity")
            if self.external is None:
                raise DiscoveryError("no_location")
            if self.external.size != self.length:
                raise DiscoveryError("identity")
            # An external unit digest authenticates only the complete object.
            # Sparse external bytes are provisional until the native consumer
            # verifies its pinned publication or selected frame payload.
            result = self.external.read(start, length)
        elif declaration.digest != self.name or declaration.total_length != self.length:
            raise DiscoveryError("identity")
        elif declaration.kind == MemberKind.BLOB:
            result = bytes(self._unit(declaration, self.name, self.length)[start:end])
        elif declaration.kind == MemberKind.RECIPE:
            parts = []
            pos = 0
            for entry in declaration.entries:
                next_pos = pos + entry.length
                if start < next_pos and pos < end:
                    member = self.units.get(entry.digest)
                    if member is None:
                        raise DiscoveryError("missing_unit")
                    frame = member.frame
                    owner = self.declaration.frame
                    if (
                        frame.segment != owner.segment
                        or frame.position > owner.position
                    ):
                        raise DiscoveryError("missing_unit")
                    data = self._unit(self._member(member), entry.digest, entry.length)
                    parts.append(data[max(0, start - pos) : min(end, next_pos) - pos])
                if next_pos >= end:
                    break
                pos = next_pos
            result = b"".join(parts)
        else:
            raise DiscoveryError("structure")
        if len(result) != length or (
            start == 0 and end == self.length and unit_digest(result) != self.name
        ):
            raise DiscoveryError("identity")
        return result
