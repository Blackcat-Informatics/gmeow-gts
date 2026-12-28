# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Collect folded GTS v2 blobs, units and values (P4 §§3–6)."""

from bisect import bisect_left
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field, replace
from typing import Literal

import cbor2

from ._content import ContentError, content_code
from ._decode import _Decoder, _immutable_octets
from .frame import Frame
from .pack import MemberKind, PackMember, decode_pack
from .rebuild import (
    Entry,
    IncompleteRebuild,
    RebuildBudget,
    RebuildResult,
    RefusedRebuild,
    UncheckedRebuild,
    UnitIndex,
    VerifiedRebuild,
    decode_entries,
)

type BlobName = tuple[int, bytes]
type BlobState = Literal["complete", "incomplete", "unchecked", "external"]


@dataclass(frozen=True, slots=True)
class ExternalBlob:
    name: BlobName
    length: int
    media_type: str | None


type BlobContent = PackMember | tuple[PackMember, ...] | ExternalBlob


def decode_blob_content(
    frame: Frame, decoded: bytes | memoryview, *, registry_version: int = 1
) -> BlobContent:
    """Interpret P4 content after the envelope, link and payload checks pass."""
    kind = frame.frame_type
    decoder = _Decoder(frame.content, 0, ContentError)
    match kind:
        case 12:
            decoder.record(3)
            decoder.record(2)
            algorithm = content_code(decoder, 1, registry_version)
            name = (algorithm, bytes(decoder.bytes(32)))
            return ExternalBlob(
                name, decoder.uint(), decoder.option(decoder.text_value)
            )
        case 13:
            decoder.record(2)
            return decode_pack(
                decoded,
                member_count=decoder.uint(),
                unit_length=decoder.uint(),
                registry_version=registry_version,
            )
        case 8 | 9 | 10 | 11:
            member_kind = MemberKind(kind - 7)
        case _:
            raise ValueError("frame is outside the blob part")

    decoder.record((1, 2, 4, 3)[member_kind - 1])
    digest = bytes(decoder.bytes(32))
    is_rebuild = member_kind >= MemberKind.RECIPE
    length = decoder.uint() if is_rebuild else frame.decoded_length
    media = (
        decoder.option(decoder.text_value)
        if member_kind in (MemberKind.BLOB, MemberKind.RECIPE)
        else None
    )
    body = memoryview(_immutable_octets(decoded))
    entries = (
        decode_entries(
            body,
            kind="recipe" if member_kind == MemberKind.RECIPE else "value",
            entry_count=decoder.uint(),
            total_length=length,
        )
        if is_rebuild
        else ()
    )
    return PackMember(member_kind, digest, media, length, body, entries)


@dataclass(frozen=True, slots=True)
class BlobLocation:
    segment: int
    position: int
    member: int | None = None


@dataclass(frozen=True, slots=True)
class BlobDeclaration:
    location: BlobLocation
    name: BlobName
    length: int
    media_type: str | None
    state: BlobState
    _payload: bytes | memoryview | VerifiedRebuild | None = None

    def bytes(self) -> bytes | None:
        """Deliver the declaration's bytes when the unit or rebuild verified."""
        if isinstance(self._payload, VerifiedRebuild):
            return self._payload.to_bytes()
        return None if self._payload is None else bytes(self._payload)


@dataclass(frozen=True, slots=True)
class BlobFinding:
    location: BlobLocation
    code: Literal[
        "damaged_frame",
        "missing_dependency",
        "exceeds_capacity",
        "unreferenced_unit",
        "seal_scope_violated",
    ]
    reason: (
        Literal[
            "payload_digest", "chunk", "blob_length", "blob_digest", "total_rebuilt"
        ]
        | None
    ) = None
    count: int | None = None


def _seal_scope_violations(
    records: Sequence[tuple[BlobLocation, PackMember | ExternalBlob]],
    sealed_positions: frozenset[int],
) -> list[BlobLocation]:
    """Return the first clear frame of each position that names a sealed-only unit.

    A unit is held where a chunk or blob member sits. A unit held only by sealed frames
    is named by a clear recipe, value or pack member, in the order of the records.
    """
    held_clear: set[bytes] = set()
    held_sealed: set[bytes] = set()
    for location, record in records:
        if isinstance(record, ExternalBlob) or record.kind > MemberKind.BLOB:
            continue
        if location.position in sealed_positions:
            held_sealed.add(record.digest)
        else:
            held_clear.add(record.digest)
    sealed_only = held_sealed - held_clear
    violations: list[BlobLocation] = []
    seen: set[int] = set()
    for location, record in records:
        if isinstance(record, ExternalBlob) or location.position in sealed_positions:
            continue
        if record.kind <= MemberKind.BLOB or location.position in seen:
            continue
        if any(entry.digest in sealed_only for entry in record.entries):
            seen.add(location.position)
            violations.append(location)
    return violations


@dataclass(frozen=True, slots=True)
class BlobSegment:
    declarations: tuple[BlobDeclaration, ...]
    rebuilds: tuple[tuple[BlobLocation, RebuildResult], ...]
    findings: tuple[BlobFinding, ...]


@dataclass(frozen=True, slots=True)
class ValueSelection:
    declared: bool
    rebuilt: VerifiedRebuild | None
    refused: bool = False


@dataclass(frozen=True, slots=True)
class StateValueScope:
    """Reuse projected value outcomes across the terms of one graph state."""

    first_segment: int
    commit: tuple[int, int]
    _first_refused: dict[tuple[bytes, int], BlobLocation | None] = field(
        default_factory=dict, init=False, compare=False, repr=False
    )


@dataclass(frozen=True, slots=True)
class _ValueCandidate:
    location: BlobLocation
    outcome: RebuildResult


@dataclass(slots=True)
class _ValueCandidates:
    declared: list[_ValueCandidate] = field(default_factory=list)
    verified: list[_ValueCandidate] = field(default_factory=list)
    refused: list[_ValueCandidate] = field(default_factory=list)

    def add(self, location: BlobLocation, outcome: RebuildResult) -> None:
        candidate = _ValueCandidate(location, outcome)
        self._append_first(self.declared, candidate)
        if isinstance(outcome, VerifiedRebuild):
            self._append_first(self.verified, candidate)
        elif isinstance(outcome, RefusedRebuild):
            self.refused.append(candidate)

    @staticmethod
    def _append_first(
        candidates: list[_ValueCandidate], candidate: _ValueCandidate
    ) -> None:
        if (
            not candidates
            or candidates[-1].location.segment != candidate.location.segment
        ):
            candidates.append(candidate)

    @staticmethod
    def before(
        candidates: list[_ValueCandidate],
        first_segment: int,
        boundary: tuple[int, int],
    ) -> _ValueCandidate | None:
        index = bisect_left(candidates, first_segment, key=lambda c: c.location.segment)
        if index == len(candidates):
            return None
        candidate = candidates[index]
        where = candidate.location
        return candidate if (where.segment, where.position) < boundary else None


class BlobRead:
    """Collect P4 data with one rebuild budget over all segments of a read."""

    def __init__(self, rebuilt_bytes_per_read: int, *, whole: bool = True) -> None:
        self._whole = whole
        self._budget = RebuildBudget(rebuilt_bytes_per_read, enabled=whole)
        self._values: dict[tuple[bytes, int], _ValueCandidates] = {}
        self._refused_units: dict[
            BlobLocation, tuple[UnitIndex, tuple[Entry, ...]]
        ] = {}
        self._state_unit_end: dict[BlobLocation, int | None] = {}

    def scope(self, limit: int | None) -> None:
        """Set the limit of an honoured `hostile` mark over the declarations being read.

        `None` ends the scope (P7 2.1).
        """
        self._budget.scope = (
            None if limit is None else RebuildBudget(limit, enabled=self._whole)
        )

    @property
    def rebuilt(self) -> int:
        """Return the bytes charged to the rebuild budget so far."""
        return self._budget.charged

    def _refused_in_state(
        self, location: BlobLocation, commit: tuple[int, int]
    ) -> bool:
        if location not in self._state_unit_end:
            units, entries = self._refused_units[location]
            end = 0
            for entry in entries:
                position = units.first_position(entry.digest)
                if position is None:
                    self._state_unit_end[location] = None
                    return False
                end = max(end, position)
            self._state_unit_end[location] = end
        last_unit = self._state_unit_end[location]
        return last_unit is not None and (location.segment, last_unit) < commit

    def state_declaration(
        self, declaration: BlobDeclaration, *, commit: tuple[int, int]
    ) -> BlobDeclaration:
        """Project an included blob declaration onto a committed prefix."""
        location = declaration.location
        if location in self._refused_units and not self._refused_in_state(
            location, commit
        ):
            return replace(declaration, state="incomplete")
        return declaration

    def _first_state_refusal(
        self, candidates: _ValueCandidates, state: StateValueScope
    ) -> BlobLocation | None:
        index = bisect_left(
            candidates.refused, state.first_segment, key=lambda c: c.location.segment
        )
        while index < len(candidates.refused):
            location = candidates.refused[index].location
            if (location.segment, location.position) >= state.commit:
                break
            if self._refused_in_state(location, state.commit):
                return location
            index += 1
        return None

    def value_before(
        self,
        digest: bytes,
        length: int,
        *,
        segment: int,
        position: int,
        first_segment: int = 0,
        state: StateValueScope | None = None,
    ) -> ValueSelection:
        """Select an already rebuilt value in the requested segment run.

        Report whether any candidate was declared and whether any of their
        rebuilds was refused. In a graph state a refusal with missing units
        becomes incomplete. The first eligible segment defaults to the start
        of the file.
        """
        key = (digest, length)
        candidates = self._values.get(key)
        if candidates is None:
            return ValueSelection(False, None)
        before = (segment, position)
        if state is not None:
            first_segment = state.first_segment
        declared = candidates.before(candidates.declared, first_segment, before)
        verified = candidates.before(candidates.verified, first_segment, before)
        rebuilt = None if verified is None else verified.outcome
        assert rebuilt is None or isinstance(rebuilt, VerifiedRebuild)
        if state is None:
            refused = (
                candidates.before(candidates.refused, first_segment, before) is not None
            )
        else:
            if key not in state._first_refused:
                state._first_refused[key] = self._first_state_refusal(candidates, state)
            first_refused = state._first_refused[key]
            refused = (
                first_refused is not None
                and (first_refused.segment, first_refused.position) < before
            )
        return ValueSelection(declared is not None, rebuilt, refused)

    def fold_segment(
        self,
        segment: int,
        frames: Iterable[tuple[int, BlobContent]],
        *,
        algorithm: int = 1,
        sealed_positions: frozenset[int] = frozenset(),
    ) -> BlobSegment:
        """Collect folded P4 frames in item order, processing segments in file order.

        `sealed_positions` are the positions of the sealed frames that opened in the
        segment. A clear recipe, value or pack member that names a unit held only in a
        sealed pack gets `seal_scope_violated` once for its frame (P8 8.2, P8-42); the
        fold itself is unchanged.
        """
        units = UnitIndex()
        chunks: list[tuple[bytes, BlobLocation]] = []
        referenced: set[bytes] = set()
        declarations: list[BlobDeclaration] = []
        rebuilds: list[tuple[BlobLocation, RebuildResult]] = []
        findings: list[BlobFinding] = []
        records: list[tuple[BlobLocation, PackMember | ExternalBlob]] = []
        for position, content in frames:
            if isinstance(content, tuple):
                records.extend(
                    (BlobLocation(segment, position, index), member)
                    for index, member in enumerate(content)
                )
            else:
                records.append((BlobLocation(segment, position), content))

        # Index the segment's units before any rebuild. Their positions limit
        # which declarations can use them, including every member of one pack.
        verified_blobs: dict[BlobLocation, bytes | memoryview] = {}
        for location, record in records:
            if isinstance(record, ExternalBlob) or record.kind > MemberKind.BLOB:
                continue
            data = _immutable_octets(record.body)
            verified = units.add(location.position, record.digest, data)
            if not verified:
                findings.append(
                    BlobFinding(location, "damaged_frame", "payload_digest")
                )
            if record.kind == MemberKind.CHUNK:
                chunks.append((record.digest, location))
            else:
                referenced.add(record.digest)
                if verified:
                    verified_blobs[location] = data

        for location, record in records:
            if isinstance(record, ExternalBlob):
                declarations.append(
                    BlobDeclaration(
                        location,
                        record.name,
                        record.length,
                        record.media_type,
                        "external",
                    )
                )
                continue
            if record.kind == MemberKind.CHUNK:
                continue
            if record.kind == MemberKind.BLOB:
                stored = verified_blobs.get(location)
                declarations.append(
                    BlobDeclaration(
                        location,
                        (algorithm, record.digest),
                        record.total_length,
                        record.media_type,
                        "complete" if stored is not None else "incomplete",
                        stored,
                    )
                )
                continue
            referenced.update(entry.digest for entry in record.entries)
            outcome = self._budget.rebuild(
                units,
                position=location.position,
                digest=record.digest,
                total_length=record.total_length,
                entries=record.entries,
                kind="recipe" if record.kind == MemberKind.RECIPE else "value",
            )
            rebuilds.append((location, outcome))
            if isinstance(outcome, RefusedRebuild):
                self._refused_units[location] = (units, record.entries)
            state = _rebuild_state(location, outcome, findings)
            if record.kind == MemberKind.RECIPE:
                declarations.append(
                    BlobDeclaration(
                        location,
                        (algorithm, record.digest),
                        record.total_length,
                        record.media_type,
                        state,
                        outcome if isinstance(outcome, VerifiedRebuild) else None,
                    )
                )
            else:
                key = (record.digest, record.total_length)
                candidates = self._values.get(key)
                if candidates is None:
                    candidates = self._values[key] = _ValueCandidates()
                candidates.add(location, outcome)

        findings.extend(
            BlobFinding(location, "seal_scope_violated")
            for location in _seal_scope_violations(records, sealed_positions)
        )
        if self._whole:
            findings.extend(
                BlobFinding(location, "unreferenced_unit")
                for digest, location in chunks
                if digest not in referenced
            )
        return BlobSegment(tuple(declarations), tuple(rebuilds), tuple(findings))


def _rebuild_state(
    location: BlobLocation, outcome: RebuildResult, findings: list[BlobFinding]
) -> BlobState:
    if isinstance(outcome, RefusedRebuild):
        findings.append(
            BlobFinding(location, "exceeds_capacity", "total_rebuilt", outcome.count)
        )
        return "unchecked"
    if isinstance(outcome, IncompleteRebuild):
        code: Literal["missing_dependency", "damaged_frame"] = (
            "missing_dependency" if outcome.reason == "chunk" else "damaged_frame"
        )
        findings.append(BlobFinding(location, code, outcome.reason))
        return "incomplete"
    if isinstance(outcome, UncheckedRebuild):
        return "unchecked"
    return "complete"


@dataclass(frozen=True, slots=True)
class BlobEntry:
    name: BlobName
    length: int
    media_types: tuple[str, ...]
    state: BlobState

    @property
    def present(self) -> bool:
        return self.state != "external"


@dataclass(frozen=True, slots=True)
class BlobSet:
    entries: tuple[BlobEntry, ...]
    length_conflicts: tuple[BlobLocation, ...]


def blob_set(declarations: Iterable[BlobDeclaration]) -> BlobSet:
    """Compute deterministic blob entries and the locations of length conflicts."""
    by_name: dict[BlobName, list[BlobDeclaration]] = {}
    for declaration in declarations:
        by_name.setdefault(declaration.name, []).append(declaration)
    entries = []
    conflicts: list[BlobLocation] = []
    for name in sorted(by_name, key=cbor2.dumps):
        group = by_name[name]
        shortest = min(d.length for d in group)
        conflicts.extend(d.location for d in group if d.length != shortest)
        media = {d.media_type for d in group if d.media_type is not None}
        states = {d.state for d in group}
        state: BlobState = "external"
        if "complete" in states:
            state = "complete"
        elif "unchecked" in states:
            state = "unchecked"
        elif "incomplete" in states:
            state = "incomplete"
        entries.append(
            BlobEntry(name, shortest, tuple(sorted(media, key=cbor2.dumps)), state)
        )
    return BlobSet(tuple(entries), tuple(conflicts))
