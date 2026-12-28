# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""P5 §4.7 source index admission and comparison with the clear source records."""

from collections.abc import Iterator
from dataclasses import dataclass
from hashlib import sha256
from typing import Literal

from ._content import UINT_MAX, ContentError, content_code
from ._decode import _Decoder
from .blobs import BlobContent, ExternalBlob
from .dictionary import Triple
from .graph import GraphContribution
from .items import _shortest_head_size
from .pack import MemberKind, PackMember
from .records import (
    Binding,
    BlobReference,
    FrameReference,
    Leaf,
    LineTarget,
    Referent,
    SuppressionEntry,
)
from .rows import AnnotationRow, DecodedRows, EmptyGraphRow, QuadRow, Row
from .summary import SummaryStore, _digest
from .terms import DecodedTerms, TimeValue, TripleTerm, TypedValue, TypedValueTerm

type Verdict = Literal["verified", "unverified", "contradicted"]
type _Posting = tuple[bytes, int, int]
type _Entries = tuple[Binding, ...] | tuple[SuppressionEntry, ...]

_BINDING = 1
_STATEMENT = 2
_SUPPRESSION = 3
_ADJACENCY = 4
_DICTIONARY = 5
_TYPED_VALUE = 6
_INT = 3

_SEALED = 18
_LAST_KNOWN = 26
_DECLARATIONS = (9, 10, 12, 13)
# The frame types whose records give the keys of each family (P5-23g, revision 1).
_SOURCES = {
    _BINDING: (6, *_DECLARATIONS),
    _STATEMENT: (3, 4),
    _SUPPRESSION: (7,),
    _ADJACENCY: (2, 3, 4, 5),
    _DICTIONARY: (1,),
    _TYPED_VALUE: (1,),
}
_RESIDUAL = _digest([])
_ORDERED_RESIDUAL = bytes(17)
_REIFIES = _digest([1, "http://www.w3.org/1999/02/22-rdf-syntax-ns#reifies"])


@dataclass(frozen=True, slots=True)
class SourceIndexContent:
    family: int
    revision: int
    law: int
    first: int
    count: int


def check_source_index_content(content: bytes | memoryview) -> SourceIndexContent:
    """Check the codes of a `source_index` content record in field order."""
    reader = _Decoder(content, 0, ContentError)
    reader.record(5)
    return SourceIndexContent(
        content_code(reader, _TYPED_VALUE, 3),
        content_code(reader, 1, 3),
        content_code(reader, 2, 3),
        reader.uint(),
        reader.uint(),
    )


def _set_bits(bitmap: bytes | memoryview) -> Iterator[int]:
    for index, byte in enumerate(bitmap):
        while byte:
            low = byte & -byte
            yield 8 * index + low.bit_length() - 1
            byte ^= low


def _check_sparse(reader: _Decoder, base: int) -> None:
    start = reader.offset
    count = reader.array()
    last = base
    for _ in range(count):
        offset = reader.offset
        difference = reader.uint()
        if not difference:
            raise ContentError("unordered_or_repeated", offset)
        last += difference
        if last > UINT_MAX:
            raise ContentError("out_of_range", offset)
    octets = (last - base) // 8 + 1
    if octets <= UINT_MAX and (
        _shortest_head_size(octets) + octets < reader.offset - start
    ):
        raise ContentError("not_deterministic", start)


def _check_dense(reader: _Decoder, base: int) -> None:
    start = reader.offset
    bitmap = reader.bytes()
    if not len(bitmap) or not bitmap[0] & 1 or not bitmap[-1]:
        raise ContentError("not_deterministic", start)
    if base + 8 * (len(bitmap) - 1) + bitmap[-1].bit_length() - 1 > UINT_MAX:
        raise ContentError("out_of_range", start)
    listed = 0
    count = -1
    previous = 0
    for bit in _set_bits(bitmap):
        count += 1
        if count:
            listed += _shortest_head_size(bit - previous)
        previous = bit
    if reader.offset - start >= _shortest_head_size(count) + listed:
        raise ContentError("not_deterministic", start)


def check_source_index_payload(
    payload: bytes | memoryview, content: SourceIndexContent
) -> None:
    """Check the group grammar of a decoded payload (P5-23g, Admission).

    No count, offset or difference is trusted for an allocation.
    """
    reader = _Decoder(payload, 0, ContentError)
    width = 17 if content.family == _TYPED_VALUE else 32
    previous: tuple[bytes, int] | None = None
    for _ in range(reader.array()):
        reader.record(5)
        start = reader.offset
        key = bytes(reader.bytes(width))
        offset = reader.offset
        position = reader.uint()
        if not 0 <= position - content.first < content.count:
            raise ContentError("out_of_range", offset)
        if previous is not None and (key, position) <= previous:
            raise ContentError("unordered_or_repeated", start)
        previous = key, position
        base = reader.uint()
        if reader.boolean():
            _check_dense(reader, base)
        else:
            _check_sparse(reader, base)
    if reader.offset != len(payload):
        raise ContentError("wrong_length", reader.offset)


def _postings(payload: bytes | memoryview) -> Iterator[_Posting]:
    """Stream the `(key, position, ordinal)` triples of an admitted payload."""
    reader = _Decoder(payload, 0, ContentError)
    for _ in range(reader.array()):
        reader.record(5)
        key, position, base = bytes(reader.bytes()), reader.uint(), reader.uint()
        if reader.boolean():
            for bit in _set_bits(reader.bytes()):
                yield key, position, base + bit
        else:
            ordinal = base
            yield key, position, ordinal
            for _ in range(reader.array()):
                ordinal += reader.uint()
                yield key, position, ordinal


@dataclass(frozen=True, slots=True)
class SourceIndex:
    """One admitted index with the verdict of its P5-23h comparison."""

    segment: int
    position: int
    ordinary: int
    identifier: bytes
    content: SourceIndexContent
    status: Verdict


@dataclass(frozen=True, slots=True)
class SourceRecords:
    """The decoded records of one ordinary frame, absent when it was not folded."""

    frame_type: int | None
    records: GraphContribution | BlobContent | _Entries | None
    next_id: int
    hidden_before: int
    doubt: bool


class _Unavailable(Exception):
    """A term of an occurrence cannot be determined."""


class _Residual(Exception):
    """A term of an occurrence depends on a value reference or is foreign."""


class SourceIndexStore:
    """Admit the source indexes of one segment and compare them as they arrive.

    Each ordinary frame is retained by reference. The dictionary, the term digests and
    the typed values are those that the summary comparison of the segment keeps.
    """

    def __init__(self, segment: int, terms: SummaryStore) -> None:
        self.segment = segment
        self.terms = terms
        self.blocked = False
        self.frames: list[SourceRecords] = []
        self.ends: dict[int, int] = {}
        self.indexes: list[SourceIndex] = []

    def observe(
        self,
        frame_type: int | None,
        records: GraphContribution | BlobContent | _Entries | None,
        hidden_before: int,
        doubt: bool,
    ) -> None:
        """Advance one ordinary position, after the summary store has done so."""
        if (
            frame_type is None
            or frame_type == _SEALED
            or not 0 < frame_type <= _LAST_KNOWN
            or doubt
        ):
            self.blocked = True
        self.frames.append(
            SourceRecords(
                frame_type,
                records,
                self.terms.dictionary.next_id,
                hidden_before,
                doubt,
            )
        )

    def admit(
        self,
        position: int,
        identifier: bytes,
        content: bytes | memoryview,
        payload: bytes | memoryview,
        *,
        doubt: bool = False,
    ) -> SourceIndex:
        """Check and compare one index; raise `ContentError` on a fault.

        `doubt` states that a lost item stands before the index.
        """
        self.blocked = self.blocked or doubt
        claim = check_source_index_content(content)
        ordinary = len(self.frames)
        if (
            not claim.count
            or claim.first > ordinary
            or claim.count > ordinary - claim.first
        ):
            raise ContentError("out_of_range", 0)
        if claim.first < self.ends.get(claim.family, 0):
            raise ContentError("unordered_or_repeated", 0)
        check_source_index_payload(payload, claim)
        self.ends[claim.family] = claim.first + claim.count
        index = SourceIndex(
            self.segment,
            position,
            ordinary,
            identifier,
            claim,
            self._compare(claim, payload),
        )
        self.indexes.append(index)
        return index

    def _compare(
        self, claim: SourceIndexContent, payload: bytes | memoryview
    ) -> Verdict:
        derived: set[_Posting] = set()
        # The frames and the occurrences whose keys cannot be determined.
        opaque: set[int] = set()
        unknown: set[tuple[int, int]] = set()
        for position in range(claim.first, claim.first + claim.count):
            frame = self.frames[position]
            kind = frame.frame_type
            if (
                kind is None
                or kind == _SEALED
                or not 0 < kind <= _LAST_KNOWN
                or frame.doubt
            ):
                opaque.add(position)
                continue
            if kind not in _SOURCES[claim.family]:
                continue
            occurrences = self._occurrences(claim.family, frame)
            if occurrences is None:
                opaque.add(position)
                continue
            for ordinal, keys in occurrences:
                if keys is None:
                    unknown.add((position, ordinal))
                else:
                    derived.update((key, position, ordinal) for key in keys)
        matched = 0
        available = not (self.blocked or opaque or unknown)
        for posting in _postings(payload):
            if posting in derived:
                matched += 1
            elif posting[1] not in opaque and posting[1:] not in unknown:
                return "contradicted"
        if matched != len(derived):
            return "contradicted"
        return "verified" if available else "unverified"

    def _occurrences(
        self, family: int, frame: SourceRecords
    ) -> Iterator[tuple[int, tuple[bytes, ...] | None]] | None:
        """Return each ordinal with its keys, or `None` for a frame that is not read."""
        records = frame.records
        if isinstance(records, PackMember | ExternalBlob):
            return self._declarations((records,))
        if isinstance(records, DecodedTerms):
            return self._definitions(family, records)
        if isinstance(records, DecodedRows):
            return self._records(family, frame, records.rows)
        if not isinstance(records, tuple):
            return None
        if frame.frame_type == 13:
            return self._declarations(
                tuple(r for r in records if isinstance(r, PackMember))
            )
        return self._records(
            family,
            frame,
            tuple(r for r in records if isinstance(r, Binding | SuppressionEntry)),
        )

    def _declarations(
        self, members: tuple[PackMember | ExternalBlob, ...]
    ) -> Iterator[tuple[int, tuple[bytes, ...] | None]]:
        for ordinal, member in enumerate(members):
            if isinstance(member, ExternalBlob):
                name = member.name
            elif member.kind in (MemberKind.BLOB, MemberKind.RECIPE):
                name = (1, member.digest)
            else:
                continue
            yield ordinal, (_digest(["decl", list(name)]),)

    def _definitions(
        self, family: int, batch: DecodedTerms
    ) -> Iterator[tuple[int, tuple[bytes, ...] | None]]:
        for ordinal, wire in enumerate(batch.terms):
            if family == _TYPED_VALUE:
                if isinstance(wire, TypedValueTerm):
                    value = wire.value
                    yield (
                        ordinal,
                        (
                            _ordered_key(value)
                            if isinstance(value, TypedValue)
                            else _ORDERED_RESIDUAL,
                        ),
                    )
                continue
            term_id = batch.id_base + ordinal
            if self.terms.residual(term_id):
                yield ordinal, (_RESIDUAL,)
                continue
            ref = self.terms.dictionary.resolved_id(term_id)
            if ref is None:
                yield ordinal, None
                continue
            keys = [_digest(["def", self.terms.digests[ref]])]
            if isinstance(wire, TripleTerm):
                keys.extend(self._parts(ref))
            yield ordinal, tuple(keys)

    def _parts(self, ref: int) -> Iterator[bytes]:
        triple = self.terms.pool.term(ref)
        if not isinstance(triple, Triple):
            raise _Unavailable
        for i, part in enumerate((triple.subject, triple.predicate, triple.object)):
            yield _digest(["part", i, self.terms.digests[part]])

    def _records(
        self,
        family: int,
        frame: SourceRecords,
        records: tuple[Row | Binding | SuppressionEntry, ...],
    ) -> Iterator[tuple[int, tuple[bytes, ...] | None]]:
        keys: tuple[bytes, ...] | None
        for ordinal, record in enumerate(records):
            try:
                if isinstance(record, Binding):
                    (term,) = self._leaves((record.term,), frame)
                    keys = (
                        _digest(["term", term]),
                        _digest(["ref", _referent(record.referent)]),
                    )
                elif isinstance(record, SuppressionEntry):
                    keys = (_digest(["hide", self._entry(record, frame)]),)
                elif family == _STATEMENT:
                    keys = self._statement(record, frame)
                else:
                    keys = self._adjacency(record, frame)
            except _Residual:
                keys = (_RESIDUAL,)
            except _Unavailable:
                keys = None
            yield ordinal, keys

    def _refs(self, ids: tuple[int, ...], frame: SourceRecords) -> list[int]:
        """Resolve the terms of one occurrence; the residual rule decides first."""
        if any(term >= frame.next_id for term in ids):
            raise _Unavailable
        if any(self.terms.residual(term) for term in ids):
            raise _Residual
        refs = []
        for term in ids:
            ref = self.terms.dictionary.value_at(
                term, hidden_before=frame.hidden_before
            )
            if ref is None:
                raise _Unavailable
            refs.append(ref)
        return refs

    def _terms(
        self, ids: tuple[int, ...], graph: int | None, frame: SourceRecords
    ) -> tuple[list[int], bytes]:
        """Resolve the terms of a row and digest its graph, empty for the default."""
        refs = self._refs(ids if graph is None else (*ids, graph), frame)
        if graph is None:
            return refs, b""
        return refs[:-1], self.terms.digests[refs[-1]]

    def _statement(self, row: Row, frame: SourceRecords) -> tuple[bytes, ...]:
        digests = self.terms.digests
        if isinstance(row, AnnotationRow):
            terms: tuple[int, ...] = (row.reifier, row.predicate, row.object)
        else:
            assert not isinstance(row, QuadRow | EmptyGraphRow)
            terms = (row.reifier, row.triple)
        refs, graph = self._terms(terms, row.graph, frame)
        reifier = _digest(["r", graph, digests[refs[0]]])
        if isinstance(row, AnnotationRow):
            return (
                reifier,
                _digest(["ap", digests[refs[1]]]),
                _digest(["ao", digests[refs[2]]]),
            )
        return (
            reifier,
            _digest(["target", digests[refs[1]]]),
            *self._parts(refs[1]),
        )

    def _adjacency(self, row: Row, frame: SourceRecords) -> tuple[bytes, ...]:
        digests = self.terms.digests
        if isinstance(row, EmptyGraphRow):
            refs, _ = self._terms((row.graph,), None, frame)
            return (_digest(["empty", digests[refs[0]]]),)
        if isinstance(row, QuadRow):
            terms: tuple[int, ...] = (row.subject, row.object, row.predicate)
        elif isinstance(row, AnnotationRow):
            terms = (row.reifier, row.object, row.predicate)
        else:
            terms = (row.reifier, row.triple)
        refs, graph = self._terms(terms, row.graph, frame)
        subject, target = digests[refs[0]], digests[refs[1]]
        predicate = digests[refs[2]] if len(refs) == 3 else _REIFIES
        return (
            _digest(["out", graph, predicate, subject]),
            _digest(["in", graph, predicate, target]),
            _digest(["pred", graph, predicate]),
        )

    def _leaves(self, leaves: tuple[Leaf, ...], frame: SourceRecords) -> list[bytes]:
        """Digest the leaves of one entry; a foreign or triple leaf is residual."""
        ids = []
        for leaf in leaves:
            node = leaf[0]
            if not isinstance(node, int):
                raise _Residual
            ids.append(node)
        return [self.terms.digests[ref] for ref in self._refs(tuple(ids), frame)]

    def _entry(self, entry: SuppressionEntry, frame: SourceRecords) -> list[object]:
        """Return the entry with each leaf replaced by the digest of its term."""
        target = entry.target
        body: object
        if isinstance(target, LineTarget):
            graph = () if target.graph is None else (target.graph,)
            digests = self._leaves((*target.terms, *graph), frame)
            terms = digests[: len(target.terms)]
            body = [*terms, [2, digests[-1]] if graph else [1]]
        elif isinstance(target, BlobReference):
            body = [target.algorithm, target.digest]
        elif isinstance(target, Binding):
            body = [*self._leaves((target.term,), frame), _referent(target.referent)]
        else:
            body = self._leaves((target,), frame)[0]
        return [int(entry.kind), body]


def _referent(referent: Referent) -> list[object]:
    if isinstance(referent, BlobReference):
        return [1, [referent.algorithm, referent.digest]]
    return [2 if isinstance(referent, FrameReference) else 3, referent.identifier]


def _ordered_key(value: TypedValue) -> bytes:
    """Return the kind byte and the 16-byte body of a typed value (P5-23h)."""
    held = value.value
    if isinstance(held, TimeValue):
        body = (held.seconds + (1 << 64)).to_bytes(12) + held.nanoseconds.to_bytes(4)
    elif isinstance(held, bytes):
        body = sha256(held).digest()[:16]
    else:
        body = (int(held) + ((1 << 64) if value.kind == _INT else 0)).to_bytes(16)
    return bytes((value.kind,)) + body
