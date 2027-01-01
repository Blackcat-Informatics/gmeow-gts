# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""P5 §4.5 summary admission and comparisons over clear row occurrences."""

from collections import deque
from dataclasses import dataclass
from hashlib import sha256
from typing import Literal

import cbor2

from ._content import ContentError, content_code
from ._decode import _Decoder
from .dictionary import (
    Blank,
    Iri,
    LanguageLiteral,
    TermDictionary,
    TermPool,
    Triple,
    TypedLiteral,
)
from .graph import GraphContribution, TermReservation
from .rows import AnnotationRow, DecodedRows, QuadRow, _row_parts
from .terms import (
    DecodedTerms,
    TimeValue,
    TripleTerm,
    TypedValue,
    TypedValueTerm,
    _kind,
    _read_value,
)

type Verdict = Literal["verified", "unverified", "contradicted"]
type Bound = tuple[int, int]

# The term kinds that name a value by reference (P3, tags 5 and 7).
_BY_REFERENCE = (5, 7)
# A kind outside the registry, for the IDs that an opened frame reserves.
_SEALED_TERM = 8


def _bound(value: TypedValue) -> Bound:
    match value.value:
        case TimeValue(seconds, nanos):
            return seconds, nanos
        case int(number):
            return number, 0
    raise ValueError("expected a Boolean, number or time")


@dataclass(frozen=True, slots=True)
class ValueRange:
    law: int
    predicate: int
    kind: int
    low: Bound
    high: Bound


@dataclass(frozen=True, slots=True)
class Membership:
    law: int
    hashes: int
    seed: bytes
    bits: memoryview

    def contains(self, digest: bytes) -> bool:
        """Test the low bit first in each filter byte."""
        for i in range(self.hashes):
            hashed = sha256(bytes([i]) + self.seed + digest).digest()
            bit = int.from_bytes(hashed, "big") % (8 * len(self.bits))
            if not self.bits[bit // 8] & (1 << (bit % 8)):
                return False
        return True


@dataclass(frozen=True, slots=True)
class Summary:
    segment: int
    position: int
    ordinary: int
    identifier: bytes
    first: int
    count: int
    bounds: ValueRange | None
    membership: Membership | None
    predicate: str | None
    range_status: Verdict | None
    membership_status: Verdict | None


def _range(reader: _Decoder, law: int) -> ValueRange:
    predicate = reader.uint()
    datatype = reader.text_value()
    start = reader.offset
    low = _read_value(reader, 3)
    if low.kind > 4 or low.literal()[1] != datatype:
        raise ContentError("forbidden_combination", start)
    start = reader.offset
    high = _read_value(reader, 3)
    if high.kind != low.kind:
        raise ContentError("forbidden_combination", start)
    if _bound(high) < _bound(low):
        raise ContentError("out_of_range", start)
    return ValueRange(law, predicate, low.kind, _bound(low), _bound(high))


def check_summary_payload(
    payload: bytes | memoryview, size: int | None = None
) -> tuple[ValueRange | None, Membership | None]:
    """Check the grammar of a summary payload in the order of its bytes (P5 4.5).

    `size` is the length of the whole payload where `payload` is its first bytes.
    """
    if (len(payload) if size is None else size) > 65536:
        raise ContentError("out_of_range", 0)
    reader = _Decoder(payload, 0, ContentError)
    entries = reader.array()
    if entries not in (1, 2):
        raise ContentError("wrong_length", 0)
    bounds = None
    membership = None
    previous = 0
    for _ in range(entries):
        entry = reader.offset
        fields = reader.array()
        if not fields:
            raise ContentError("wrong_length", entry)
        # An entry is a variant: its kind is read before its length is judged (P1-9).
        start = reader.offset
        kind = content_code(reader, 2, 3)
        if fields != 3:
            raise ContentError("wrong_length", entry)
        if kind <= previous:
            raise ContentError("unordered_or_repeated", start)
        previous = kind
        law = content_code(reader, 2, 3)
        reader.record(4)
        if kind == 1:
            bounds = _range(reader, law)
        else:
            start = reader.offset
            bits = reader.uint(minimum=8, maximum=524288)
            if bits % 8:
                raise ContentError("out_of_range", start)
            hashes = reader.uint(minimum=1, maximum=8)
            seed = bytes(reader.bytes(8))
            membership = Membership(law, hashes, seed, reader.bytes(bits // 8))
    if reader.offset != len(payload):
        raise ContentError("wrong_length", reader.offset)
    return bounds, membership


def _digest(record: object) -> bytes:
    return sha256(cbor2.dumps(record)).digest()


@dataclass(slots=True)
class _Rows:
    ordinary: int
    frame_type: int
    decoded: DecodedRows | None
    next_id: int
    hidden_before: int


class SummaryStore:
    """Retain references to decoded rows until their disjoint interval is judged."""

    def __init__(self, segment: int) -> None:
        self.segment = segment
        self.ordinary = 0
        self.end = 0
        self.blocked = False
        self.frozen = False
        self.residuals: set[int] = set()
        self.rows: deque[_Rows] = deque()
        self.pool = TermPool()
        self.dictionary = TermDictionary(self.pool, segment)
        self.values: dict[int, TypedValue] = {}
        self.digests: dict[int, bytes] = {}
        self.texts: dict[str, bytes] = {}
        self.summaries: list[Summary] = []

    def observe(
        self,
        kind: int | None,
        contribution: GraphContribution | None,
        hidden_before: int,
        doubt: bool,
    ) -> None:
        """Advance one ordinary position, using only definitions known on arrival."""
        if kind is None or kind == 18 or kind > 26 or doubt:
            self.blocked = True
        # A dictionary in doubt stays as it was; the claims after it name no term of it.
        self.frozen = self.frozen or doubt
        if not self.frozen:
            if kind == 18:
                # The definitions of an opened frame reserve their IDs and give no term.
                if isinstance(contribution, DecodedTerms) and contribution.terms:
                    self.dictionary.reserve(((_SEALED_TERM, len(contribution.terms)),))
                elif isinstance(contribution, TermReservation):
                    self.dictionary.reserve(
                        tuple((_SEALED_TERM, count) for _, count in contribution.runs)
                    )
            elif isinstance(contribution, TermReservation):
                self.dictionary.reserve(contribution.runs)
            elif isinstance(contribution, DecodedTerms):
                self.dictionary.add(contribution)
                for i, wire in enumerate(contribution.terms, contribution.id_base):
                    if _kind(wire) in _BY_REFERENCE or (
                        isinstance(wire, TripleTerm)
                        and any(
                            part < i and self.residual(part)
                            for part in (wire.subject, wire.predicate, wire.object)
                        )
                    ):
                        self.residuals.add(i)
                    if isinstance(wire, TypedValueTerm) and isinstance(
                        wire.value, TypedValue
                    ):
                        self.values[i] = wire.value
                    ref = self.dictionary.resolved_id(i)
                    if ref is not None and ref not in self.digests:
                        self.digests[ref] = self._source(ref)
            elif kind is not None and 2 <= kind <= 5 and not self.blocked:
                self.rows.append(
                    _Rows(
                        self.ordinary,
                        kind,
                        contribution if isinstance(contribution, DecodedRows) else None,
                        self.dictionary.next_id,
                        hidden_before,
                    )
                )
        self.ordinary += 1

    def residual(self, term_id: int) -> bool:
        """Return whether a term depends on a definition by value reference (P5 4.7)."""
        return (
            term_id in self.residuals
            or self.dictionary._kind_at(term_id) in _BY_REFERENCE
        )

    def _source(self, ref: int) -> bytes:
        # Components are earlier definitions. External values never resolve here.
        match self.pool.term(ref):
            case Iri(text):
                return _digest([1, text])
            case Blank(_, label):
                return _digest([0, label])
            case Triple(s, p, o):
                return _digest([3, self.digests[s], self.digests[p], self.digests[o]])
            case TypedLiteral(lexical, suffix):
                form = 1
            case LanguageLiteral(lexical, suffix, direction):
                form = (None, "ltr", "rtl").index(direction) + 2
        if suffix not in self.texts:
            self.texts[suffix] = _digest(suffix)
        return _digest([2, lexical, form, self.texts[suffix]])

    def interval(self, content: memoryview) -> tuple[int, int]:
        """Return the first position and the count that a summary covers (P5-23a)."""
        reader = _Decoder(content, 0, ContentError)
        reader.record(2)
        first = reader.uint()
        count = reader.uint(minimum=1)
        if first > self.ordinary or count > self.ordinary - first:
            raise ContentError("out_of_range", 0)
        if first < self.end:
            raise ContentError("unordered_or_repeated", 0)
        return first, count

    def admit(
        self,
        position: int,
        identifier: bytes,
        content: memoryview,
        payload: bytes | memoryview,
        hidden_before: int,
        *,
        doubt: bool = False,
    ) -> Summary:
        """Check and compare one summary; raise `ContentError` on a fault.

        `doubt` states that a lost item stands before it, which can have held terms or
        rows and leaves both claims unverified.
        """
        self.blocked = self.blocked or doubt
        first, count = self.interval(content)
        bounds, membership = check_summary_payload(payload)
        self.end = first + count
        predicate = None
        if bounds:
            ref = self.dictionary.value_at(
                bounds.predicate, hidden_before=hidden_before
            )
            predicate = self.pool.term(ref) if ref is not None else None
        selected = self.pool.lookup(predicate) if isinstance(predicate, Iri) else None
        unknown_range = self.blocked or predicate is None
        unknown_membership = self.blocked
        bad_range = bad_membership = False
        low = high = None
        while self.rows and self.rows[0].ordinary < self.end:
            frame = self.rows.popleft()
            if frame.ordinary < first:
                continue
            if frame.decoded is None:
                unknown_membership = True
                if frame.frame_type == 2:
                    unknown_range = True
                continue
            for row in frame.decoded.rows:
                if membership:
                    _, graph, parts = _row_parts(row)
                    if isinstance(row, AnnotationRow):
                        parts = parts[:-1]
                    for term in parts if graph is None else (*parts, graph):
                        ref = self._resolve(term, frame)
                        if ref is None:
                            unknown_membership = True
                        elif not membership.contains(self.digests[ref]):
                            bad_membership = True
                if bounds and isinstance(row, QuadRow) and selected is not None:
                    ref = self._resolve(row.predicate, frame)
                    if ref is None:
                        unknown_range = True
                    elif ref == selected:
                        if (
                            row.object >= frame.next_id
                            or row.object < frame.hidden_before
                        ):
                            unknown_range = True
                        elif (value := self.values.get(row.object)) is not None:
                            if value.kind != bounds.kind:
                                bad_range = True
                            else:
                                point = _bound(value)
                                low = point if low is None else min(low, point)
                                high = point if high is None else max(high, point)
                        elif self.dictionary.term_status(row.object) is None:
                            unknown_range = True
                        else:
                            bad_range = True
        if bounds and (low, high) != (bounds.low, bounds.high):
            bad_range = True
        summary = Summary(
            self.segment,
            position,
            self.ordinary,
            identifier,
            first,
            count,
            bounds,
            membership,
            predicate.text if isinstance(predicate, Iri) else None,
            _verdict(unknown_range, bad_range) if bounds else None,
            _verdict(unknown_membership, bad_membership) if membership else None,
        )
        self.summaries.append(summary)
        return summary

    def _resolve(self, term: int, frame: _Rows) -> int | None:
        if term >= frame.next_id:
            return None
        return self.dictionary.value_at(term, hidden_before=frame.hidden_before)


def _verdict(unknown: bool, contradiction: bool) -> Verdict:
    if unknown:
        return "unverified"
    return "contradicted" if contradiction else "verified"


def _test_bound(value: object) -> tuple[int, Bound]:
    if not isinstance(value, list) or not value or type(value[0]) is not int:
        raise ValueError("invalid typed value")
    if len(value) == 3 and value[0] == 4:
        typed = TypedValue(4, TimeValue(*value[1:]))
    elif len(value) == 2 and 1 <= value[0] <= 3:
        typed = TypedValue(*value)
    else:
        raise ValueError("expected a Boolean, integer or time")
    typed.literal()  # P3 type, integer and time bounds
    return typed.kind, _bound(typed)


def _term_test(value: object, segment: int) -> bytes:
    # Only the object of a triple can itself be a triple.
    nested: list[tuple[bytes, bytes]] = []
    seen: set[int] = set()
    while True:
        if not isinstance(value, list) or not value or type(value[0]) is not int:
            raise ValueError("invalid term")
        match value:
            case [0, ordinal, bytes(label)] if (
                type(ordinal) is int and ordinal == segment
            ):
                digest = _digest([0, label])
            case [1, str(text)]:
                digest = _digest([1, text])
            case [2, str(lexical), form, str(suffix)] if (
                type(form) is int and 1 <= form <= 4
            ):
                digest = _digest([2, lexical, form, _digest(suffix)])
            case [3, list(subject), list(predicate), obj] if (
                id(value) not in seen
                and subject
                and subject[0] in (0, 1)
                and predicate
                and predicate[0] == 1
            ):
                seen.add(id(value))
                nested.append(
                    (_term_test(subject, segment), _term_test(predicate, segment))
                )
                value = obj
                continue
            case _:
                raise ValueError("invalid or foreign term")
        break
    for s, p in reversed(nested):
        digest = _digest([3, s, p, digest])
    return digest


def excludes(summary: Summary, kind: int, test: object) -> bool | None:
    """Return a verified attested negative, a candidate, or None for no match."""
    try:
        if kind == 1 and (bounds := summary.bounds) is not None:
            if (
                summary.range_status == "contradicted"
                or not isinstance(test, list)
                or len(test) != 3
                or not isinstance(test[0], str)
                or test[0] != summary.predicate
            ):
                return None
            low_kind, low = _test_bound(test[1])
            high_kind, high = _test_bound(test[2])
            if bounds.kind != low_kind or bounds.kind != high_kind or high < low:
                return None
            return (
                summary.range_status == "verified"
                and bounds.law == 2
                and (high < bounds.low or low > bounds.high)
            )
        if (
            kind == 2
            and summary.membership_status != "contradicted"
            and summary.membership
        ):
            digest = _term_test(test, summary.segment)
            return (
                summary.membership_status == "verified"
                and summary.membership.law == 2
                and not summary.membership.contains(digest)
            )
    except (ValueError, TypeError, OverflowError):
        return None
    return None
