# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""PF-rollset checks 1 to 6 over the default graph of the visible dataset."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterator
from typing import TYPE_CHECKING

from .dictionary import Blank, Iri, LanguageLiteral, Term, TypedLiteral
from .rows import QuadRow
from .terms import TypedValue

if TYPE_CHECKING:
    from .content import ContentFold

ROLLSET_PROFILE = 7
ROLLSET_CHECKS = 6

_NAMESPACE = "https://w3id.org/gts/pf/rollset#"
_TYPE = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type"
_LANG_STRING = "http://www.w3.org/1999/02/22-rdf-syntax-ns#langString"
_DIR_LANG_STRING = "http://www.w3.org/1999/02/22-rdf-syntax-ns#dirLangString"
_UINT, _OCTETS = 2, 5
_BINDS = ("content", "head", "bytes")


class _Catalogue:
    """The default-graph statements and VALUES of a fold, read by term identifier."""

    def __init__(self, fold: ContentFold) -> None:
        self.pool = fold.terms
        self.values: dict[int, TypedValue] = dict(fold.values)
        self.out: defaultdict[int, defaultdict[int, list[int]]] = defaultdict(
            lambda: defaultdict(list)
        )
        for row in fold.visible_dataset.lines:
            if isinstance(row, QuadRow) and row.graph is None:
                self.out[row.subject][row.predicate].append(row.object)

    def iri(self, text: str) -> int | None:
        return self.pool.lookup(Iri(text))

    def vocabulary(self, name: str) -> int | None:
        return self.iri(_NAMESPACE + name)

    def term(self, term_id: int) -> Term:
        return self.pool.term(term_id)

    def objects(self, node: int, predicate: str) -> list[int]:
        found = self.vocabulary(predicate)
        return [] if found is None else self.out[node][found]

    def nodes_of(self, name: str) -> list[int]:
        cls, kind = self.vocabulary(name), self.iri(_TYPE)
        if cls is None or kind is None:
            return []
        return sorted(
            node
            for node, predicates in self.out.items()
            if cls in predicates[kind] and isinstance(self.term(node), Iri | Blank)
        )

    def value(self, term_id: int, kind: int) -> int | bytes | None:
        pair = self.values.get(term_id)
        if pair is None or pair.kind != kind or isinstance(pair.value, bool):
            return None
        value = pair.value
        return value if isinstance(value, int | bytes) else None

    def one(self, node: int, predicate: str, kind: int) -> int | bytes | None:
        """Return the value of the only statement of `predicate`, if it is of `kind`."""
        found = self.objects(node, predicate)
        return self.value(found[0], kind) if len(found) == 1 else None

    def datatype(self, term_id: int) -> str | None:
        term = self.term(term_id)
        if isinstance(term, TypedLiteral):
            return term.datatype
        if isinstance(term, LanguageLiteral):
            return _LANG_STRING if term.direction is None else _DIR_LANG_STRING
        return None

    def binds(self, node: int) -> str | None:
        found = self.objects(node, "binds")
        if len(found) != 1:
            return None
        term = self.term(found[0])
        for name in _BINDS:
            if isinstance(term, Iri) and term.text == _NAMESPACE + name:
                return name
        return None


def _catalogue_ok(graph: _Catalogue) -> int | None:
    """Return the catalogue node when check 1 holds, else `None`."""
    nodes = graph.nodes_of("Catalogue")
    if len(nodes) != 1:
        return None
    for predicate in ("orderPredicate", "orderDatatype"):
        found = graph.objects(nodes[0], predicate)
        if len(found) != 1 or not isinstance(graph.term(found[0]), Iri):
            return None
    return nodes[0]


def violations(fold: ContentFold, checks: int) -> Iterator[tuple[int, int]]:
    """Yield the check and its count of judged nodes, for each failing check.

    Check 1 judges the file as one node and stops the judgement when it fails. Checks
    2 to 6 judge each `rs:Member` alone; the first failing check is the member's one
    finding. A reader that states fewer than six checks runs the first ones only.
    """
    graph = _Catalogue(fold)
    catalogue = _catalogue_ok(graph)
    if catalogue is None:
        yield 1, 1
        return
    members = graph.nodes_of("Member")
    attached = set(graph.objects(catalogue, "member"))
    ordinals: dict[int, int] = {}
    for member in members:
        if _has_forms(graph, member, attached):
            ordinals[member] = _ordinal(graph, member)
    seen = Counter(ordinals.values())
    nodes = set(members)
    order_type = graph.term(graph.objects(catalogue, "orderDatatype")[0])
    assert isinstance(order_type, Iri)
    failed: Counter[int] = Counter()
    for member in members:
        check = _first_failure(graph, member, ordinals, seen, order_type.text, nodes)
        if check is not None and check <= checks:
            failed[check] += 1
    # A member that fails a check above the stated number passes the checks below it.
    for check in sorted(failed):
        yield check, failed[check]


def _ordinal(graph: _Catalogue, member: int) -> int:
    ordinal = graph.one(member, "ordinal", _UINT)
    assert isinstance(ordinal, int)
    return ordinal


def _has_forms(graph: _Catalogue, member: int, attached: set[int]) -> bool:
    """Check 2: attached, and exactly one value of each statement, in its form."""
    if member not in attached:
        return False
    for name, kind in (("ordinal", _UINT), ("entryCount", _UINT)):
        if graph.one(member, name, kind) is None:
            return False
    for name in ("head", "fileDigest"):
        if graph.one(member, name, _OCTETS) is None:
            return False
    for name in ("orderMin", "orderMax"):
        found = graph.objects(member, name)
        if len(found) != 1 or graph.datatype(found[0]) is None:
            return False
    return graph.binds(member) is not None


def _first_failure(
    graph: _Catalogue,
    member: int,
    ordinals: dict[int, int],
    seen: Counter[int],
    order_datatype: str,
    members: set[int],
) -> int | None:
    if member not in ordinals:
        return 2
    k = ordinals[member]
    if not 1 <= k <= len(members) or seen[k] != 1:
        return 3
    predecessor = graph.objects(member, "predecessor")
    if k == 1:
        if predecessor:
            return 4
    elif len(predecessor) != 1 or not _is_ordinal(
        graph, members, predecessor[0], k - 1
    ):
        return 4
    digest = graph.objects(member, "contentDigest")
    if graph.binds(member) == "content":
        if len(digest) != 1 or graph.value(digest[0], _OCTETS) is None:
            return 5
    elif digest:
        return 5
    for name in ("orderMin", "orderMax"):
        if graph.datatype(graph.objects(member, name)[0]) != order_datatype:
            return 6
    return None


def _is_ordinal(graph: _Catalogue, members: set[int], node: int, ordinal: int) -> bool:
    """Whether `node` is a member that states exactly one `ordinal` of that value."""
    return node in members and graph.one(node, "ordinal", _UINT) == ordinal
