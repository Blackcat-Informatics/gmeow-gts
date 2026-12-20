# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""PF-container checks over the visible dataset and the graph states of a file.

Check 14 judges one segment header and is run where the segment closes; every other
check judges the file once (PF-container section 6).
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from typing import TYPE_CHECKING

from .dictionary import Blank, Iri, TermPool, Triple
from .record_fold import ResolvedBinding
from .records import BlobReference, Referent, StateReference
from .rows import AnnotationRow, QuadRow, ReifierBindingRow, Row, remap_row

if TYPE_CHECKING:
    from .blobs import BlobEntry
    from .content import ContentFold, GraphState

CONTAINER_PROFILE = 6
CONTAINER_CHECKS = 17
CANONICAL_CLAIM = 14

_NAMESPACE = "https://w3id.org/gts/pf/container#"
_TYPE = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type"
_BOOL, _UINT, _TIME, _OCTETS = 1, 2, 4, 5
_LATE = 15

type _Property = tuple[str, int, int | None, str]

# Name, least and greatest number of statements, and the range of the objects
# (PF-container 3.3 and 3.4). `None` is no greatest number.
_EXPORT_PROPERTIES: tuple[_Property, ...] = (
    ("previousExport", 0, 1, "export"),
    ("root", 1, 1, "iri"),
    ("retrievedBy", 1, 1, "iri"),
    ("exportedAt", 1, 1, "time"),
    ("complete", 1, 1, "truth"),
)
# `relationType` is judged beside `auxiliaryFor`; its number is not fixed alone.
_OBSERVATION_PROPERTIES: tuple[_Property, ...] = (
    ("export", 1, 1, "export"),
    ("resource", 1, 1, "iri"),
    ("retrievedIri", 0, 1, "iri"),
    ("kind", 1, 1, "kind"),
    ("retrievedAt", 1, 1, "time"),
    ("lastModified", 0, 1, "time"),
    ("mediaType", 0, 1, "octets"),
    ("entityTag", 0, 1, "octets"),
    ("graph", 0, 1, "node"),
    ("status", 0, 1, "count"),
    ("auxiliaryFor", 0, 1, "iri"),
    ("contains", 0, None, "iri"),
    ("parent", 0, 1, "iri"),
    ("managedPredicate", 0, None, "iri"),
)
_KINDS = (
    "RdfResource",
    "NonRdfResource",
    "ContainerResource",
    "Unreadable",
    "Absent",
)
_NAMES = (
    "Export",
    "Observation",
    "relationType",
    *_KINDS,
    *(name for name, *_ in _EXPORT_PROPERTIES),
    *(name for name, *_ in _OBSERVATION_PROPERTIES),
)


def violations(
    fold: ContentFold,
    checks: int,
    *,
    suppress_frames: int,
    states: Sequence[GraphState],
) -> Iterator[tuple[int, int]]:
    """Yield the check and its count of judged items, for each failing check.

    `suppress_frames` is the count of check 1, which reads the items of the file and
    not its fold; `states` are the graph states that the read resolved. Check 14
    runs for each segment and is not yielded here.
    """
    archive = _Archive(fold)
    chain = archive.chain()
    defined = (
        chain is not None
        and archive.export_properties() == 0
        and archive.observation_properties() == 0
        and archive.observation_duplicate() == 0
    )
    current = archive.current(chain) if chain is not None and defined else (0, 0, 0)
    late = archive.late(states) if checks >= _LATE else (0, 0, 0)
    for check in range(1, min(checks, CONTAINER_CHECKS) + 1):
        if check == CANONICAL_CLAIM:
            continue
        match check:
            case 1:
                failed = suppress_frames
            case 2:
                failed = archive.export_state()
            case 3:
                failed = 0 if chain is not None else max(len(archive.exports), 1)
            case 4:
                failed = archive.export_properties()
            case 5:
                failed = archive.observation_properties()
            case 6:
                failed = archive.observation_duplicate()
            case 7:
                failed = archive.kind_content()
            case 8:
                failed = archive.graph_shared()
            case 9:
                failed = archive.graph_orphan()
            case 10:
                failed = archive.blank_shared()
            case 11 | 12 | 13:
                failed = current[check - 11]
            case _:
                failed = late[check - _LATE]
        if failed:
            yield check, failed


class _Archive:
    """The default graph, visible lines, bindings and VALUES of the file's fold."""

    def __init__(self, fold: ContentFold) -> None:
        self.fold = fold
        self.pool: TermPool = fold.terms
        data = fold.visible_dataset
        self.lines = data.lines
        self.values = dict(fold.values)
        self.out: dict[int, dict[int, list[int]]] = {}
        for row in self.lines:
            if isinstance(row, QuadRow) and row.graph is None:
                self.out.setdefault(row.subject, {}).setdefault(
                    row.predicate, []
                ).append(row.object)
        self.bindings: dict[int, list[Referent]] = {}
        for binding in data.bindings:
            if isinstance(binding.term, int):
                self.bindings.setdefault(binding.term, []).append(binding.referent)
        self.vocabulary = {
            name: self.pool.lookup(Iri(_NAMESPACE + name)) for name in _NAMES
        }
        self.exports = self._of_class("Export")
        self.observations = self._of_class("Observation")
        self.kinds = {
            term_id for name in _KINDS if (term_id := self.vocabulary[name]) is not None
        }
        self.graph_owners = self._graph_owners()

    def _of_class(self, name: str) -> set[int]:
        kind = self.pool.lookup(Iri(_TYPE))
        found = self.vocabulary[name]
        if kind is None or found is None:
            return set()
        return {
            subject
            for subject, predicates in self.out.items()
            if found in predicates.get(kind, ())
        }

    def objects(self, node: int, name: str) -> list[int]:
        predicate = self.vocabulary[name]
        if predicate is None:
            return []
        return self.out.get(node, {}).get(predicate, [])

    def one(self, node: int, name: str) -> int | None:
        found = self.objects(node, name)
        return found[0] if len(found) == 1 else None

    def in_range(self, term_id: int, kind: str) -> bool:
        """Return whether the object is in a range of 3.2 to 3.4 (PF-container-11)."""
        is_iri = isinstance(self.pool.term(term_id), Iri)
        pair = self.values.get(term_id)
        match kind:
            case "iri":
                return is_iri
            case "node":
                return is_iri or isinstance(self.pool.term(term_id), Blank)
            case "export":
                return is_iri and term_id in self.exports
            case "kind":
                return term_id in self.kinds
            case "time":
                return pair is not None and pair.kind == _TIME
            case "truth":
                return pair is not None and pair.kind == _BOOL
            case "count":
                return pair is not None and pair.kind == _UINT
            case "octets":
                return (
                    pair is not None
                    and pair.kind == _OCTETS
                    and isinstance(pair.value, bytes)
                    and len(pair.value) > 0
                )
        raise ValueError(f"unknown range {kind}")

    def holds(self, subject: int, properties: tuple[_Property, ...]) -> bool:
        for name, least, most, kind in properties:
            found = self.objects(subject, name)
            if len(found) < least or (most is not None and len(found) > most):
                return False
            if not all(self.in_range(term_id, kind) for term_id in found):
                return False
        return True

    def has_any(self, subject: int, properties: Sequence[str]) -> bool:
        return any(self.objects(subject, name) for name in properties)

    def kind_of(self, observation: int) -> str | None:
        """Return the kind name of an observation with exactly one valid kind."""
        found = self.one(observation, "kind")
        if found is None:
            return None
        return next((n for n in _KINDS if self.vocabulary[n] == found), None)

    def _graph_owners(self) -> dict[int, set[int]]:
        owners: dict[int, set[int]] = {}
        for observation in self.observations:
            for name in self.objects(observation, "graph"):
                owners.setdefault(name, set()).add(observation)
        return owners

    def export_state(self) -> int:
        """Check 2."""
        return sum(
            1
            for export in self.exports
            if not (
                len(found := self.bindings.get(export, [])) == 1
                and isinstance(found[0], StateReference)
            )
        )

    def chain(self) -> dict[int, int] | None:
        """Check 3: the place of each export, when the exports form one chain."""
        firsts = [x for x in self.exports if not self.objects(x, "previousExport")]
        if len(firsts) != 1:
            return None
        first = firsts[0]
        named: dict[int, int] = {}
        for export in self.exports:
            for earlier in self.objects(export, "previousExport"):
                named[earlier] = named.get(earlier, 0) + 1
        if any(times > 1 for times in named.values()):
            return None
        places: dict[int, int] = {}
        for export in self.exports:
            walked = [export]
            at = export
            while at != first:
                previous = self.objects(at, "previousExport")
                if (
                    len(previous) != 1
                    or previous[0] not in self.exports
                    or previous[0] in walked
                ):
                    return None
                at = previous[0]
                walked.append(at)
            places[export] = len(walked) - 1
        return places

    def export_properties(self) -> int:
        """Check 4."""
        return sum(
            1
            for export in self.exports
            if not isinstance(self.pool.term(export), Iri)
            or not self.holds(export, _EXPORT_PROPERTIES)
        )

    def observation_properties(self) -> int:
        """Check 5."""
        observation_names = (*(n for n, *_ in _OBSERVATION_PROPERTIES), "relationType")
        export_names = tuple(name for name, *_ in _EXPORT_PROPERTIES)
        failed = 0
        for subject in self.out:
            if subject in self.observations:
                auxiliary = self.objects(subject, "auxiliaryFor")
                relation = self.objects(subject, "relationType")
                wrong = (
                    not self.holds(subject, _OBSERVATION_PROPERTIES)
                    or len(relation) != (1 if auxiliary else 0)
                    or not all(self.in_range(item, "octets") for item in relation)
                )
            else:
                wrong = self.has_any(subject, observation_names)
            if not wrong and subject not in self.exports:
                wrong = self.has_any(subject, export_names)
            failed += wrong
        return failed

    def observation_duplicate(self) -> int:
        """Check 6."""
        by_pair: dict[tuple[frozenset[int], frozenset[int]], list[int]] = {}
        for observation in self.observations:
            resources = frozenset(self.objects(observation, "resource"))
            exports = frozenset(self.objects(observation, "export"))
            if resources and exports:
                by_pair.setdefault((resources, exports), []).append(observation)
        return sum(len(found) for found in by_pair.values() if len(found) > 1)

    def kind_content(self) -> int:
        """Check 7."""
        failed = 0
        for observation in self.observations:
            kind = self.kind_of(observation)
            if kind is None:
                continue
            count = {
                name: len(self.objects(observation, name))
                for name in (
                    "graph",
                    "status",
                    "contains",
                    "mediaType",
                    "entityTag",
                    "lastModified",
                )
            }
            found = self.bindings.get(observation, [])
            blob = len(found) == 1 and isinstance(found[0], BlobReference)
            match kind:
                case "RdfResource":
                    holds = (
                        count["graph"] == 1
                        and not found
                        and count["status"] == 0
                        and count["contains"] == 0
                    )
                case "NonRdfResource":
                    holds = (
                        count["graph"] == 0
                        and blob
                        and count["status"] == 0
                        and count["contains"] == 0
                        and count["mediaType"] > 0
                    )
                case "ContainerResource":
                    holds = count["graph"] <= 1 and not found and count["status"] == 0
                case "Unreadable":
                    holds = (
                        count["graph"] == 0
                        and not found
                        and count["status"] <= 1
                        and count["contains"] == 0
                    )
                case _:
                    holds = not found and all(
                        count[name] == 0
                        for name in (
                            "graph",
                            "status",
                            "contains",
                            "mediaType",
                            "entityTag",
                            "lastModified",
                        )
                    )
            failed += not holds
        return failed

    def graph_shared(self) -> int:
        """Check 8."""
        shared: set[int] = set()
        for owners in self.graph_owners.values():
            if len(owners) > 1:
                shared |= owners
        return len(shared)

    def graph_orphan(self) -> int:
        """Check 9."""
        graphs = {row.graph for row in self.lines if row.graph is not None}
        return sum(1 for graph in graphs if graph not in self.graph_owners)

    def _blanks(self, root: int, found: set[int]) -> None:
        pending = [root]
        while pending:
            term_id = pending.pop()
            term = self.pool.term(term_id)
            if isinstance(term, Blank):
                found.add(term_id)
            elif isinstance(term, Triple):
                pending.extend((term.subject, term.predicate, term.object))

    def blank_shared(self) -> int:
        """Check 10."""
        naming = self.vocabulary["graph"]
        graphs: dict[int, set[int | None]] = {}
        for line in self.lines:
            found: set[int] = set()
            for slot in _slots(line):
                self._blanks(slot, found)
            excepted = (
                line.object
                if isinstance(line, QuadRow)
                and line.graph is None
                and line.predicate == naming
                and line.subject in self.observations
                and isinstance(self.pool.term(line.object), Blank)
                else None
            )
            for blank in found:
                if blank != excepted:
                    graphs.setdefault(blank, set()).add(line.graph)
        return sum(
            1
            for places in graphs.values()
            if len(places) > 1
            and any(place in self.graph_owners for place in places if place is not None)
        )

    def current(self, chain: dict[int, int]) -> tuple[int, int, int]:
        """Checks 11 to 13 over the current observations (PF-container section 2)."""
        current: dict[int, tuple[int, int]] = {}
        for observation in sorted(self.observations):
            resource = self.one(observation, "resource")
            export = self.one(observation, "export")
            if resource is None or export is None or export not in chain:
                continue
            place = chain[export]
            held = current.get(resource)
            if held is None or place > held[0]:
                current[resource] = (place, observation)
        absent = self.vocabulary["Absent"]
        latest = {
            resource: observation for resource, (_, observation) in current.items()
        }

        def objects(resource: int, name: str) -> list[int]:
            observation = latest.get(resource)
            return [] if observation is None else self.objects(observation, name)

        def live(resource: int) -> bool:
            observation = latest.get(resource)
            return observation is not None and self.one(observation, "kind") != absent

        lives = {resource for resource in latest if live(resource)}
        auxiliary = sum(
            1
            for resource in lives
            if any(not live(named) for named in objects(resource, "auxiliaryFor"))
        )
        containment = sum(
            1
            for resource in lives
            if any(member not in latest for member in objects(resource, "contains"))
        )
        children: dict[int, list[int]] = {}
        for resource in lives:
            for name in ("parent", "auxiliaryFor"):
                for named in objects(resource, name):
                    children.setdefault(named, []).append(resource)
        top = max(chain, key=lambda export: chain[export], default=None)
        reachable = set(() if top is None else self.objects(top, "root"))
        pending = list(reachable)
        while pending:
            holder = pending.pop()
            reached = [m for m in objects(holder, "contains") if m in lives]
            for resource in (*reached, *children.get(holder, ())):
                if resource not in reachable:
                    reachable.add(resource)
                    pending.append(resource)
        return auxiliary, containment, len(lives - reachable)

    def late(self, states: Sequence[GraphState]) -> tuple[int, int, int]:
        """Checks 15 to 17 against the graph state that each export names."""
        by_identifier = {state.identifier: state for state in states}
        failed: tuple[set[int], set[int], set[int]] = (set(), set(), set())
        folds: dict[bytes, _State] = {}
        observed: dict[int, list[int]] = {}
        for observation in sorted(self.out):
            for export in self.objects(observation, "export"):
                observed.setdefault(export, []).append(observation)
        for export in sorted(self.exports):
            for referent in self.bindings.get(export, []):
                if not isinstance(referent, StateReference):
                    continue
                held = by_identifier.get(referent.identifier)
                if held is None:
                    continue
                state = folds.setdefault(referent.identifier, _State(self.pool, held))
                for observation in observed.get(export, ()):
                    if self.observation_late(observation, state):
                        failed[0].add(observation)
                    if self.graph_late(observation, state):
                        failed[1].add(observation)
                    if self.blob_late(observation, state):
                        failed[2].add(observation)
        return len(failed[0]), len(failed[1]), len(failed[2])

    def _subject_of(self, triple: int) -> int | None:
        term = self.pool.term(triple)
        return term.subject if isinstance(term, Triple) else None

    def observation_late(self, observation: int, state: _State) -> bool:
        """Check 15: a line of section 2 (a) that the state does not hold."""
        reifiers = {
            row.reifier
            for row in self.lines
            if isinstance(row, ReifierBindingRow)
            and row.graph is None
            and self._subject_of(row.triple) == observation
        }
        for row in self.lines:
            if row.graph is not None:
                continue
            match row:
                case QuadRow():
                    named = row.subject == observation
                case ReifierBindingRow():
                    named = self._subject_of(row.triple) == observation
                case AnnotationRow():
                    named = row.reifier in reifiers
                case _:
                    named = False
            if named and not state.holds(row):
                return True
        return False

    def graph_late(self, observation: int, state: _State) -> bool:
        """Check 16: a line of the observation's graph that the state does not hold."""
        names = set(self.objects(observation, "graph"))
        return any(
            not state.holds(row)
            for row in self.lines
            if row.graph is not None and row.graph in names
        )

    def blob_late(self, observation: int, state: _State) -> bool:
        """Check 17: the blob binding, entry or completeness differs in the state."""
        local = state.ref(observation)
        file_entries = {entry.name: entry for entry in self.fold.blobs.entries}
        for referent in self.bindings.get(observation, []):
            if not isinstance(referent, BlobReference):
                continue
            name = (referent.algorithm, referent.digest)
            entry = state.entries.get(name)
            if entry is None:
                return True
            held = file_entries.get(name)
            bound = ResolvedBinding(local, referent) in state.fold.records.bindings
            if (
                not bound
                or held is None
                or not _same_entry(entry, held)
                or (entry.present and entry.state == "incomplete")
            ):
                return True
        return False


def _slots(row: Row) -> tuple[int, ...]:
    """Return every term slot of a line, the graph slot included."""
    terms: tuple[int, ...]
    match row:
        case QuadRow():
            terms = (row.subject, row.predicate, row.object)
        case ReifierBindingRow():
            terms = (row.reifier, row.triple)
        case AnnotationRow():
            terms = (row.reifier, row.predicate, row.object)
        case _:
            terms = ()
    return terms if row.graph is None else (*terms, row.graph)


def _same_entry(left: BlobEntry, right: BlobEntry) -> bool:
    """Return whether two blob set entries agree in every field (P4 5)."""
    return (
        left.present == right.present
        and left.length == right.length
        and left.media_types == right.media_types
    )


class _State:
    """The fold of a graph state, with the terms of the file mapped into it."""

    def __init__(self, file_pool: TermPool, state: GraphState) -> None:
        self.file = file_pool
        self.fold = state.fold
        self.lines = state.fold.lines.lines
        self.entries = {entry.name: entry for entry in state.fold.blobs.entries}
        self._mapped: dict[int, int] = {}

    def ref(self, root: int) -> int:
        """Return the state's id of a term of the file, or `-1` when it has none.

        A blank node is the node of the same segment ordinal and label
        (PF-container-13).
        """
        pending = [root]
        while pending:
            term_id = pending[-1]
            if term_id in self._mapped:
                pending.pop()
                continue
            term = self.file.term(term_id)
            if isinstance(term, Triple):
                parts = (term.subject, term.predicate, term.object)
                missing = [part for part in parts if part not in self._mapped]
                if missing:
                    pending.extend(missing)
                    continue
                mapped = tuple(self._mapped[part] for part in parts)
                found = (
                    None if -1 in mapped else self.fold.terms.lookup(Triple(*mapped))
                )
            else:
                found = self.fold.terms.lookup(term)
            self._mapped[term_id] = -1 if found is None else found
            pending.pop()
        return self._mapped[root]

    def holds(self, row: Row) -> bool:
        """Return whether a line of the file is a line of the state's fold."""
        return remap_row(row, self.ref) in self.lines
