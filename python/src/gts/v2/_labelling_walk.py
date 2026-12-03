# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""The sequential L1 walk and its exact refusal boundary."""

from collections.abc import Generator, Iterable
from dataclasses import dataclass, replace
from functools import cmp_to_key
from itertools import pairwise

from ._certificates import (
    Call,
    ComponentCertificate,
    _compare_nested,
    _Search,
    _singletons,
    _smallest_source,
    certified_component,
    compare_certificates,
    drive_calls,
    order_components,
)
from ._labelling_charges import debit_completion, debit_fixing, line_units
from ._labelling_structure import Failure, PreparedInput
from ._twins import TwinClasses
from .budget import blocks
from .labelling import _MAX_UINT, LabellingRefused
from .refinement import Meter, RefinedComponent, individualize

type _Permutation = dict[bytes, bytes]


class LabellingLimitRefused(LabellingRefused):
    """A limit refusal carrying the first charge that crossed the threshold."""

    def __init__(
        self, broken_by: tuple[Failure, ...], source: bytes, nodes: int, units: int
    ) -> None:
        super().__init__("limit", "units")
        self.broken_by = broken_by
        self.source = source
        self.nodes = nodes
        self.units = units


@dataclass(slots=True)
class _Budget:
    ceiling: int
    broken_by: tuple[Failure, ...]
    units: int = 0
    source: bytes = b""
    nodes: int = 0

    def charge(self, units: int) -> None:
        if units == 0:
            return
        self.units = min(_MAX_UINT, self.units + units)
        if self.units > self.ceiling:
            assert self.nodes > 0 and self.broken_by
            raise LabellingLimitRefused(
                self.broken_by, self.source, self.nodes, self.units
            )


@dataclass(frozen=True, slots=True)
class _Walked:
    call: Call
    maps: tuple[_Permutation, ...]


type _WalkStep = Generator[RefinedComponent, _Walked, _Walked]


def _align(first: Call, second: Call) -> _Permutation:
    """Map the nodes of one certificate to the other's nodes at equal positions."""
    return {
        left: right
        for left, right in zip(
            first.ordered_nodes(), second.ordered_nodes(), strict=True
        )
        if left != right
    }


def _join_map(
    moved: _Permutation, target: frozenset[bytes], orbits: TwinClasses, known: list
) -> None:
    for node, image in moved.items():
        if node in target:
            assert image in target
            orbits.join(node, image)
    known.append(moved)


class _ComponentWalk:
    def __init__(
        self, search: _Search, budget: _Budget, meter: Meter | None = None
    ) -> None:
        self.search = search
        self.budget = budget
        # The work budget of the read, when the walk is one of its passes.
        self.meter = meter
        # The search-free run has its own classes.
        self.twins = TwinClasses()

    def run(self) -> _Walked:
        self.budget.charge(self.search.top.start_units)
        self.budget.charge(self.search.top.refinement_units)
        return drive_calls(self.search.top, self._call)

    def _call(self, component: RefinedComponent) -> _WalkStep:
        fixed = _singletons(component)
        smallest = _smallest_source(component)
        if fixed:
            result = yield from self._fix(component, fixed, smallest, 0, None, ())
            assert result is not None
            return result
        target = tuple(sorted(component.node_cells[0]))
        return (yield from self._branch(component, target, smallest))

    def _branch(
        self, component: RefinedComponent, target: tuple[bytes, ...], smallest: bytes
    ) -> _WalkStep:
        free = frozenset(node for cell in component.node_cells for node in cell)
        target_nodes = frozenset(target)
        witness_limit = max((1 << 22) // len(free), 8)
        witnesses: list[Call] = []
        known: list[_Permutation] = []
        orbits = TwinClasses()
        best: _Walked | None = None
        # The explored children whose certificate equals the best so far.
        tied: list[bytes] = []
        for vertex in target:
            # An orbit representative is always its least source identifier.
            if orbits.representative(vertex) != vertex:
                continue
            child = individualize(
                self.search.source,
                component,
                self.search.positions,
                vertex,
                self.meter,
            )
            self.budget.charge(child.refinement_units)
            result = yield from self._fix(
                child,
                _singletons(child),
                smallest,
                child.refinement_units,
                None if best is None else best.call,
                target if vertex == target[0] else (),
            )
            if result is None:
                continue
            if self.meter is not None:
                self.meter.debit(
                    "search_witnesses",
                    len(witnesses) * (1 + blocks(result.call.weight)),
                )
            previous = next(
                (w for w in witnesses if compare_certificates(w, result.call) == 0),
                None,
            )
            if previous is not None:
                if self.meter is not None:
                    self.meter.debit("map_check", line_units(self.search, component))
                self._add_maps(
                    (_align(previous, result.call),), free, target_nodes, orbits, known
                )
            elif len(witnesses) < witness_limit:
                witnesses.append(result.call)
            self._inherit_maps(result.maps, free, target_nodes, orbits, known)
            self._merge_twins(target, orbits)
            comparison = (
                -1 if best is None else compare_certificates(result.call, best.call)
            )
            if comparison < 0:
                best, tied = result, [vertex]
            elif comparison == 0:
                tied.append(vertex)
        assert best is not None
        # The attaining set is the union of the orbits of the explored attaining
        # children (L1 10.1, Lemma M). Every member of the target cell is explored or
        # in the orbit of an explored child, so the count is exact at every size of
        # the call, including above 2,048 free nodes, where a witness that the cap
        # does not keep names no map and two attaining children can stay in separate
        # orbits. The count uses only the comparisons the walk has already made.
        roots = {orbits.representative(vertex) for vertex in tied}
        attaining = sum(orbits.representative(vertex) in roots for vertex in target)
        return _Walked(
            replace(best.call, target_size=len(target), attaining=attaining),
            tuple(known),
        )

    def _fix(
        self,
        component: RefinedComponent,
        fixed: tuple[bytes, ...],
        smallest: bytes,
        refinement_units: int,
        best: Call | None,
        first_target: tuple[bytes, ...],
    ) -> Generator[RefinedComponent, _Walked, _Walked | None]:
        with self.search._positioned(fixed):
            free = 0
            if self.meter is not None:
                free = debit_fixing(self.search, self.meter, component, fixed)
            entries, fix_units = self.search._entries(component, fixed)
            entry_units = sum(1 + (len(encoded) + 7) // 8 for _, encoded in entries)
            if best is not None and (len(fixed), entries) > best.prefix():
                self.budget.charge(fix_units + entry_units)
                return None
            if self.meter is not None and free:
                self.meter.debit("split_remainder", free)
            remainder, split_units = self.search.nest(component)
            self.budget.charge(fix_units + entry_units + split_units)
            if first_target:
                self._test_twins(first_target)
            nested = []
            for child in remainder:
                result = yield child
                nested.append(result)
            weight = 0
            if self.meter is not None:
                weight = debit_completion(
                    self.search,
                    self.meter,
                    component,
                    entries,
                    [item.call for item in nested],
                )
            nested.sort(key=cmp_to_key(lambda a, b: _compare_nested(a.call, b.call)))
            call = Call(
                fixed,
                entries,
                tuple(item.call for item in nested),
                smallest,
                refinement_units,
                fix_units + split_units,
                weight=weight,
            )
            return _Walked(call, self._carried(nested, component))

    def _test_twins(self, target: tuple[bytes, ...]) -> None:
        first = target[0]
        index = self.search.permutation_index()
        units = 0
        for vertex in target[1:]:
            if self.twins.representative(first) == self.twins.representative(vertex):
                continue
            if self.meter is not None:
                self.meter.debit("twin_test", index.charge(first, vertex))
            passes, charge = index.test(first, vertex)
            units += charge
            if passes:
                self.twins.join(first, vertex)
        self.budget.charge(units)

    def _merge_twins(self, target: tuple[bytes, ...], orbits: TwinClasses) -> None:
        representatives: dict[bytes, bytes] = {}
        for vertex in target:
            root = self.twins.representative(vertex)
            orbits.join(representatives.setdefault(root, vertex), vertex)

    def _carried(
        self, nested: list[_Walked], component: RefinedComponent
    ) -> tuple[_Permutation, ...]:
        maps = [permutation for item in nested for permutation in item.maps]
        for left, right in pairwise(nested):
            if compare_certificates(left.call, right.call) == 0:
                exchange = _align(left.call, right.call)
                reverse = {image: node for node, image in exchange.items()}
                moved = exchange | reverse
                # The check of this EXCHANGE map is debited once, by
                # `debit_completion` (L1 8.6 item 11, `equal * line_units`); the
                # check itself charges nothing here. The maps that the nested calls
                # carry are not checked again.
                if self.search.permutation_index().preserves(moved):
                    maps.append(moved)
        return tuple(maps)

    def _add_maps(
        self,
        maps: Iterable[_Permutation],
        free: frozenset[bytes],
        target: frozenset[bytes],
        orbits: TwinClasses,
        known: list[_Permutation],
    ) -> None:
        """Check each map formed at this call and join the ones that pass.

        The caller debits the check (L1 8.6 item 11) before it calls this method.
        """
        index = self.search.permutation_index()
        for moved in maps:
            if moved.keys() <= free and index.preserves(moved):
                _join_map(moved, target, orbits, known)

    def _inherit_maps(
        self,
        maps: Iterable[_Permutation],
        free: frozenset[bytes],
        target: frozenset[bytes],
        orbits: TwinClasses,
        known: list[_Permutation],
    ) -> None:
        """Join the maps a completed child carries, without a second check.

        Each of these maps was checked and debited when it was formed (L1 8.6 item 11).
        """
        for moved in maps:
            if moved.keys() <= free:
                _join_map(moved, target, orbits, known)


def walk(
    prepared: PreparedInput, limit: int
) -> tuple[tuple[ComponentCertificate, ...], int]:
    """Walk every top component in source order and return the charged total."""
    searches = []
    for partition, dimensions in prepared.components:
        search = _Search(prepared.source, prepared.line_nodes, partition)
        searches.append((search, dimensions, search.first_failures(dimensions)))
    broken_by = tuple(
        sorted(item.failure for _, _, faults in searches for item in faults)
    )
    # The input split is the first charge and is at most the already computed allowance.
    budget = _Budget(max(limit, prepared.allowance), broken_by)
    budget.charge(prepared.split_units)
    completed = []
    for search, dimensions, diagnostic in searches:
        budget.source = _smallest_source(search.top)
        budget.nodes = dimensions.blank_nodes
        result = _ComponentWalk(search, budget).run()
        completed.append((search, dimensions, diagnostic, result.call))
    components = [
        certified_component(call, search.top, dimensions, diagnostic)
        for search, dimensions, diagnostic, call in completed
    ]
    return order_components(components), budget.units
