# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""The labelling debits that the walk and the search-free pass share (L1 8.6)."""

from collections.abc import Callable, Generator, Sequence
from functools import cmp_to_key
from itertools import pairwise

from ._certificates import (
    Call,
    _compare_nested,
    _Search,
    _singletons,
    compare_certificates,
    drive_calls,
)
from ._labelling_structure import ComponentDimensions, Diagnostic, Failure
from .budget import blocks, sort_charge
from .refinement import Meter, RefinedComponent, individualize

CERTIFICATE_FIXED_SIZE = 24
ENTRY_FIXED_SIZE = 8


def line_units(search: _Search, component: RefinedComponent) -> int:
    """Return the start charges of the lines of a call (L1 8.1 (a)): one map check."""
    return sum(
        1 + blocks(search.source.free_shape(index)[0])
        for cell in component.line_cells
        for index in cell
    )


def debit_fixing(
    search: _Search, meter: Meter, component: RefinedComponent, fixed: tuple[bytes, ...]
) -> int:
    """Debit the FIX-SUM and the entry sort of a fixing (L1 8.6 item 5).

    Returns the size of the free remainder for the debit of item 6, which the caller
    makes only when it goes on to discover the nested components. The call must stand
    before ``search._positioned(fixed)``.
    """
    plan = search.plan(component, fixed)
    meter.debit("fix_sum", plan.fix_units + plan.entry_units)
    meter.debit(
        "sort_entries",
        sort_charge(ENTRY_FIXED_SIZE + length for length in plan.entry_lengths),
    )
    return plan.remainder


def align(first: Call, second: Call) -> dict[bytes, bytes]:
    """Map the nodes of one certificate to the other's nodes at equal positions."""
    return {
        left: right
        for left, right in zip(
            first.ordered_nodes(), second.ordered_nodes(), strict=True
        )
        if left != right
    }


def complete_children[Child](
    search: _Search,
    meter: Meter | None,
    component: RefinedComponent,
    children: list[Child],
    certificate: Callable[[Child], Call],
) -> list[dict[bytes, bytes]]:
    """Order nested calls and check each new EXCHANGE at its own debit (8.6)."""
    exchanges: list[dict[bytes, bytes]] = []
    if len(children) < 2:
        return exchanges
    if meter is not None:
        meter.debit(
            "sort_children",
            sort_charge(
                ENTRY_FIXED_SIZE + certificate(child).weight for child in children
            ),
        )

    def compare(left: Child, right: Child) -> int:
        return _compare_nested(certificate(left), certificate(right))

    children.sort(key=cmp_to_key(compare))
    for left, right in pairwise(map(certificate, children)):
        if compare_certificates(left, right) != 0:
            continue
        if meter is not None:
            meter.debit("map_check", line_units(search, component))
        exchange = align(left, right)
        moved = exchange | {image: node for node, image in exchange.items()}
        if search.permutation_index().preserves(moved):
            exchanges.append(moved)
    return exchanges


def debit_certificate(
    meter: Meter, entries: Sequence[tuple[int, bytes]], nested: Sequence[Call]
) -> int:
    """Debit the completed certificate's logical size (8.6 item 8)."""
    weight = (
        CERTIFICATE_FIXED_SIZE
        + sum(ENTRY_FIXED_SIZE + len(encoded) for _, encoded in entries)
        + sum(call.weight for call in nested)
    )
    meter.debit("certificate", 1 + blocks(weight))
    return weight


type _PassStep = Generator[RefinedComponent, "Call | None", "Call | None"]


class SearchFreePass:
    """The search-free pass of one top component, debited event by event.

    A rule 3 call tests its target cell against the smallest source identifier until
    the first failure, which it records and does not descend into. A call whose nested
    call did not complete does not complete either.
    """

    def __init__(
        self, search: _Search, dimensions: ComponentDimensions, meter: Meter
    ) -> None:
        self.search = search
        self.dimensions = dimensions
        self.meter = meter
        self.failures: list[Diagnostic] = []

    def run(self) -> tuple[Diagnostic, ...]:
        drive_calls(self.search.top, self._call)
        return tuple(self.failures)

    def _call(self, component: RefinedComponent) -> _PassStep:
        search = self.search
        smallest = search.smallest_source(component)
        refinement_units = 0
        fixed = _singletons(component)
        if not fixed:
            target = sorted(
                component.node_cells[0], key=search.source._ranks.__getitem__
            )
            if not self._tests(target):
                failure = Failure(
                    len(search.positions),
                    len(target),
                    self.dimensions.blank_nodes,
                    self.dimensions.lines,
                )
                self.failures.append(
                    Diagnostic(failure, search.smallest_source(search.top), target[0])
                )
                return None
            component = individualize(component, target[0], self.meter)
            refinement_units = component.refinement_units
            fixed = _singletons(component)
        remainder = debit_fixing(search, self.meter, component, fixed)
        with search._positioned(fixed):
            entries, fix_units = search._entries(component, fixed)
            if remainder:
                self.meter.debit("split_remainder", remainder)
            remaining, _ = search.nest(component)
            nested: list[Call] = []
            complete = True
            for child in remaining:
                result = yield child
                if result is None:
                    complete = False
                else:
                    nested.append(result)
            if not complete:
                return None
            complete_children(
                search, self.meter, component, nested, lambda child: child
            )
            weight = debit_certificate(self.meter, entries, nested)
            return Call(
                fixed,
                entries,
                tuple(nested),
                search.source._ranks[smallest],
                refinement_units,
                fix_units,
                weight=weight,
            )

    def _tests(self, target: list[bytes]) -> bool:
        """Test the smallest member against the others; debit each test first."""
        search = self.search
        index = search.permutation_index()
        first = target[0]
        for vertex in target[1:]:
            if search.twin_classes.representative(
                first
            ) == search.twin_classes.representative(vertex):
                continue
            self.meter.debit("twin_test", index.charge(first, vertex))
            passes, _ = index.test(first, vertex)
            if not passes:
                return False
            search.twin_classes.join(first, vertex)
        return True
