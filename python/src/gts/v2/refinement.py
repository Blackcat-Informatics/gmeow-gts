# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""L1 incidence components and ordered colour refinement."""

from collections import defaultdict
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from heapq import heapify, heappop, heappush
from typing import Protocol

from .budget import rounds
from .labelling import LabellingInput

type _Label = tuple[int, ...]
type _Key = tuple[_Label, ...]
type _Cell = tuple[int, int]
type _ByNode = dict[bytes, dict[int, _Label]]
type _ByLine = dict[int, dict[bytes, _Label]]


class Meter(Protocol):
    """The debits of one labelling pass: each is made before the work it measures."""

    def debit(self, item: str, units: int) -> None: ...


def _split_debits[Vertex](
    keys: Mapping[Vertex, Sequence[_Label]], cell_size: int, meter: Meter
) -> None:
    """Debit the label sort, key allocation and key sort of one SPLIT (L1 8.6).

    The items of the split are the keys of the vertices that have an incidence to the
    splitter and one bucket for the vertices that have none. All sizes are logical:
    a label of `m` integers is `8 + 8m` bytes and a key of `t` labels is `8 + 8t + 8
    (m_1 + .. + m_t)`.
    """
    label_sort = allocation = key_sizes = 0
    for key in keys.values():
        label_blocks = 0
        elements = 0
        for label in key:
            label_blocks += 2 + len(label)
            elements += len(label)
        label_sort += rounds(len(key)) * label_blocks
        size = 2 + len(key) + elements
        allocation += size
        key_sizes += size
    bucket = len(keys) < cell_size
    if bucket:
        allocation += 2
        key_sizes += 2
    meter.debit("label_sort", label_sort)
    meter.debit("allocation_keys", allocation)
    meter.debit("key_sort", rounds(len(keys) + bucket) * key_sizes)


class _Partition[Vertex]:
    def __init__(self, groups: Iterable[set[Vertex]]) -> None:
        self.cells: dict[int, set[Vertex]] = {}
        self.colours: dict[Vertex, int] = {}
        colour = 0
        for group in groups:
            self.cells[colour] = group
            self.colours.update((vertex, colour) for vertex in group)
            colour += len(group)

    def split(self, colour: int, keys: Mapping[Vertex, _Key]) -> list[_Cell]:
        source = self.cells[colour]
        groups: dict[_Key, set[Vertex]] = {}
        for vertex, key in keys.items():
            groups.setdefault(key, set()).add(vertex)
        if len(groups) == 1 and len(keys) == len(source):
            return []
        if len(keys) < len(source):
            source.difference_update(keys)
            groups[()] = source
        fragments = []
        original_colour = colour
        for key in sorted(groups):
            group = groups[key]
            self.cells[colour] = group
            if colour != original_colour:
                self.colours.update((vertex, colour) for vertex in group)
            fragments.append((colour, len(group)))
            colour += len(group)
        return fragments

    def ordered(self) -> tuple[frozenset[Vertex], ...]:
        return tuple(frozenset(self.cells[colour]) for colour in sorted(self.cells))


def _refine_from[Source, Target](
    vertices: set[Source],
    target: _Partition[Target],
    incidences: Mapping[Source, Mapping[Target, _Label]],
    target_side: int,
    queue: list[tuple[int, int]],
    queued: set[tuple[int, int]],
    meter: Meter | None = None,
) -> None:
    labels: dict[int, dict[Target, list[_Label]]] = {}
    for vertex in vertices:
        for neighbour, label in incidences[vertex].items():
            colour = target.colours[neighbour]
            if len(target.cells[colour]) > 1:
                labels.setdefault(colour, {}).setdefault(neighbour, []).append(label)
    for colour in sorted(labels):
        touched = labels[colour]
        if meter is not None:
            _split_debits(touched, len(target.cells[colour]), meter)
        keys = {vertex: tuple(sorted(key)) for vertex, key in touched.items()}
        fragments = target.split(colour, keys)
        if not fragments:
            continue
        omit = None
        if (target_side, colour) not in queued:
            # A tie leaves out the fragment of smallest colour.
            omit = max(fragments, key=lambda fragment: (fragment[1], -fragment[0]))[0]
        for new_colour, _ in fragments:
            pair = (target_side, new_colour)
            if new_colour != omit and pair not in queued:
                queued.add(pair)
                heappush(queue, pair)


@dataclass(slots=True)
class _Incidences:
    by_node: _ByNode
    by_line: _ByLine
    node_units: dict[bytes, int]
    line_units: dict[int, int]


@dataclass(frozen=True, slots=True)
class RefinedComponent:
    node_cells: tuple[frozenset[bytes], ...]
    line_cells: tuple[frozenset[int], ...]
    start_units: int
    refinement_units: int
    incidences: _Incidences = field(compare=False, repr=False)


def _refine_component(
    source: LabellingInput,
    component_nodes: set[bytes],
    component_lines: set[int],
    incidences: _Incidences,
    meter: Meter | None = None,
) -> RefinedComponent:
    initial: dict[bytes, set[int]] = {}
    start_units = 0
    for vertex in component_lines:
        encoded = source.mask(vertex, {})
        initial.setdefault(encoded, set()).add(vertex)
        start_units += 1 + (len(encoded) + 7) // 8
    nodes = _Partition((component_nodes,))
    lines = _Partition(initial[encoded] for encoded in sorted(initial))
    queue = [(0, 0), *((1, colour) for colour in lines.cells)]
    return _refine(nodes, lines, incidences, queue, start_units, meter)


def _refine(
    nodes: _Partition[bytes],
    lines: _Partition[int],
    incidences: _Incidences,
    queue: list[tuple[int, int]],
    start_units: int,
    meter: Meter | None = None,
) -> RefinedComponent:
    heapify(queue)
    queued = set(queue)
    refinement_units = 0
    while queue:
        side, colour = queue[0]
        if side == 0:
            units = sum(incidences.node_units[node] for node in nodes.cells[colour])
        else:
            units = sum(incidences.line_units[line] for line in lines.cells[colour])
        if meter is not None:
            meter.debit("refine", units)
        refinement_units += units
        heappop(queue)
        queued.remove((side, colour))
        if side == 0:
            _refine_from(
                nodes.cells[colour], lines, incidences.by_node, 1, queue, queued, meter
            )
        else:
            _refine_from(
                lines.cells[colour], nodes, incidences.by_line, 0, queue, queued, meter
            )
    return RefinedComponent(
        nodes.ordered(), lines.ordered(), start_units, refinement_units, incidences
    )


def _incidences(
    source: LabellingInput, lines: Iterable[int], fixed: Mapping[bytes, int]
) -> _Incidences:
    by_node: _ByNode = defaultdict(dict)
    node_units: dict[bytes, int] = defaultdict(int)
    line_units: dict[int, int] = {}
    by_line = {index: source.incidences(index, fixed) for index in lines}
    for line, labels in by_line.items():
        line_units[line] = sum(map(len, labels.values()))
        for node, label in labels.items():
            by_node[node][line] = label
            node_units[node] += len(label)
    return _Incidences(by_node, by_line, node_units, line_units)


def _components(
    inc: _Incidences, ranks: Mapping[bytes, int]
) -> Iterator[tuple[set[bytes], set[int]]]:
    by_node, by_line = inc.by_node, inc.by_line
    unseen = set(by_node)
    for first in sorted(by_node, key=ranks.__getitem__):
        if first not in unseen:
            continue
        pending = [first]
        unseen.remove(first)
        nodes = {first}
        lines: set[int] = set()
        while pending:
            for line in by_node[pending.pop()]:
                if line in lines:
                    continue
                lines.add(line)
                for neighbour in by_line[line]:
                    if neighbour in unseen:
                        unseen.remove(neighbour)
                        pending.append(neighbour)
                        nodes.add(neighbour)
        yield nodes, lines


def refine_top_components(source: LabellingInput) -> tuple[RefinedComponent, ...]:
    """Discover incidence components and apply the L1 fresh start to each."""
    return tuple(
        _refine_component(source, nodes, lines, _incidences(source, lines, {}))
        for nodes, lines in source.top_components()
    )


def _line_vertices(component: RefinedComponent) -> Iterator[int]:
    for cell in component.line_cells:
        yield from cell


def individualize(
    component: RefinedComponent,
    vertex: bytes,
    meter: Meter | None = None,
) -> RefinedComponent:
    """Split one node from its stable cell and refine the resulting partitions."""
    nodes = _Partition(set(cell) for cell in component.node_cells)
    colour = nodes.colours[vertex]
    cell = nodes.cells[colour]
    if len(cell) < 2:
        raise ValueError("individualization requires a non-singleton node cell")
    queued_colour = colour + 1 if len(cell) == 2 else colour
    cell.remove(vertex)
    nodes.cells[colour] = {vertex}
    nodes.cells[colour + 1] = cell
    nodes.colours.update((other, colour + 1) for other in cell)
    lines = _Partition(set(cell) for cell in component.line_cells)
    return _refine(nodes, lines, component.incidences, [(0, queued_colour)], 0, meter)


def inherit_components(
    source: LabellingInput, parent: RefinedComponent, fixed: Mapping[bytes, int]
) -> tuple[RefinedComponent, ...]:
    """Restrict the parent's stable cells to its remaining free components."""
    if all(node in fixed for cell in parent.node_cells for node in cell):
        return ()
    incidences = _incidences(source, _line_vertices(parent), fixed)
    node_order = {
        node: index for index, cell in enumerate(parent.node_cells) for node in cell
    }
    line_order = {
        line: index for index, cell in enumerate(parent.line_cells) for line in cell
    }
    return tuple(
        RefinedComponent(
            _restrict(nodes, node_order),
            _restrict(lines, line_order),
            0,
            0,
            incidences,
        )
        for nodes, lines in _components(incidences, source._ranks)
    )


def _restrict[Vertex](
    vertices: Iterable[Vertex], order: Mapping[Vertex, int]
) -> tuple[frozenset[Vertex], ...]:
    groups: dict[int, set[Vertex]] = defaultdict(set)
    for vertex in vertices:
        groups[order[vertex]].add(vertex)
    return tuple(frozenset(groups[index]) for index in sorted(groups))
