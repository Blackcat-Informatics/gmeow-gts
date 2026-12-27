# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""The metered L1 run: the labelling schedule of the work budget (L1 8.6).

``label_budgeted`` is the reference path. It performs every debit of the schedule, in
the order of the passes, before the operation that the debit measures. It runs the
search-free pass first and the walk second; the labelling of the input and the
statistics it returns are those of ``label``.
"""

from ._certificates import (
    _Search,
    canonical_map,
    certified_component,
    order_components,
)
from ._labelling_charges import SearchFreePass
from ._labelling_result import (
    LabellingResult,
    _component_statistics,
    _input_statistics,
    label,
)
from ._labelling_structure import PreparedInput, measure_component
from ._labelling_walk import _Budget, _ComponentWalk
from .budget import UINT_MAX, LabellingMeter, blocks, rounds
from .labelling import LabellingInput
from .refinement import _incidences, _refine_component


class _Tee:
    """Forward a debit to the meter and keep it, so that a pass can repeat it."""

    def __init__(self, meter: LabellingMeter) -> None:
        self.meter = meter
        self.entries: list[tuple[str, int]] = []

    def debit(self, item: str, units: int) -> None:
        self.meter.debit(item, units)
        self.entries.append((item, units))


def label_budgeted(
    source: LabellingInput, meter: LabellingMeter, limit: int = UINT_MAX
) -> LabellingResult:
    """Label ``source`` and debit every charge of the schedule to ``meter``.

    Raises ``BudgetExhausted`` at the first debit that its credit cannot cover, and
    ``ReadCancelled`` when the caller's signal is observed; no result is returned in
    either case. The walk runs with the limit `2^64 - 1`, so L1's refusal `limit` is
    never produced unless `limit` is lower: an honoured mark supplies its own walk limit
    (P7 2.1), which the allowance of the input never undercuts.
    """
    if not len(source):
        # The empty line set has no L1 debit or observation point.
        return label(source)
    sources = source._blank_refs
    meter.debit(
        "source_id_rank",
        rounds(len(sources)) * sum(1 + blocks(len(name)) for name in sources),
    )
    ranks = source._ranks
    meter.debit(
        "split_input",
        len(ranks) + sum(source.free_shape(i)[1] > 0 for i in range(len(source))),
    )
    line_nodes: list[frozenset[bytes]] = [frozenset()] * len(source)

    # Pass 1: the search-free pass. START is debited here, once for each component.
    passes = []
    measured = []
    for component_nodes, component_lines in source.top_components():
        meter.debit(
            "start",
            sum(1 + blocks(source.free_shape(line)[0]) for line in component_lines),
        )
        incidences = _incidences(source, component_lines, {})
        for line, neighbours in incidences.by_line.items():
            line_nodes[line] = frozenset(neighbours)
        fresh = _Tee(meter)
        partition = _refine_component(
            source, component_nodes, component_lines, incidences, fresh
        )
        dimensions = measure_component(source, partition, line_nodes)
        search = _Search(source, line_nodes, partition)
        diagnostic = SearchFreePass(search, dimensions, meter).run()
        passes.append((search, dimensions, diagnostic, fresh.entries))
        measured.append((partition, dimensions))
    sizes = [dimensions.vertices for _, dimensions in measured]
    split = sum(sizes) - max(sizes, default=0)
    allowance = min(UINT_MAX, split + sum(shape.allowance for _, shape in measured))
    prepared = PreparedInput(
        source, tuple(line_nodes), tuple(measured), split, allowance
    )

    # Pass 2: the walk. The fresh refinement of a component is debited again.
    broken_by = tuple(
        sorted(item.failure for _, _, diagnostic, _ in passes for item in diagnostic)
    )
    walk = _Budget(max(limit, allowance), broken_by)
    walk.charge(split)
    completed = []
    for search, dimensions, diagnostic, fresh_entries in passes:
        walk.source = search.smallest_source(search.top)
        walk.nodes = dimensions.blank_nodes
        meter.replay(fresh_entries)
        result = _ComponentWalk(search, walk, meter).run()
        completed.append((search, dimensions, diagnostic, result.call))
    # The walk gives the exact attaining count of every call, so no search runs
    # outside the metered walk (L1 8.6).
    components = [
        certified_component(call, search.top, dimensions, diagnostic)
        for search, dimensions, diagnostic, call in completed
    ]
    meter.debit("component_order", rounds(len(components)) * 6 * len(components))
    certificates = order_components(components)

    statistics = tuple(_component_statistics(item) for item in certificates)
    diagnostics = tuple(
        sorted(
            (item for result in certificates for item in result.diagnostic),
            key=lambda item: (
                item.failure,
                source._ranks[item.component_source],
                source._ranks[item.cell_source],
            ),
        )
    )
    totals = _input_statistics(prepared, certificates, statistics, diagnostics)
    labels = canonical_map(certificates)
    lines = len(source)
    meter.debit(
        "canonical_line_sequence",
        (1 + rounds(lines))
        * sum(
            1 + blocks(length + 8 * occurrences)
            for length, occurrences in (source.free_shape(i) for i in range(lines))
        ),
    )
    sequence = source.positioned_sequence(
        {node: label.position for node, label in labels.items()}
    )
    return LabellingResult(labels, sequence, statistics, totals, diagnostics)
