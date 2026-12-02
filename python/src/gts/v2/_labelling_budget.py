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
)
from ._labelling_structure import PreparedInput, measure_component
from ._labelling_walk import _Budget, _ComponentWalk
from .budget import UINT_MAX, LabellingMeter, blocks, rounds
from .labelling import LabellingInput
from .refinement import _components, _incidences, _refine_component


class _Tee:
    """Forward a debit to the meter and keep it, so that a pass can repeat it."""

    def __init__(self, meter: LabellingMeter) -> None:
        self.meter = meter
        self.entries: list[tuple[str, int]] = []

    def debit(self, item: str, units: int) -> None:
        self.meter.debit(item, units)
        if units:
            self.entries.append((item, units))


def label_budgeted(source: LabellingInput, meter: LabellingMeter) -> LabellingResult:
    """Label ``source`` and debit every charge of the schedule to ``meter``.

    Raises ``BudgetExhausted`` at the first debit that its credit cannot cover, and
    ``ReadCancelled`` when the caller's signal is observed; no result is returned in
    either case. The walk runs with the limit `2^64 - 1`, so L1's refusal `limit` is
    never produced.
    """
    line_nodes = tuple(
        frozenset(source.incidences(index, {})) for index in range(len(source))
    )
    nodes = frozenset().union(*line_nodes)
    meter.debit(
        "source_id_rank",
        rounds(len(nodes)) * sum(1 + blocks(len(name)) for name in nodes),
    )
    meter.debit("split_input", len(nodes) + sum(1 for held in line_nodes if held))
    by_node, by_line = _incidences(source, range(len(source)), {})

    # Pass 1: the search-free pass. START is debited here, once for each component.
    passes = []
    measured = []
    for component_nodes, component_lines in _components(by_node, by_line):
        meter.debit(
            "start",
            sum(1 + blocks(source.free_shape(line)[0]) for line in component_lines),
        )
        fresh = _Tee(meter)
        partition = _refine_component(
            source, component_nodes, component_lines, by_node, by_line, fresh
        )
        dimensions = measure_component(source, partition, line_nodes)
        search = _Search(source, line_nodes, partition)
        diagnostic = SearchFreePass(search, dimensions, meter).run()
        passes.append((search, dimensions, diagnostic, fresh.entries))
        measured.append((partition, dimensions))
    sizes = [dimensions.vertices for _, dimensions in measured]
    split = sum(sizes) - max(sizes, default=0)
    allowance = min(UINT_MAX, split + sum(shape.allowance for _, shape in measured))
    prepared = PreparedInput(source, line_nodes, tuple(measured), split, allowance)

    # Pass 2: the walk. The fresh refinement of a component is debited again.
    limitless = _Budget(UINT_MAX, ())
    completed = []
    for search, dimensions, diagnostic, fresh_entries in passes:
        meter.replay(fresh_entries)
        result = _ComponentWalk(search, limitless, meter).run()
        completed.append(
            (search, dimensions, diagnostic, result.call, result.exact_attaining)
        )
    components = [
        certified_component(
            call if exact_attaining else search.solve(),
            search.top,
            dimensions,
            diagnostic,
        )
        for search, dimensions, diagnostic, call, exact_attaining in completed
    ]
    meter.debit("component_order", rounds(len(components)) * 6 * len(components))
    certificates = order_components(components)

    statistics = tuple(_component_statistics(item) for item in certificates)
    diagnostics = tuple(
        sorted(item for result in certificates for item in result.diagnostic)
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
