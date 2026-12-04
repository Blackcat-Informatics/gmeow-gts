// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import java.math.BigInteger

/**
 * The metered L1 run: the labelling schedule of the work budget (L1 8.6).
 *
 * [labelBudgeted] is the reference path. It performs every debit of the schedule, in the order of the
 * passes, before the operation that the debit measures. It runs the search-free pass first and the walk
 * second; the labelling of the input and the statistics it returns are those of [label].
 */

/** The search-free pass of one component, with the fresh refinement debits that the walk repeats. */
private class FreePass(
    val search: Search,
    val dimensions: ComponentDimensions,
    val diagnostic: List<Diagnostic>,
    val freshEntries: List<Pair<String, BigInteger>>,
)

/**
 * Labels `source` and debits every charge of the schedule to `meter`.
 *
 * Throws [BudgetExhausted] at the first debit that its credit cannot cover, and [ReadCancelled] when
 * the caller's signal is observed. An honoured mark also supplies its own walk limit.
 */
fun labelBudgeted(source: LabellingInput, meter: LabellingMeter, limit: ULong = ULong.MAX_VALUE): LabellingResult {
    if (source.size == 0) return label(source)
    val nodes = source.blankRefs.keys
    meter.debit("source_id_rank", sortCharge(nodes.asSequence().map { it.bytes.size.toBigInteger() }.asIterable()))
    val ranks = source.ranks
    meter.debit("split_input", ranks.size.toLong() + source.lines.indices.count { source.exactShape(it).blank })
    val lineNodes = MutableList<Set<ByteKey>>(source.size) { emptySet() }

    // Pass 1: the search-free pass. START is debited here, once for each component.
    val passes = ArrayList<FreePass>()
    val measured = ArrayList<Pair<RefinedComponent, ComponentDimensions>>()
    for ((componentNodes, componentLines) in source.topComponents()) {
        meter.debit("start", componentLines.sumOf { itemUnits(source.exactShape(it).length) })
        val found = incidences(source, componentLines, Positions { null })
        for ((line, neighbours) in found.byLine) lineNodes[line] = neighbours.keys
        val firstRefine = meter.entries.size
        val partition = refineComponent(source, componentNodes, componentLines, found, meter)
        val fresh = meter.entries.subList(firstRefine, meter.entries.size).toList()
        val dimensions = measureComponent(source, partition, lineNodes)
        val search = Search(source, lineNodes, partition)
        val diagnostic = SearchFreePass(search, dimensions, meter).run()
        passes.add(FreePass(search, dimensions, diagnostic, fresh))
        measured.add(partition to dimensions)
    }
    val dimensionsOf = measured.map { it.second }
    val split = splitUnits(dimensionsOf)
    val prepared = PreparedInput(source, lineNodes, measured, split, inputAllowance(split, dimensionsOf))

    // Pass 2: the walk. The fresh refinement of a component is debited again.
    val brokenBy = passes.flatMap { pass -> pass.diagnostic.map { it.failure } }.sorted()
    val walk = WalkBudget(maxOf(limit, prepared.allowance), brokenBy)
    walk.charge(split)
    val completed = ArrayList<ComponentCertificate>()
    for (pass in passes) {
        walk.source = pass.search.smallestSource(pass.search.top)
        walk.nodes = pass.dimensions.blankNodes
        val result = ComponentWalk(pass.search, walk, meter).run { meter.replay(pass.freshEntries) }
        completed.add(certifiedComponent(result.call, pass.search.top, pass.dimensions, pass.diagnostic))
    }
    // The walk gives the exact attaining count of every call, so no search runs outside the metered
    // walk (L1 8.6).
    meter.debit("component_order", rounds(completed.size.toLong()) * 6 * completed.size)
    val certificates = orderComponents(completed)

    val statistics = certificates.map { componentStatistics(it) }
    val diagnostics = certificates.flatMap { it.diagnostic }.sortedWith(
        compareBy<Diagnostic> { it.failure }.thenBy { ranks.getValue(it.componentSource) }.thenBy { ranks.getValue(it.cellSource) },
    )
    val totals = inputStatistics(prepared, certificates, statistics, diagnostics)
    val labels = canonicalMap(certificates)
    val lines = source.size
    meter.debit(
        "canonical_line_sequence",
        BigInteger.valueOf(1 + rounds(lines.toLong())) * (0 until lines).sumOf {
            val shape = source.exactShape(it)
            itemUnits(shape.length + shape.occurrences.shiftLeft(3))
        },
    )
    val sequence = source.positionedSequence(labels.mapValues { it.value.position })
    return LabellingResult(labels, sequence, statistics, totals, diagnostics)
}
