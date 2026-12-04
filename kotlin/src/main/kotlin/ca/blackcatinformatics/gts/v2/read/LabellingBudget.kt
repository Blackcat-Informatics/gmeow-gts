// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

/**
 * The metered L1 run: the labelling schedule of the work budget (L1 8.6).
 *
 * [labelBudgeted] is the reference path. It performs every debit of the schedule, in the order of the
 * passes, before the operation that the debit measures. It runs the search-free pass first and the walk
 * second; the labelling of the input and the statistics it returns are those of [label].
 */

/** Forwards a debit to the meter and keeps it, so that a pass can repeat it. */
private class Tee(private val meter: LabellingMeter) : Meter {
    val entries: MutableList<Pair<String, Long>> = ArrayList()

    override fun debit(item: String, units: Long) {
        meter.debit(item, units)
        if (units != 0L) entries.add(item to units)
    }
}

/** The search-free pass of one component, with the fresh refinement debits that the walk repeats. */
private class FreePass(
    val search: Search,
    val dimensions: ComponentDimensions,
    val diagnostic: List<Diagnostic>,
    val freshEntries: List<Pair<String, Long>>,
)

/**
 * Labels `source` and debits every charge of the schedule to `meter`.
 *
 * Throws [BudgetExhausted] at the first debit that its credit cannot cover, and [ReadCancelled] when
 * the caller's signal is observed; no result is returned in either case. The walk runs with the limit
 * `2^64 - 1`, so L1's refusal `limit` is never produced.
 */
fun labelBudgeted(source: LabellingInput, meter: LabellingMeter): LabellingResult {
    val lineNodes: List<Set<ByteKey>> =
        (0 until source.size).map { LinkedHashSet(source.incidences(it, emptyMap<ByteKey, Int>()).keys) }
    val nodes = LinkedHashSet<ByteKey>()
    for (held in lineNodes) nodes.addAll(held)
    meter.debit("source_id_rank", rounds(nodes.size.toLong()) * nodes.sumOf { 1 + blocks(it.bytes.size.toLong()) })
    meter.debit("split_input", nodes.size.toLong() + lineNodes.count { it.isNotEmpty() })
    val found = incidences(source, 0 until source.size, Positions { null })

    // Pass 1: the search-free pass. START is debited here, once for each component.
    val passes = ArrayList<FreePass>()
    val measured = ArrayList<Pair<RefinedComponent, ComponentDimensions>>()
    for ((componentNodes, componentLines) in components(found)) {
        meter.debit("start", componentLines.sumOf { 1 + blocks(source.freeShape(it).first) })
        val fresh = Tee(meter)
        val partition = refineComponent(source, componentNodes, componentLines, found, fresh)
        val dimensions = measureComponent(source, partition, lineNodes)
        val search = Search(source, lineNodes, partition)
        val diagnostic = SearchFreePass(search, dimensions, meter).run()
        passes.add(FreePass(search, dimensions, diagnostic, fresh.entries))
        measured.add(partition to dimensions)
    }
    val dimensionsOf = measured.map { it.second }
    val split = splitUnits(dimensionsOf)
    val prepared = PreparedInput(source, lineNodes, measured, split, inputAllowance(split, dimensionsOf))

    // Pass 2: the walk. The fresh refinement of a component is debited again.
    val limitless = WalkBudget(ULong.MAX_VALUE, emptyList())
    val completed = ArrayList<ComponentCertificate>()
    for (pass in passes) {
        meter.replay(pass.freshEntries)
        val result = ComponentWalk(pass.search, limitless, meter).run()
        completed.add(certifiedComponent(result.call, pass.search.top, pass.dimensions, pass.diagnostic))
    }
    // The walk gives the exact attaining count of every call, so no search runs outside the metered
    // walk (L1 8.6).
    meter.debit("component_order", rounds(completed.size.toLong()) * 6 * completed.size)
    val certificates = orderComponents(completed)

    val statistics = certificates.map { componentStatistics(it) }
    val diagnostics = certificates.flatMap { it.diagnostic }.sorted()
    val totals = inputStatistics(prepared, certificates, statistics, diagnostics)
    val labels = canonicalMap(certificates)
    val lines = source.size
    meter.debit(
        "canonical_line_sequence",
        (1 + rounds(lines.toLong())) *
            (0 until lines).sumOf {
                val (length, occurrences) = source.freeShape(it)
                1 + blocks(length + 8 * occurrences)
            },
    )
    val sequence = source.positionedSequence(labels.mapValues { it.value.position })
    return LabellingResult(labels, sequence, statistics, totals, diagnostics)
}
