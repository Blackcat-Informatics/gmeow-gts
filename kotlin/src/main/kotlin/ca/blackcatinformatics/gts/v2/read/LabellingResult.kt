// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

/** L1 structural records and the result of an unlimited run. */

enum class FactorKind { ATTAIN, SYM }

data class Factor(val kind: FactorKind, val value: Long, val exponent: Long)

data class Work(val start: Long, val refine: Long, val fix: Long, val entries: Long)

data class ComponentStatistics(
    val dimensions: ComponentDimensions,
    /** The calls of rule 1, rule 2 and rule 3 (a chosen target cell). */
    val calls: List<Long>,
    val chosenChildren: List<Long>,
    val targetSizes: List<Int>,
    val attaining: List<Int>,
    val nestings: List<List<Int>>,
    val nestingDepth: Int,
    val branchingDepth: Int,
    val units: Work,
    val groupOrder: List<Factor>,
)

data class InputStatistics(
    val topComponents: Long,
    val sizeHistogram: List<Pair<Int, Long>>,
    val singleNodeComponents: Long,
    val blankNodes: Long,
    val labelElements: Long,
    val incidences: Long,
    val singledOut: Long,
    val unsettled: Long,
    val blankBearingLines: Long,
    val blankBearingBytes: Long,
    val calls: List<Long>,
    val chosenChildren: List<Long>,
    val units: Work,
    val allowance: ULong,
    val topMultiplicities: List<Long>,
    val groupOrder: List<Factor>,
    val brokenBy: List<Failure>,
) {
    val guaranteed: Boolean get() = brokenBy.isEmpty()
}

class LabellingResult(
    val labels: Map<ByteKey, CanonicalNode>,
    val sequence: PositionedSequence,
    val components: List<ComponentStatistics>,
    val statistics: InputStatistics,
    val diagnostic: List<Diagnostic>,
)

private data class FactorKey(val kind: FactorKind, val value: Long) : Comparable<FactorKey> {
    override fun compareTo(other: FactorKey): Int {
        val order = kind.compareTo(other.kind)
        return if (order != 0) order else value.compareTo(other.value)
    }
}

private fun MutableMap<FactorKey, Long>.add(kind: FactorKind, value: Long, amount: Long) {
    val key = FactorKey(kind, value)
    this[key] = (this[key] ?: 0L) + amount
}

/** Returns the sizes of the runs of equal consecutive nested certificates. */
fun nestings(nested: List<Call>): List<Int> {
    val sizes = arrayListOf(1)
    for ((left, right) in nested.zipWithNext()) {
        if (compareCertificates(left, right) == 0) sizes[sizes.lastIndex] += 1 else sizes.add(1)
    }
    return sizes
}

private fun factorRecords(factors: Map<FactorKey, Long>): List<Factor> =
    factors.keys.sorted().map { Factor(it.kind, it.value, factors.getValue(it)) }

private class Visit(val call: Call, val depth: Int, val branches: Int)

fun componentStatistics(component: ComponentCertificate): ComponentStatistics {
    val calls = longArrayOf(0, 0, 0)
    val chosen = longArrayOf(0, 0)
    val targetSizes = ArrayList<Int>()
    val attaining = ArrayList<Int>()
    val nestingList = ArrayList<List<Int>>()
    val factors = LinkedHashMap<FactorKey, Long>()
    var nestingDepth = 0
    var branchingDepth = 0
    var fix = 0L
    var entries = 0L
    var refine = component.refinementUnits
    val stack = ArrayList<Visit>()
    stack.add(Visit(component.call, 0, 0))
    while (stack.isNotEmpty()) {
        val visit = stack.removeLast()
        val call = visit.call
        var branches = visit.branches
        val rule = if (call.nested.isNotEmpty()) 1 else 0
        if (call.targetSize != 0) {
            calls[2] += 1
            chosen[rule] += 1
            targetSizes.add(call.targetSize)
            attaining.add(call.attaining)
            branches += 1
            if (call.attaining > 1) factors.add(FactorKind.ATTAIN, call.attaining.toLong(), 1)
        } else {
            calls[rule] += 1
        }
        nestingDepth = maxOf(nestingDepth, visit.depth)
        branchingDepth = maxOf(branchingDepth, branches)
        refine += call.refinementUnits
        fix += call.fixUnits
        entries += call.entries.sumOf { 1 + blocks(it.encoded.size.toLong()) }
        if (call.nested.isNotEmpty()) {
            val multiplicities = nestings(call.nested)
            nestingList.add(multiplicities)
            for (count in multiplicities) if (count > 1) factors.add(FactorKind.SYM, count.toLong(), 1)
            // Each copy contributes its own factors to the sum of exponents.
            for (child in call.nested.asReversed()) stack.add(Visit(child, visit.depth + 1, branches))
        }
    }
    return ComponentStatistics(
        component.dimensions,
        calls.toList(),
        chosen.toList(),
        targetSizes,
        attaining,
        nestingList,
        nestingDepth,
        branchingDepth,
        Work(component.startUnits, refine, fix, entries),
        factorRecords(factors),
    )
}

private fun sum(components: List<ComponentStatistics>, value: (ComponentStatistics) -> Long): Long {
    var total = 0L
    for (component in components) total = Math.addExact(total, value(component))
    return total
}

private fun sumDimensions(components: List<ComponentStatistics>, value: (ComponentDimensions) -> Long): Long =
    sum(components) { value(it.dimensions) }

/** Folds the copies of equal identity: the multiplicities and the factors of the group order. */
private fun groupFactors(
    certificates: List<ComponentCertificate>,
    components: List<ComponentStatistics>,
    multiplicities: MutableList<Long>,
): List<Factor> {
    val factors = LinkedHashMap<FactorKey, Long>()
    var start = 0
    while (start < certificates.size) {
        val identity = certificates[start].identity
        var end = start
        while (end < certificates.size && certificates[end].identity == identity) end += 1
        val count = (end - start).toLong()
        multiplicities.add(count)
        if (count > 1) factors.add(FactorKind.SYM, count, 1)
        for (factor in components[start].groupOrder) factors.add(factor.kind, factor.value, factor.exponent * count)
        start = end
    }
    return factorRecords(factors)
}

fun inputStatistics(
    prepared: PreparedInput,
    certificates: List<ComponentCertificate>,
    components: List<ComponentStatistics>,
    diagnostic: List<Diagnostic>,
): InputStatistics {
    val histogram = java.util.TreeMap<Int, Long>()
    for (component in components) {
        val bits = 64 - java.lang.Long.numberOfLeadingZeros(component.dimensions.blankNodes) - 1
        histogram[bits] = (histogram[bits] ?: 0L) + 1
    }
    val multiplicities = ArrayList<Long>()
    val groupOrder = groupFactors(certificates, components, multiplicities)
    val work =
        try {
            Work(
                sum(components) { it.units.start },
                sum(components) { it.units.refine },
                Math.addExact(prepared.splitUnits, sum(components) { it.units.fix }),
                sum(components) { it.units.entries },
            )
        } catch (_: ArithmeticException) {
            throw LabellingRefused("width", "units")
        }
    return InputStatistics(
        components.size.toLong(),
        histogram.entries.map { it.key to it.value },
        histogram[0] ?: 0L,
        sumDimensions(components) { it.blankNodes },
        sumDimensions(components) { it.labelElements },
        sumDimensions(components) { it.incidences },
        sumDimensions(components) { it.singledOut },
        sumDimensions(components) { it.unsettled },
        sumDimensions(components) { it.lines },
        sumDimensions(components) { it.lineBytes },
        (0..2).map { rule -> sum(components) { it.calls[rule] } },
        (0..1).map { rule -> sum(components) { it.chosenChildren[rule] } },
        work,
        prepared.allowance,
        multiplicities,
        groupOrder,
        diagnostic.map { it.failure },
    )
}

/** Computes the L1 result or raises its typed refusal at the reader's limit. */
fun label(source: LabellingInput, workLimit: ULong = ULong.MAX_VALUE): LabellingResult {
    val prepared = prepareInput(source)
    val certificates =
        if (maxOf(workLimit, prepared.allowance) == ULong.MAX_VALUE) {
            solveComponents(prepared)
        } else {
            walk(prepared, workLimit).first
        }
    val components = certificates.map { componentStatistics(it) }
    val diagnostic = certificates.flatMap { it.diagnostic }.sorted()
    val statistics = inputStatistics(prepared, certificates, components, diagnostic)
    val labels = canonicalMap(certificates)
    val sequence = source.positionedSequence(labels.mapValues { it.value.position })
    return LabellingResult(labels, sequence, components, statistics, diagnostic)
}
