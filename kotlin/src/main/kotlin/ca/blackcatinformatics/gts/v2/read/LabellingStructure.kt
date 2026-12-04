// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import java.math.BigInteger

/** Input dimensions and search-free diagnostics for L1 labelling. */

private val UINT_MAX_BIG: BigInteger = BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE)

/** Returns the unsigned 64-bit value of a non-negative exact count, saturating at `2^64 - 1`. */
fun saturate(value: BigInteger): ULong = if (value > UINT_MAX_BIG) ULong.MAX_VALUE else value.toLong().toULong()

/** Returns `left + right` saturated at `2^64 - 1`. */
fun saturatingAdd(left: ULong, right: ULong): ULong {
    val sum = left + right
    return if (sum < left) ULong.MAX_VALUE else sum
}

/** Where a search-free run met a failed twin test. */
data class Failure(val pathPosition: Int, val tiedCell: Int, val componentNodes: Long, val componentLines: Long) :
    Comparable<Failure> {
    override fun compareTo(other: Failure): Int {
        var order = pathPosition.compareTo(other.pathPosition)
        if (order == 0) order = tiedCell.compareTo(other.tiedCell)
        if (order == 0) order = componentNodes.compareTo(other.componentNodes)
        if (order == 0) order = componentLines.compareTo(other.componentLines)
        return order
    }
}

data class Diagnostic(val failure: Failure, val componentSource: ByteKey, val cellSource: ByteKey) : Comparable<Diagnostic> {
    override fun compareTo(other: Diagnostic): Int {
        var order = failure.compareTo(other.failure)
        if (order == 0) order = componentSource.compareTo(other.componentSource)
        if (order == 0) order = cellSource.compareTo(other.cellSource)
        return order
    }
}

data class ComponentDimensions(
    val blankNodes: Long,
    val lines: Long,
    val labelElements: Long,
    val incidences: Long,
    val lineBytes: Long,
    val singledOut: Long,
    val largestCell: Long?,
    val allowance: ULong,
) {
    val unsettled: Long get() = blankNodes - singledOut
    val vertices: Long get() = blankNodes + lines
    val forest: Boolean get() = incidences == vertices - 1
}

/** Split blank-bearing terms and lines without unfolding their shared subterms. */
fun LabellingInput.topComponents(): Sequence<Pair<Set<ByteKey>, Set<Int>>> = sequence {
    val adjacent = HashMap<Int, MutableList<Int>>()
    val visited = HashSet<Int>()
    val pending = ArrayDeque<Int>()
    fun connect(parent: Int, ref: Int) {
        if (!sizes[ref].blank) return
        adjacent.getOrPut(parent) { ArrayList() }.add(ref)
        adjacent.getOrPut(ref) { ArrayList() }.add(parent)
        if (visited.add(ref)) pending.add(ref)
    }
    for ((index, line) in lines.withIndex()) {
        for (ref in line.orderedTerms()) connect(index.inv(), ref)
    }
    while (pending.isNotEmpty()) {
        val ref = pending.removeLast()
        val term = terms[ref]
        if (term is Triple) {
            connect(ref, term.subject)
            connect(ref, term.predicate)
            connect(ref, term.obj)
        }
    }
    for (source in ranks.keys) {
        val first = blankRefs.getValue(source)
        if (first !in adjacent) continue
        val nodes = HashSet<ByteKey>()
        val members = HashSet<Int>()
        pending.add(first)
        while (pending.isNotEmpty()) {
            val vertex = pending.removeLast()
            pending.addAll(adjacent.remove(vertex) ?: continue)
            if (vertex < 0) {
                members.add(vertex.inv())
            } else {
                val term = terms[vertex]
                if (term is LabellingBlank) nodes.add(term.source)
            }
        }
        yield(nodes to members)
    }
}

/** Measures a top component and computes its allowance before search. */
fun measureComponent(source: LabellingInput, partition: RefinedComponent, lineNodes: List<Set<ByteKey>>): ComponentDimensions {
    val nodes = partition.nodeCells.sumOf { it.size.toLong() }
    val lines = partition.lineCells.sumOf { it.size.toLong() }
    val singledOut = partition.nodeCells.count { it.size == 1 }.toLong()
    val largestCell = partition.nodeCells.filter { it.size > 1 }.maxOfOrNull { it.size.toLong() }
    var length = 0L
    var occurrences = 0L
    var incidences = 0L
    var weightedCharge = BigInteger.ZERO
    for (cell in partition.lineCells) {
        for (index in cell) {
            val (size, count) = source.freeShape(index)
            val degree = lineNodes[index].size.toLong()
            length += size
            occurrences += count
            incidences += degree
            weightedCharge += BigInteger.valueOf(degree) * BigInteger.valueOf(1 + blocks(size))
        }
    }
    val vertices = nodes + lines
    val bits = (64 - java.lang.Long.numberOfLeadingZeros(vertices)).toLong()
    val allowance =
        BigInteger.valueOf(partition.startUnits).shiftLeft(1)
            .add(BigInteger.valueOf(occurrences))
            .add(BigInteger.valueOf(2L).multiply(BigInteger.valueOf(occurrences)).multiply(BigInteger.valueOf(bits)))
            .add(BigInteger.valueOf(incidences))
            .add(BigInteger.valueOf(vertices).multiply(BigInteger.valueOf(bits)))
            .add(weightedCharge.shiftLeft(2))
    return ComponentDimensions(nodes, lines, occurrences, incidences, length, singledOut, largestCell, saturate(allowance))
}

class PreparedInput(
    val source: LabellingInput,
    val lineNodes: List<Set<ByteKey>>,
    val components: List<Pair<RefinedComponent, ComponentDimensions>>,
    val splitUnits: Long,
    val allowance: ULong,
)

/** Returns the input allowance `min(2^64 - 1, split + sum of the component allowances)`. */
fun inputAllowance(split: Long, dimensions: List<ComponentDimensions>): ULong {
    var total = split.toULong()
    for (shape in dimensions) total = saturatingAdd(total, shape.allowance)
    return total
}

/** Returns the size of the input split: the vertices of all components but the largest. */
fun splitUnits(dimensions: List<ComponentDimensions>): Long {
    val sizes = dimensions.map { it.vertices }
    return sizes.sum() - (sizes.maxOrNull() ?: 0L)
}

/** Discovers the top components and computes the input allowance before search. */
fun prepareInput(source: LabellingInput): PreparedInput {
    val lineNodes = (0 until source.size).map { LinkedHashSet(source.incidences(it, emptyMap<ByteKey, Int>()).keys) as Set<ByteKey> }
    val measured = refineTopComponents(source).map { it to measureComponent(source, it, lineNodes) }
    val dimensions = measured.map { it.second }
    val split = splitUnits(dimensions)
    return PreparedInput(source, lineNodes, measured, split, inputAllowance(split, dimensions))
}
