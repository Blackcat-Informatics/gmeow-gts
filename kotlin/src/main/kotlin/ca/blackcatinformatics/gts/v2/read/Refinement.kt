// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import java.math.BigInteger
import java.util.PriorityQueue

/** L1 incidence components and ordered colour refinement. */

typealias Label = List<Int>
typealias Key = List<Label>
typealias ByNode = Map<ByteKey, Map<Int, Label>>
typealias ByLine = Map<Int, Map<ByteKey, Label>>

/** The incidences of a set of lines, by node and by line. */
class Incidences(val byNode: ByNode, val byLine: ByLine) {
    val nodeUnits = byNode.mapValues { (_, edges) -> edges.values.sumOf { it.size.toLong() } }
    val lineUnits = byLine.mapValues { (_, edges) -> edges.values.sumOf { it.size.toLong() } }
}

/** The two partitions of a refinement with the incidences between them. */
class Refinement(val nodes: Partition<ByteKey>, val lines: Partition<Int>, val incidences: Incidences)

/** The side `targetSide` that a refinement step splits, its partition and the incidences into it. */
class Facing<S, T>(val target: Partition<T>, val incidences: Map<S, Map<T, Label>>, val targetSide: Int)

/** The pending splitters, as `(side, colour)` pairs in the order of their heap. */
class RefinementQueue(initial: List<Long>) {
    val heap = PriorityQueue(initial)
    val queued: MutableSet<Long> = HashSet(initial)
}

/** Orders two integer sequences as Python orders tuples: element by element, a prefix is smaller. */
fun compareInts(left: List<Int>, right: List<Int>): Int {
    val shared = minOf(left.size, right.size)
    for (index in 0 until shared) {
        val order = left[index].compareTo(right[index])
        if (order != 0) return order
    }
    return left.size.compareTo(right.size)
}

/** Orders two keys (sequences of labels) as Python orders tuples of tuples. */
fun compareKeys(left: Key, right: Key): Int {
    val shared = minOf(left.size, right.size)
    for (index in 0 until shared) {
        val order = compareInts(left[index], right[index])
        if (order != 0) return order
    }
    return left.size.compareTo(right.size)
}

private fun sideColour(side: Int, colour: Int): Long = (side.toLong() shl 32) or colour.toLong()

/**
 * Debits the label sort, key allocation and key sort of one SPLIT (L1 8.6).
 *
 * The items of the split are the keys of the vertices that have an incidence to the splitter and one
 * bucket for the vertices that have none. All sizes are logical: a label of `m` integers is `8 + 8m`
 * bytes and a key of `t` labels is `8 + 8t + 8 (m_1 + .. + m_t)`.
 */
private fun <V> splitDebits(keys: Map<V, Key>, cellSize: Int, meter: Meter) {
    var labelSort = BigInteger.ZERO
    var allocation = BigInteger.ZERO
    for (key in keys.values) {
        var labelBlocks = 0L
        var elements = 0L
        for (label in key) {
            labelBlocks += 2L + label.size
            elements += label.size
        }
        labelSort += BigInteger.valueOf(rounds(key.size.toLong())) * BigInteger.valueOf(labelBlocks)
        val size = 2L + key.size + elements
        allocation += BigInteger.valueOf(size)
    }
    val bucket = keys.size < cellSize
    if (bucket) {
        allocation += BigInteger.TWO
    }
    meter.debit("label_sort", labelSort)
    meter.debit("allocation_keys", allocation)
    meter.debit("key_sort", BigInteger.valueOf(rounds(keys.size.toLong() + if (bucket) 1 else 0)) * allocation)
}

/** An ordered partition: cells by colour, where a colour is the position of the cell's first vertex. */
class Partition<V>(groups: Iterable<Set<V>>) {
    val cells: MutableMap<Int, MutableSet<V>> = HashMap()
    val colours: MutableMap<V, Int> = HashMap()

    init {
        var colour = 0
        for (group in groups) {
            cells[colour] = HashSet(group)
            for (vertex in group) colours[vertex] = colour
            colour += group.size
        }
    }

    /** Splits a cell by `keys` and returns the fragments `(colour, size)` in the order of the keys. */
    fun split(colour: Int, keys: Map<V, Key>): List<Pair<Int, Int>> {
        val source = cells.getValue(colour)
        val groups = HashMap<Key, MutableSet<V>>()
        for ((vertex, key) in keys) groups.getOrPut(key) { HashSet() }.add(vertex)
        if (groups.size == 1 && keys.size == source.size) return emptyList()
        if (keys.size < source.size) {
            source.removeAll(keys.keys)
            groups[emptyList()] = source
        }
        val fragments = ArrayList<Pair<Int, Int>>()
        var next = colour
        for (key in groups.keys.sortedWith(::compareKeys)) {
            val group = groups.getValue(key)
            cells[next] = group
            if (next != colour) for (vertex in group) colours[vertex] = next
            fragments.add(next to group.size)
            next += group.size
        }
        return fragments
    }

    fun ordered(): List<Set<V>> = cells.keys.sorted().map { HashSet(cells.getValue(it)) }
}

/** Refines the facing partition from a splitter whose cost has been admitted. */
fun <S, T> refineFrom(vertices: Set<S>, facing: Facing<S, T>, queue: RefinementQueue, meter: Meter? = null) {
    val target = facing.target
    val labels = HashMap<Int, HashMap<T, MutableList<Label>>>()
    for (vertex in vertices) {
        for ((neighbour, label) in facing.incidences.getValue(vertex)) {
            val colour = target.colours.getValue(neighbour)
            if (target.cells.getValue(colour).size > 1) {
                labels.getOrPut(colour) { HashMap() }.getOrPut(neighbour) { ArrayList() }.add(label)
            }
        }
    }
    for (colour in labels.keys.sorted()) {
        val touched = labels.getValue(colour)
        if (meter != null) splitDebits(touched, target.cells.getValue(colour).size, meter)
        val keys = touched.mapValues { (_, key) -> key.sortedWith(::compareInts) }
        val fragments = target.split(colour, keys)
        if (fragments.isEmpty()) continue
        var omit: Int? = null
        if (sideColour(facing.targetSide, colour) !in queue.queued) {
            // A tie leaves out the fragment of smallest colour.
            omit = fragments.maxWithOrNull(compareBy<Pair<Int, Int>> { it.second }.thenBy { -it.first })!!.first
        }
        for ((newColour, _) in fragments) {
            val pair = sideColour(facing.targetSide, newColour)
            if (newColour != omit && pair !in queue.queued) {
                queue.queued.add(pair)
                queue.heap.add(pair)
            }
        }
    }
}

/** A stable refinement of one component: ordered node and line cells and the units that made it. */
class RefinedComponent(
    val nodeCells: List<Set<ByteKey>>,
    val lineCells: List<Set<Int>>,
    val startUnits: Long,
    val refinementUnits: Long,
    val incidences: Incidences,
)

/** Applies the L1 fresh start to one component: the initial line cells, then the ordered refinement. */
fun refineComponent(
    source: LabellingInput,
    componentNodes: Set<ByteKey>,
    componentLines: Set<Int>,
    incidences: Incidences,
    meter: Meter? = null,
): RefinedComponent {
    val initial = HashMap<ByteKey, MutableSet<Int>>()
    var startUnits = 0L
    for (vertex in componentLines) {
        val encoded = source.mask(vertex, emptyMap<ByteKey, Int>())
        initial.getOrPut(ByteKey(encoded)) { HashSet() }.add(vertex)
        startUnits += 1 + blocks(encoded.size.toLong())
    }
    val nodes = Partition(listOf(componentNodes))
    val lines = Partition(initial.keys.sorted().map { initial.getValue(it) })
    val queue = ArrayList<Long>()
    queue.add(sideColour(0, 0))
    for (colour in lines.cells.keys) queue.add(sideColour(1, colour))
    return refine(Refinement(nodes, lines, incidences), queue, startUnits, meter)
}

/** Runs the ordered refinement from the pending splitters `initial` until the partitions are stable. */
fun refine(state: Refinement, initial: List<Long>, startUnits: Long, meter: Meter? = null): RefinedComponent {
    val queue = RefinementQueue(initial)
    val toLines = Facing(state.lines, state.incidences.byNode, 1)
    val toNodes = Facing(state.nodes, state.incidences.byLine, 0)
    var refinementUnits = 0L
    while (queue.heap.isNotEmpty()) {
        val pair = queue.heap.element()
        val side = (pair shr 32).toInt()
        val colour = (pair and 0xFFFFFFFFL).toInt()
        val units = if (side == 0) {
            state.nodes.cells.getValue(colour).sumOf(state.incidences.nodeUnits::getValue)
        } else {
            state.lines.cells.getValue(colour).sumOf(state.incidences.lineUnits::getValue)
        }
        meter?.debit("refine", units)
        refinementUnits += units
        queue.heap.remove()
        queue.queued.remove(pair)
        if (side == 0) {
            refineFrom(state.nodes.cells.getValue(colour), toLines, queue, meter)
        } else {
            refineFrom(state.lines.cells.getValue(colour), toNodes, queue, meter)
        }
    }
    return RefinedComponent(state.nodes.ordered(), state.lines.ordered(), startUnits, refinementUnits, state.incidences)
}

/** The incidences of the lines `lines` under the fixed nodes `fixed`, by node and by line. */
fun incidences(source: LabellingInput, lines: Iterable<Int>, fixed: Positions): Incidences {
    val byNode = LinkedHashMap<ByteKey, LinkedHashMap<Int, Label>>()
    val byLine = LinkedHashMap<Int, Map<ByteKey, Label>>()
    for (index in lines) byLine[index] = source.incidences(index, fixed)
    for ((line, labels) in byLine) {
        for ((node, label) in labels) byNode.getOrPut(node) { LinkedHashMap() }[line] = label
    }
    return Incidences(byNode, byLine)
}

/** Discovers the incidence components, in the order of their smallest node. */
fun components(found: Incidences, ranks: Map<ByteKey, Int>): List<Pair<Set<ByteKey>, Set<Int>>> {
    val byNode = found.byNode
    val byLine = found.byLine
    val unseen = HashSet(byNode.keys)
    val result = ArrayList<Pair<Set<ByteKey>, Set<Int>>>()
    for (first in byNode.keys.sortedBy(ranks::getValue)) {
        if (first !in unseen) continue
        val pending = ArrayList<ByteKey>()
        pending.add(first)
        unseen.remove(first)
        val nodes = HashSet<ByteKey>()
        nodes.add(first)
        val lines = HashSet<Int>()
        while (pending.isNotEmpty()) {
            for (line in byNode.getValue(pending.removeLast()).keys) {
                if (!lines.add(line)) continue
                for (neighbour in byLine.getValue(line).keys) {
                    if (unseen.remove(neighbour)) {
                        pending.add(neighbour)
                        nodes.add(neighbour)
                    }
                }
            }
        }
        result.add(nodes to lines)
    }
    return result
}

/** Discovers the incidence components and applies the L1 fresh start to each. */
fun refineTopComponents(source: LabellingInput): List<RefinedComponent> {
    return source.topComponents().map { (nodes, lines) ->
        refineComponent(source, nodes, lines, incidences(source, lines, Positions { null }))
    }.toList()
}

fun lineVertices(component: RefinedComponent): List<Int> = component.lineCells.flatMap { it }

/** Splits one node from its stable cell and refines the resulting partitions. */
fun individualize(
    component: RefinedComponent,
    vertex: ByteKey,
    meter: Meter? = null,
): RefinedComponent {
    val nodes = Partition(component.nodeCells)
    val colour = nodes.colours.getValue(vertex)
    val cell = nodes.cells.getValue(colour)
    require(cell.size >= 2) { "individualization requires a non-singleton node cell" }
    val queuedColour = if (cell.size == 2) colour + 1 else colour
    cell.remove(vertex)
    nodes.cells[colour] = hashSetOf(vertex)
    nodes.cells[colour + 1] = cell
    for (other in cell) nodes.colours[other] = colour + 1
    val lines = Partition(component.lineCells)
    return refine(Refinement(nodes, lines, component.incidences), listOf(sideColour(0, queuedColour)), 0, meter)
}

/** Restricts the parent's stable cells to its remaining free components. */
fun inheritComponents(source: LabellingInput, parent: RefinedComponent, fixed: Map<ByteKey, Int>): List<RefinedComponent> {
    if (parent.nodeCells.all { fixed.keys.containsAll(it) }) return emptyList()
    val found = incidences(source, lineVertices(parent), Positions { fixed[it] })
    val nodeOrder = HashMap<ByteKey, Int>()
    for ((index, cell) in parent.nodeCells.withIndex()) for (node in cell) nodeOrder[node] = index
    val lineOrder = HashMap<Int, Int>()
    for ((index, cell) in parent.lineCells.withIndex()) for (line in cell) lineOrder[line] = index
    return components(found, source.ranks).map { (nodes, lines) ->
        RefinedComponent(restrict(nodes, nodeOrder), restrict(lines, lineOrder), 0, 0, found)
    }
}

private fun <V> restrict(vertices: Iterable<V>, order: Map<V, Int>): List<Set<V>> {
    val groups = HashMap<Int, MutableSet<V>>()
    for (vertex in vertices) groups.getOrPut(order.getValue(vertex)) { HashSet() }.add(vertex)
    return groups.keys.sorted().map { groups.getValue(it) }
}
