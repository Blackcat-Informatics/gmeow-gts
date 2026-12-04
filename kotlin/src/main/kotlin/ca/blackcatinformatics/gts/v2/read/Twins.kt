// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

/** Exact transposition tests for L1 blank nodes. */

/** An exact line-set index scoped to one top component. */
class TwinIndex(private val source: LabellingInput, lines: Iterable<Int>, lineNodes: List<Set<ByteKey>>) {
    private val incident: MutableMap<ByteKey, MutableSet<Int>> = HashMap()
    private val charges: MutableMap<Int, Long> = LinkedHashMap()
    private val names: MutableMap<ByteKey, Int> = LinkedHashMap()
    private val encoded: Set<ByteKey> by lazy {
        charges.keys.mapTo(HashSet()) { ByteKey(source.mask(it, names)) }
    }

    init {
        for (line in lines) {
            for (node in lineNodes[line]) {
                incident.getOrPut(node) { HashSet() }.add(line)
                if (node !in names) names[node] = names.size
            }
            val (length, _) = source.freeShape(line)
            charges[line] = 1 + (length + 7) / 8
        }
    }

    private fun affected(left: ByteKey, right: ByteKey): Set<Int> {
        val lines = HashSet<Int>()
        incident[left]?.let { lines.addAll(it) }
        incident[right]?.let { lines.addAll(it) }
        return lines
    }

    /** Returns the twin units of a test of the pair, before it is made. */
    fun charge(left: ByteKey, right: ByteKey): Long = affected(left, right).sumOf { charges.getValue(it) }

    /** Checks the transposition and returns the charge for all affected lines. */
    fun test(left: ByteKey, right: ByteKey): Pair<Boolean, Long> {
        val lines = affected(left, right)
        val units = lines.sumOf { charges.getValue(it) }
        return matches(lines, mapOf(left to right, right to left)) to units
    }

    /** Verifies an exact permutation against the affected typed lines. */
    fun preserves(moved: Map<ByteKey, ByteKey>): Boolean {
        if (moved.keys != HashSet(moved.values) || !names.keys.containsAll(moved.keys)) return false
        val lines = HashSet<Int>()
        for (node in moved.keys) incident[node]?.let { lines.addAll(it) }
        return matches(lines, moved)
    }

    private fun matches(affected: Set<Int>, moved: Map<ByteKey, ByteKey>): Boolean {
        val positions = Positions { node -> moved[node]?.let { names.getValue(it) } ?: names[node] }
        return affected.all { ByteKey(source.mask(it, positions)) in encoded }
    }
}

/** The union of the transpositions that have passed. */
class TwinClasses(private val ranks: Map<ByteKey, Int>) {
    private val parent: MutableMap<ByteKey, ByteKey> = HashMap()

    fun representative(start: ByteKey): ByteKey {
        var node = start
        while (true) {
            val up = parent[node] ?: return node
            val grandparent = parent[up]
            if (grandparent != null) parent[node] = grandparent
            node = up
        }
    }

    fun join(left: ByteKey, right: ByteKey) {
        val leftRoot = representative(left)
        val rightRoot = representative(right)
        if (leftRoot != rightRoot) {
            if (ranks.getValue(leftRoot) < ranks.getValue(rightRoot)) parent[rightRoot] = leftRoot else parent[leftRoot] = rightRoot
        }
    }
}
