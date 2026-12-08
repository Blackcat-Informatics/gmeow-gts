// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

/** GTS geometry-1 shard arithmetic (P5 sections 6.1 to 6.4). */

const val DATA_COLUMNS = 64
const val PARITY_ROWS = 4

private val FIELD: Pair<IntArray, IntArray> = fieldTables()
private val POWERS = FIELD.first
private val LOGS = FIELD.second
private val PRODUCTS = arrayOfNulls<ByteArray>(256)

private fun fieldTables(): Pair<IntArray, IntArray> {
    val powers = IntArray(255)
    val logs = IntArray(256)
    var value = 1
    for (exponent in 0 until 255) {
        powers[exponent] = value
        logs[value] = exponent
        value = value shl 1
        if (value >= 256) value = value xor 0x11D
    }
    return powers to logs
}

private fun multiply(left: Int, right: Int): Int {
    if (left == 0 || right == 0) return 0
    return POWERS[(LOGS[left] + LOGS[right]) % 255]
}

private fun inverse(value: Int): Int {
    check(value != 0)
    return POWERS[Math.floorMod(-LOGS[value], 255)]
}

private fun coefficient(row: Int, column: Int): Int = inverse((255 - row) xor column)

private fun products(coefficient: Int): ByteArray =
    PRODUCTS[coefficient] ?: ByteArray(256) { multiply(coefficient, it).toByte() }.also { PRODUCTS[coefficient] = it }

private fun scale(shard: ByteArray, coefficient: Int): ByteArray {
    val table = products(coefficient)
    return ByteArray(shard.size) { table[shard.octet(it)] }
}

/** Exclusive-ors `block` into the last `block.size` bytes of `accumulator`, as the big-endian integers of the shards would combine. */
private fun xorInto(accumulator: ByteArray, block: ByteArray) {
    require(block.size <= accumulator.size) { "a shard is longer than the shard size" }
    val offset = accumulator.size - block.size
    for (index in block.indices) accumulator[offset + index] = (accumulator[offset + index].toInt() xor block[index].toInt()).toByte()
}

private fun combine(columns: List<ByteArray?>, row: Int, size: Int): ByteArray {
    val shard = ByteArray(size)
    for ((column, block) in columns.withIndex()) {
        if (block != null) xorInto(shard, scale(block, coefficient(row, column)))
    }
    return shard
}

/** Returns the parity shards of `data`: for each stripe, `PARITY_ROWS` shards of `size` bytes. */
fun parityShards(data: List<ByteArray>, size: Int): List<ByteArray> {
    val depth = (data.size + DATA_COLUMNS - 1) / DATA_COLUMNS
    val shards = ArrayList<ByteArray>()
    for (stripe in 0 until depth) {
        val column = (stripe until data.size step depth).map { data[it] }
        for (row in 0 until PARITY_ROWS) shards.add(combine(column, row, size))
    }
    return shards
}

/** Returns the 16-byte digest of a shard. */
fun shardDigest(shard: ByteArray): ByteArray = contextDigest("gts2 shard", shard, 16)

/** Solves the missing (null) columns from the held parity rows; leading square submatrices of the Cauchy rows are invertible. */
fun solveColumns(columns: List<ByteArray?>, parity: List<ByteArray?>, size: Int): Map<Int, ByteArray> {
    val missing = columns.indices.filter { columns[it] == null }
    val equations = ArrayList<Pair<List<Int>, ByteArray>>()
    for ((row, block) in parity.withIndex().filter { it.value != null }.take(missing.size)) {
        val rhs = ByteArray(size)
        xorInto(rhs, requireNotNull(block))
        xorInto(rhs, combine(columns, row, size))
        equations.add(missing.map { coefficient(row, it) } to rhs)
    }
    check(equations.size == missing.size)
    for (column in equations.indices) {
        val (row, rhs) = equations[column]
        val factor = inverse(row[column])
        val scaledRow = row.map { multiply(it, factor) }
        val scaledRhs = scale(rhs, factor)
        equations[column] = scaledRow to scaledRhs
        for (other in equations.indices) {
            if (other == column) continue
            val (otherRow, otherRhs) = equations[other]
            val multiple = otherRow[column]
            val reduced = otherRhs.copyOf()
            xorInto(reduced, scale(scaledRhs, multiple))
            equations[other] = otherRow.indices.map { otherRow[it] xor multiply(scaledRow[it], multiple) } to reduced
        }
    }
    val solved = LinkedHashMap<Int, ByteArray>()
    for ((position, column) in missing.withIndex()) solved[column] = equations[position].second
    return solved
}

/** The data and parity shards solved for the erased ones, keyed by shard index. */
class SolvedShards(val data: Map<Int, ByteArray>, val parity: Map<Int, ByteArray>)

/** Solves every erased shard, or returns null to refuse the span if a stripe has more than four. */
fun solveShards(covered: ByteArray, parity: ByteArray, size: Int, badData: Set<Int>, badParity: Set<Int>): SolvedShards? {
    val depth = parity.size / (size * PARITY_ROWS)
    require(depth > 0) { "parity holds no stripe" }
    val counts = IntArray(depth)
    for (index in badData) counts[index % depth] += 1
    for (index in badParity) counts[index / PARITY_ROWS] += 1
    if (counts.max() > PARITY_ROWS) return null
    val solvedData = LinkedHashMap<Int, ByteArray>()
    val solvedParity = LinkedHashMap<Int, ByteArray>()
    val dataCount = (covered.size + size - 1) / size
    for ((stripe, count) in counts.withIndex()) {
        if (count == 0) continue
        val indices = (stripe until dataCount step depth).toList()
        val columns =
            indices.mapTo(ArrayList<ByteArray?>()) { index ->
                if (index in badData) null else covered.copyOfRange(index * size, minOf((index + 1) * size, covered.size)).copyOf(size)
            }
        val firstRow = stripe * PARITY_ROWS
        val rows = (firstRow until firstRow + PARITY_ROWS).toList()
        val blocks = rows.map { row -> if (row in badParity) null else parity.copyOfRange(row * size, (row + 1) * size) }
        for ((column, shard) in solveColumns(columns, blocks, size)) {
            columns[column] = shard
            solvedData[indices[column]] = shard
        }
        for ((row, block) in blocks.withIndex()) {
            if (block == null) solvedParity[rows[row]] = combine(columns, row, size)
        }
    }
    return SolvedShards(solvedData, solvedParity)
}
