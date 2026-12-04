// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts

/** A random-access view of file bytes. Repeated recipe units share their storage. */
class WireBytes private constructor(
    private val parts: List<ByteArray>,
    private val starts: LongArray,
    private val begin: Long,
    val size: Long,
) {
    companion object {
        /** Borrows the input. The caller must keep its bytes stable for the duration of the read. */
        fun of(data: ByteArray): WireBytes = WireBytes(listOf(data), longArrayOf(0), 0, data.size.toLong())

        /** Borrows chunks in wire order and computes their physical positions with wide arithmetic. */
        fun of(chunks: List<ByteArray>): WireBytes {
            val parts = chunks.filter { it.isNotEmpty() }
            var length = 0L
            val starts = LongArray(parts.size) { index ->
                val start = length
                length += parts[index].size
                start
            }
            return WireBytes(parts, starts, 0, length)
        }
    }

    /** Appends a view to a logical byte sequence, borrowing complete backing arrays. */
    fun appendTo(parts: MutableList<ByteArray>) {
        forEachChunk(0, size) { data, offset, length ->
            parts.add(if (offset == 0 && length == data.size) data else data.copyOfRange(offset, offset + length))
        }
    }

    private fun part(absolute: Long): Int {
        if (starts.size == 1) return 0
        val found = starts.binarySearch(absolute)
        return if (found >= 0) found else -found - 2
    }

    operator fun get(offset: Long): Byte {
        require(offset in 0 until size) { "file offset outside input: $offset" }
        val absolute = begin + offset
        val index = part(absolute)
        return parts[index][(absolute - starts[index]).toInt()]
    }

    fun slice(start: Long, end: Long): WireBytes {
        require(start in 0..end && end <= size) { "file range outside input: [$start, $end)" }
        return WireBytes(parts, starts, begin + start, end - start)
    }

    /** Delivers nonempty spans as (backing array, start in array, byte count). */
    fun forEachChunk(start: Long, end: Long, consume: (ByteArray, Int, Int) -> Unit) {
        require(start in 0..end && end <= size) { "file range outside input: [$start, $end)" }
        if (start == end) return
        var absolute = begin + start
        val limit = begin + end
        var index = part(absolute)
        while (absolute < limit) {
            val bytes = parts[index]
            val inPart = (absolute - starts[index]).toInt()
            val length = minOf(limit - absolute, (bytes.size - inPart).toLong()).toInt()
            consume(bytes, inPart, length)
            absolute += length
            index++
        }
    }

    /** Applies ordered repairs to private copies of the touched chunks. */
    fun patched(edits: List<Pair<Long, ByteArray>>): WireBytes {
        if (edits.isEmpty()) return this
        val working = parts.toMutableList()
        for ((offset, patch) in edits) {
            require(offset in 0..size && patch.size <= size - offset) { "repair extends outside the input" }
            var written = 0
            while (written < patch.size) {
                val absolute = begin + offset + written
                val index = part(absolute)
                if (working[index] === parts[index]) working[index] = parts[index].copyOf()
                val at = (absolute - starts[index]).toInt()
                val count = minOf(patch.size - written, working[index].size - at)
                patch.copyInto(working[index], at, written, written + count)
                written += count
            }
        }
        return WireBytes(working, starts, begin, size)
    }

    fun copyOfRange(start: Long, end: Long): ByteArray = slice(start, end).toByteArray()

    /** Orders bytes lexicographically, comparing the contiguous pieces at each position. */
    fun compareTo(other: WireBytes): Int {
        val shared = minOf(size, other.size)
        var position = 0L
        while (position < shared) {
            val left = begin + position
            val right = other.begin + position
            val li = part(left)
            val ri = other.part(right)
            val a = (left - starts[li]).toInt()
            val b = (right - other.starts[ri]).toInt()
            val length = minOf(shared - position, (parts[li].size - a).toLong(), (other.parts[ri].size - b).toLong()).toInt()
            val cmp = java.util.Arrays.compareUnsigned(parts[li], a, a + length, other.parts[ri], b, b + length)
            if (cmp != 0) return cmp
            position += length
        }
        return size.compareTo(other.size)
    }

    /** Copies an already bounded field into its JVM array representation. */
    fun toByteArray(): ByteArray {
        val bytes = ByteArray(Math.toIntExact(size))
        var written = 0
        forEachChunk(0, size) { part, offset, count ->
            part.copyInto(bytes, written, offset, offset + count)
            written += count
        }
        return bytes
    }
}
