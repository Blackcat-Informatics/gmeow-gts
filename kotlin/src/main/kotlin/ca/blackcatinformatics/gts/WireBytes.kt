// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts

/** A random-access view of file bytes. Repeated recipe units share their storage. */
class WireBytes private constructor(
    private val parts: List<Part>,
    private val starts: LongArray,
    private val begin: Long,
    val size: Long,
) {
    private class Part(val data: ByteArray, val offset: Int, val size: Int)

    companion object {
        /** Borrows the input. The caller must keep its bytes stable for the duration of the read. */
        fun of(data: ByteArray): WireBytes = WireBytes(listOf(Part(data, 0, data.size)), longArrayOf(0), 0, data.size.toLong())

        /** Borrows chunks in wire order and computes their physical positions with wide arithmetic. */
        fun of(chunks: List<ByteArray>): WireBytes =
            fromParts(chunks.filter { it.isNotEmpty() }.map { Part(it, 0, it.size) })

        /** Joins complete and partial backing arrays without copying their contents. */
        fun join(views: Iterable<WireBytes>): WireBytes {
            val parts = ArrayList<Part>()
            for (view in views) {
                view.forEachChunk(0, view.size) { bytes, offset, count -> parts.add(Part(bytes, offset, count)) }
            }
            return fromParts(parts)
        }

        private fun fromParts(parts: List<Part>): WireBytes {
            var length = 0L
            val starts = LongArray(parts.size) { index ->
                val start = length
                length = Math.addExact(length, parts[index].size.toLong())
                start
            }
            return WireBytes(parts, starts, 0, length)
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
        return parts[index].data[parts[index].offset + (absolute - starts[index]).toInt()]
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
            consume(bytes.data, bytes.offset + inPart, length)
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
                if (working[index] === parts[index]) {
                    val old = parts[index]
                    working[index] = Part(old.data.copyOfRange(old.offset, old.offset + old.size), 0, old.size)
                }
                val at = (absolute - starts[index]).toInt()
                val count = minOf(patch.size - written, working[index].size - at)
                patch.copyInto(working[index].data, at, written, written + count)
                written += count
            }
        }
        return WireBytes(working, starts, begin, size)
    }

    fun copyOfRange(start: Long, end: Long): ByteArray = slice(start, end).toByteArray()

    /** Counts shared leading octets, skipping complete spans borrowed from the same array. */
    fun commonPrefix(other: WireBytes): Long {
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
            val leftPart = parts[li]
            val rightPart = other.parts[ri]
            val fromA = leftPart.offset + a
            val fromB = rightPart.offset + b
            if (leftPart.data !== rightPart.data || fromA != fromB) {
                val mismatch = java.util.Arrays.mismatch(leftPart.data, fromA, fromA + length, rightPart.data, fromB, fromB + length)
                if (mismatch >= 0) return position + mismatch
            }
            position += length
        }
        return shared
    }

    /** Orders bytes lexicographically, comparing contiguous pieces at each position. */
    fun compareTo(other: WireBytes): Int {
        val prefix = commonPrefix(other)
        if (prefix == minOf(size, other.size)) return size.compareTo(other.size)
        return (get(prefix).toInt() and 255) - (other[prefix].toInt() and 255)
    }

    /** Array-compatible hash. Reuse the polynomial of consecutive shared spans during this call. */
    internal fun contentHashCode(): Int {
        var last: ByteArray? = null
        var lastOffset = 0
        var lastCount = 0
        var multiplier = 1
        var contribution = 0
        var hash = 1
        forEachChunk(0, size) { bytes, offset, count ->
            if (bytes !== last || offset != lastOffset || count != lastCount) {
                multiplier = powerOf31(count)
                contribution = 0
                for (i in offset until offset + count) contribution = 31 * contribution + bytes[i]
                last = bytes
                lastOffset = offset
                lastCount = count
            }
            hash = hash * multiplier + contribution
        }
        return hash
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

internal fun powerOf31(exponent: Int): Int {
    var remaining = exponent
    var factor = 31
    var result = 1
    while (remaining > 0) {
        if (remaining and 1 == 1) result *= factor
        factor *= factor
        remaining = remaining ushr 1
    }
    return result
}
