// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import java.io.ByteArrayOutputStream

/** Encode and place P5 geometry-1 parity frames over stored items. */

private const val SPAN_LENGTH = 1 shl 22

private fun encodeSpan(span: ByteArray, first: Long, opener: ByteArray, anchor: ByteArray): ByteArray {
    val length = span.size
    val size = maxOf(64, minOf(4096, 1 shl (Int.SIZE_BITS - Integer.numberOfLeadingZeros((length - 1) / DATA_COLUMNS))))
    val data = (0 until length step size).map { span.copyOfRange(it, minOf(it + size, length)) }.toMutableList()
    data[data.lastIndex] = data.last().copyOf(size)
    val parity = parityShards(data, size)
    val dataDigests = data.map { shardDigest(it) }
    val parityDigests = parity.map { shardDigest(it) }
    val table = contextDigest("gts2 parity table", CborOut.encode(listOf(opener, dataDigests, parityDigests)))
    val joined = ByteArrayOutputStream()
    for (shard in parity) joined.write(shard)
    return encodePlainFrame(
        anchor,
        PARITY,
        listOf(1, first, first + length, anchor, table),
        CborOut.encode(listOf(dataDigests, parityDigests, joined.toByteArray())),
    )
}

/** The stored items with their parity frames and the new position of the index. */
class PlacedParity(val items: List<ByteArray>, val indexPosition: Int?)

/**
 * Returns the stored items with parity and the new position of the index. Throws
 * [IllegalArgumentException] when an item already is a parity frame.
 */
fun placeParity(items: List<ByteArray>, opener: ByteArray, closingIndex: Int?): PlacedParity {
    val result = arrayListOf(items[0])
    val pending = ByteArrayOutputStream()
    pending.write(items[0])
    var first = 0L
    var indexPosition: Int? = null
    var shortWritten = false
    for (position in 1 until items.size) {
        val item = items[position]
        val frame = decodeFrame(item)
        require(!frame.transparent) { "automatic parity requires a segment without existing parity" }
        if (position == closingIndex) indexPosition = result.size
        result.add(item)
        if (shortWritten) continue
        var offset = 0
        while (offset < item.size) {
            val end = minOf(item.size, offset + SPAN_LENGTH - pending.size())
            pending.write(item, offset, end - offset)
            offset = end
            if (pending.size() == SPAN_LENGTH) {
                result.add(encodeSpan(pending.toByteArray(), first, opener, frame.identifier.bytes))
                first += SPAN_LENGTH
                pending.reset()
            }
        }
        if (position == closingIndex && pending.size() > 0) {
            result.add(encodeSpan(pending.toByteArray(), first, opener, frame.identifier.bytes))
            pending.reset()
            shortWritten = true
        }
    }
    return PlacedParity(result, indexPosition)
}
