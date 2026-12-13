// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.WireBytes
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

/** Generate each completed P5 span as soon as the item containing its last byte is written. */
internal class ParityWriter(private val opener: ByteArray) {
    private val pending = ByteArrayOutputStream()
    private var first = 0L
    private var shortWritten = false

    fun after(item: WireBytes, anchor: ByteArray, closing: Boolean): Sequence<ByteArray> = sequence {
        if (shortWritten) return@sequence
        var offset = 0L
        while (offset < item.size) {
            val count = minOf(item.size - offset, (SPAN_LENGTH - pending.size()).toLong())
            item.forEachChunk(offset, offset + count, pending::write)
            offset += count
            if (pending.size() == SPAN_LENGTH) {
                yield(encodeSpan(pending.toByteArray(), first, opener, anchor))
                first += SPAN_LENGTH
                pending.reset()
            }
        }
        if (closing && pending.size() > 0) {
            yield(encodeSpan(pending.toByteArray(), first, opener, anchor))
            pending.reset()
            shortWritten = true
        }
    }
}

/** The stored items with their parity frames and the new position of the index. */
class PlacedParity(val items: List<ByteArray>, val indexPosition: Int?)

/**
 * Returns the stored items with parity and the new position of the index. Throws
 * [IllegalArgumentException] when an item already is a parity frame.
 */
fun placeParity(items: List<ByteArray>, opener: ByteArray, closingIndex: Int?): PlacedParity {
    require(items.isNotEmpty()) { "parity requires a segment opener" }
    val result = ArrayList<ByteArray>()
    val writer = ParityWriter(opener)
    var indexPosition: Int? = null
    for ((position, item) in items.withIndex()) {
        val anchor = if (position == 0) opener else {
            val frame = decodeFrame(item)
            require(!frame.transparent) { "automatic parity requires a segment without existing parity" }
            frame.identifier.bytes
        }
        if (position == closingIndex) indexPosition = result.size
        result.add(item)
        result.addAll(writer.after(WireBytes.of(item), anchor, position == closingIndex))
    }
    return PlacedParity(result, indexPosition)
}
