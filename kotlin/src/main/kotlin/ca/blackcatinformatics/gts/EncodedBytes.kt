// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts

import java.io.ByteArrayOutputStream
import java.util.IdentityHashMap

/** Short structural fields share a buffer. Existing large byte strings keep their backing chunks. */
internal class EncodedBytes : java.io.OutputStream() {
    private val parts = ArrayList<WireBytes>()
    private val fields = ByteArrayOutputStream()

    override fun write(value: Int) {
        fields.write(value)
        flushFullBuffer()
    }

    override fun write(bytes: ByteArray, offset: Int, length: Int) {
        if (length < 4096) {
            fields.write(bytes, offset, length)
            flushFullBuffer()
        } else {
            flush()
            parts.add(WireBytes.of(bytes).slice(offset.toLong(), offset.toLong() + length))
        }
    }

    private fun flushFullBuffer() {
        if (fields.size() >= 65536) flush()
    }

    override fun flush() {
        if (fields.size() == 0) return
        parts.add(WireBytes.of(fields.toByteArray()))
        fields.reset()
    }

    fun append(data: WireBytes) {
        flush()
        parts.add(data)
    }

    fun finish(): WireBytes {
        flush()
        return WireBytes.join(parts)
    }
}

/** End a bounded character block between code points before escaping or encoding it. */
internal fun textBlockEnd(text: String, start: Int, limit: Int): Int {
    val end = start + minOf(32768, limit - start)
    return if (end < limit && text[end - 1].isHighSurrogate() && text[end].isLowSurrogate()) end - 1 else end
}

internal fun EncodedBytes.utf8(text: String, start: Int, end: Int) {
    var at = start
    while (at < end) {
        val stop = textBlockEnd(text, at, end)
        write(text.encodeToByteArray(at, stop))
        at = stop
    }
}

private val LOWER_HEX = "0123456789abcdef".encodeToByteArray()
private val UPPER_HEX = "0123456789ABCDEF".encodeToByteArray()

/** Repeated input spans share their encoded octets. Each output block is bounded even for a large source array. */
internal fun hexadecimalBytes(data: WireBytes, uppercase: Boolean): WireBytes {
    val digits = if (uppercase) UPPER_HEX else LOWER_HEX
    val spans = IdentityHashMap<ByteArray, MutableMap<Pair<Int, Int>, WireBytes>>()
    val encoded = ArrayList<WireBytes>()
    data.forEachChunk(0, data.size) { source, start, count ->
        val ranges = spans.getOrPut(source) { HashMap() }
        encoded.add(ranges.getOrPut(start to count) {
            val chunks = ArrayList<ByteArray>()
            var offset = start
            val end = start + count
            while (offset < end) {
                val length = minOf(end - offset, 65536)
                val block = ByteArray(length * 2)
                for (index in 0 until length) {
                    val value = source[offset + index].toInt() and 255
                    block[2 * index] = digits[value ushr 4]
                    block[2 * index + 1] = digits[value and 15]
                }
                chunks.add(block)
                offset += length
            }
            WireBytes.of(chunks)
        })
    }
    return WireBytes.join(encoded)
}
