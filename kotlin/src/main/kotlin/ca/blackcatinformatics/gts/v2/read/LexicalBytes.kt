// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.WireBytes
import ca.blackcatinformatics.gts.WireInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStreamReader
import java.nio.charset.CharacterCodingException
import java.util.IdentityHashMap

/** UTF-8 validity depends on adjacent octets even when they belong to different recipe units. */
internal fun validatedText(data: WireBytes): ByteKey? {
    val decoder = Charsets.UTF_8.newDecoder()
    return try {
        InputStreamReader(WireInputStream(data), decoder).use { reader ->
            val buffer = CharArray(8192)
            while (reader.read(buffer) >= 0) {
                // The decoded characters are immaterial. The original UTF-8 supplies the lexical form.
            }
        }
        ByteKey(data)
    } catch (_: CharacterCodingException) {
        null
    }
}

private val HEX = "0123456789ABCDEF".encodeToByteArray()

/** A repeated recipe unit contributes the same uppercase hexadecimal text on every occurrence. */
internal fun hexLexical(data: WireBytes): ByteKey {
    val parts = ArrayList<ByteArray>()
    val encoded = IdentityHashMap<ByteArray, List<ByteArray>>()
    data.forEachChunk(0, data.size) { source, start, count ->
        val complete = start == 0 && count == source.size
        val previous = if (complete) encoded[source] else null
        if (previous != null) {
            parts.addAll(previous)
        } else {
            val chunks = ArrayList<ByteArray>()
            var offset = start
            val end = start + count
            while (offset < end) {
                val length = minOf(end - offset, 65536)
                val block = ByteArray(length * 2)
                for (index in 0 until length) {
                    val value = source[offset + index].toInt() and 255
                    block[2 * index] = HEX[value ushr 4]
                    block[2 * index + 1] = HEX[value and 15]
                }
                chunks.add(block)
                offset += length
            }
            if (complete) encoded[source] = chunks
            parts.addAll(chunks)
        }
    }
    return ByteKey(WireBytes.of(parts))
}

/** Short structural fields share a buffer. Existing large byte strings keep their backing chunks. */
internal class LineBytes {
    private val parts = ArrayList<ByteArray>()
    private val fields = ByteArrayOutputStream()

    fun write(value: Int) = fields.write(value)

    fun write(bytes: ByteArray) = fields.write(bytes)

    fun append(data: WireBytes) {
        if (fields.size() > 0) {
            parts.add(fields.toByteArray())
            fields.reset()
        }
        data.appendTo(parts)
    }

    fun octets(value: ByteKey) {
        write(uint(value.size))
        append(value.view)
    }

    fun finish(): WireBytes {
        if (fields.size() > 0) parts.add(fields.toByteArray())
        return WireBytes.of(parts)
    }
}

/** Deterministic CBOR heads use exactly the same argument widths in each major type. */
private fun majorHead(major: Int, length: Long): ByteArray = CborOut.encode(length).also {
    it[0] = (it[0].toInt() or (major shl 5)).toByte()
}

internal fun cborSequence(values: List<WireBytes>): WireBytes {
    val out = LineBytes()
    out.write(majorHead(4, values.size.toLong()))
    for (value in values) {
        out.write(majorHead(2, value.size))
        out.append(value)
    }
    return out.finish()
}

/** Wraps the deterministic literal record in the L1 nested source byte string. */
internal fun literalSource(lexical: ByteKey, form: Int, suffix: String): WireBytes {
    val record = LineBytes()
    record.write(majorHead(4, 4))
    record.write(2)
    record.write(majorHead(3, lexical.size))
    record.append(lexical.view)
    record.write(form)
    record.write(CborOut.encode(suffix))
    val body = record.finish()
    val out = LineBytes()
    out.write(majorHead(2, body.size))
    out.append(body)
    return out.finish()
}
