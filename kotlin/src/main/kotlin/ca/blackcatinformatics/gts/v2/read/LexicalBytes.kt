// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.EncodedBytes
import ca.blackcatinformatics.gts.WireBytes
import ca.blackcatinformatics.gts.WireInputStream
import java.io.InputStreamReader
import java.nio.charset.CharacterCodingException
import java.util.IdentityHashMap

/** UTF-8 validity depends on adjacent octets even when they belong to different recipe units. */
internal fun validatedText(data: WireBytes): ByteKey? {
    if (data.size < 4096) return if (validUtf8(data, final = true)) ByteKey(data) else null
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
    val encoded = IdentityHashMap<ByteArray, MutableMap<Pair<Int, Int>, List<ByteArray>>>()
    data.forEachChunk(0, data.size) { source, start, count ->
        val spans = encoded.getOrPut(source) { HashMap() }
        val range = start to count
        val previous = spans[range]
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
            spans[range] = chunks
            parts.addAll(chunks)
        }
    }
    return ByteKey(WireBytes.of(parts))
}

internal fun EncodedBytes.octets(value: ByteKey) {
    write(uint(value.size))
    append(value.view)
}

internal fun cborSequence(values: List<WireBytes>): WireBytes = CborOut.encodeView(values)

/** Wraps the deterministic literal record in the L1 nested source byte string. */
internal fun literalSource(lexical: ByteKey, form: Int, suffix: ByteKey): WireBytes =
    CborOut.encodeView(CborOut.encodeView(listOf(2, Utf8Field(lexical), form, Utf8Field(suffix))))
