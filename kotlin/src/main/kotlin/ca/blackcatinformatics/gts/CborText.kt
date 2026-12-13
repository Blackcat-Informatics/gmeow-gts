// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts

import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.CodingErrorAction
import java.util.IdentityHashMap

/** First-generation CBOR text. The bounded string projection preserves the native API. */
class CborText internal constructor(internal val pieces: List<String>) : CborValue {
    constructor(value: String) : this(listOf(value))

    internal val length: Long = pieces.sumOf { it.length.toLong() }
    val value: String get() = if (pieces.size == 1) pieces[0] else buildString(Math.toIntExact(length)) {
        pieces.forEach { append(it) }
    }

    operator fun component1(): String = value
    fun copy(value: String = this.value): CborText = CborText(value)

    internal fun matches(text: String): Boolean = length == text.length.toLong() &&
        (if (pieces.size == 1) pieces[0] == text else compareTextParts(pieces, listOf(text)) == 0)

    override fun equals(other: Any?): Boolean = this === other || other is CborText && length == other.length &&
        compareTextParts(pieces, other.pieces) == 0

    override fun hashCode(): Int {
        if (pieces.size == 1) return pieces[0].hashCode()
        var hash = 0
        for (piece in pieces) hash = hash * powerOf31(piece.length) + piece.hashCode()
        return hash
    }

    internal val utf8: WireBytes by lazy {
        val out = EncodedBytes()
        val encoded = IdentityHashMap<String, WireBytes>()
        for (piece in pieces) {
            if (piece.length < 4096) out.utf8(piece, 0, piece.length) else {
                out.append(encoded.getOrPut(piece) {
                    val part = EncodedBytes()
                    part.utf8(piece, 0, piece.length)
                    part.finish()
                })
            }
        }
        out.finish()
    }

    override fun toString(): String = if (length <= Int.MAX_VALUE) "CborText(value=$value)" else "CborText($length UTF-16 units)"
}

/** Match a closed wire vocabulary without projecting an unrecognized value into a JVM string. */
internal fun CborValue?.knownText(vararg choices: String): String? {
    val text = this as? CborText ?: return null
    return choices.firstOrNull(text::matches)
}

internal fun CborText.surroundedBy(prefix: String, suffix: String = ""): CborText =
    CborText(buildList { add(prefix); addAll(pieces); add(suffix) })

/** Generation-one diagnostics and non-text metadata keys retain the Kotlin reader's CBOR spelling. */
internal fun MutableList<String>.appendCborSpelling(value: CborValue?) {
    when (value) {
        is CborText -> {
            add("CborText(value=")
            addAll(value.pieces)
            add(")")
        }
        is CborBytes -> {
            add("CborBytes(value=h'")
            addAll(decodeText(hexadecimalBytes(value.value.view, uppercase = false)).pieces)
            add("')")
        }
        is CborTag -> {
            add("CborTag(tag=${value.tag}, value=")
            appendCborSpelling(value.value)
            add(")")
        }
        is CborArray -> {
            add("CborArray(value=[")
            for ((index, item) in value.value.withIndex()) {
                if (index != 0) add(", ")
                appendCborSpelling(item)
            }
            add("])")
        }
        is CborMap -> {
            add("CborMap(value=[")
            for ((index, entry) in value.value.withIndex()) {
                if (index != 0) add(", ")
                add("(")
                appendCborSpelling(entry.first)
                add(", ")
                appendCborSpelling(entry.second)
                add(")")
            }
            add("])")
        }
        null, is CborUInt, is CborNInt, is CborBool, is CborSimple, CborNull, CborUndefined -> add(value.toString())
    }
}

/** Compare the concatenated UTF-16 code units without constructing a single string. */
internal fun compareTextParts(left: List<String>, right: List<String>): Int {
    var a = 0
    var b = 0
    var offsetA = 0
    var offsetB = 0
    while (a < left.size && b < right.size) {
        val x = left[a]
        val y = right[b]
        val count = minOf(x.length - offsetA, y.length - offsetB)
        if (x !== y || offsetA != offsetB) {
            for (i in 0 until count) {
                val diff = x[offsetA + i].compareTo(y[offsetB + i])
                if (diff != 0) return diff
            }
        }
        offsetA += count
        offsetB += count
        if (offsetA == x.length) {
            a++
            offsetA = 0
        }
        if (offsetB == y.length) {
            b++
            offsetB = 0
        }
    }
    while (a < left.size && left[a].isEmpty()) a++
    while (b < right.size && right[b].isEmpty()) b++
    return (left.size - a).compareTo(right.size - b)
}

private data class DecodeSpan(val start: Int, val length: Int, val preceding: Int)
private class DecodedSpan(val text: String, val trailing: ByteArray)

/** Repeated input chunks share their decoded spelling. Incomplete UTF-8 crosses a span boundary. */
internal fun decodeText(bytes: WireBytes): CborText {
    if (bytes.size <= 32768) return CborText(bytes.toByteArray().decodeToString())
    val decoder = Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPLACE).onUnmappableCharacter(CodingErrorAction.REPLACE)
    val decoded = IdentityHashMap<ByteArray, MutableMap<DecodeSpan, DecodedSpan>>()
    val pieces = ArrayList<String>()
    var pending = ByteArray(0)
    bytes.forEachChunk(0, bytes.size) { buffer, from, count ->
        var at = from
        val end = from + count
        val spans = decoded.getOrPut(buffer) { HashMap() }
        while (at < end) {
            val length = minOf(32768, end - at)
            val prefix = pending.fold(1) { n, b -> (n shl 8) or (b.toInt() and 255) }
            val piece = spans.getOrPut(DecodeSpan(at, length, prefix)) {
                val input = if (pending.isEmpty()) ByteBuffer.wrap(buffer, at, length) else {
                    ByteBuffer.allocate(pending.size + length).apply { put(pending); put(buffer, at, length); flip() }
                }
                val chars = CharBuffer.allocate(input.remaining())
                decoder.reset()
                val result = decoder.decode(input, chars, false)
                check(result.isUnderflow) { "UTF-8 decoding exceeded the byte length of its input" }
                DecodedSpan(chars.flip().toString(), ByteArray(input.remaining()).also { input.get(it) })
            }
            if (piece.text.isNotEmpty()) pieces.add(piece.text)
            pending = piece.trailing
            at += length
        }
    }
    if (pending.isNotEmpty()) pieces.add(pending.decodeToString())
    return CborText(pieces)
}
