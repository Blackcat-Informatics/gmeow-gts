// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.WireBytes
import ca.blackcatinformatics.gts.v2.NESTING_LIMIT

/** CBOR item boundaries and the first-item generation field (P1 sections 2.3 and 6). */

/**
 * Why an item cannot be framed. [NESTING_DEPTH] is the first item at depth [NESTING_LIMIT] + 1 (P1 6.3a), refused before any
 * other check of it.
 */
enum class FramingReason { TORN_TAIL, UNDELIMITABLE_INPUT, NESTING_DEPTH }

/**
 * A framing failure with the offset of the first byte of the item. For [FramingReason.NESTING_DEPTH], `examinedEnd` is the
 * first byte of the refused item.
 */
class ItemFramingError(
    val reason: FramingReason,
    val offset: Long,
    val examinedEnd: Long = offset,
) : RuntimeException("$reason at offset $offset")

enum class GenerationGrammar { RECORD, FIRST_GENERATION }

data class GenerationField(val grammar: GenerationGrammar, val value: ULong)

/** A CBOR head: the major type, the argument (null for the indefinite marker) and the offset after the head. */
data class Head(val major: Int, val argument: ULong?, val end: Long)

fun ByteArray.octet(offset: Int): Int = this[offset].toInt() and 0xff
fun WireBytes.octet(offset: Long): Int = this[offset].toInt() and 0xff

private const val MAP_VALUE = -1L
private const val MAP_KEY = -2L
private const val ARRAY = -3L
private const val BYTES = -4L
private const val TEXT = -5L

/** Reads a CBOR head without applying the deterministic GTS grammar. */
fun readHead(data: WireBytes, offset: Long, itemStart: Long, limit: Long = data.size): Head {
    if (offset == limit) throw ItemFramingError(FramingReason.TORN_TAIL, itemStart, offset)
    val first = data.octet(offset)
    val major = first ushr 5
    val additional = first and 31
    val body = offset + 1
    if (additional < 24) return Head(major, additional.toULong(), body)
    if (additional <= 27) {
        val end = body + (1 shl (additional - 24))
        if (end > limit) throw ItemFramingError(FramingReason.TORN_TAIL, itemStart, limit)
        var argument = 0uL
        for (index in body until end) argument = (argument shl 8) or data.octet(index).toULong()
        if (major == 7 && additional == 24 && argument < 32uL) {
            throw ItemFramingError(FramingReason.UNDELIMITABLE_INPUT, itemStart, end)
        }
        return Head(major, argument, end)
    }
    if (additional == 31 && major in intArrayOf(2, 3, 4, 5, 7)) return Head(major, null, body)
    throw ItemFramingError(FramingReason.UNDELIMITABLE_INPUT, itemStart, body)
}

/**
 * Walks one CBOR item at a known boundary and returns its exclusive end. The walk checks
 * well-formedness without decoding values; the field decoder checks UTF-8 and determinism.
 * With a [depthLimit] the first item deeper than the limit raises [FramingReason.NESTING_DEPTH] before any other check
 * of that item; the chunks of an indefinite-length string and a break are not items of their own (P1 6.3a).
 */
fun itemEnd(data: WireBytes, start: Long = 0, limit: Long = data.size, depthLimit: Int? = null): Long {
    require(start in 0..limit) { "item offset is outside the input" }
    var offset = start
    val parents = ArrayList<Long>()
    parents.add(1L)
    while (parents.isNotEmpty()) {
        val parent = parents.last()
        val chunked = parent == BYTES || parent == TEXT
        if (depthLimit != null && offset < limit && !chunked && parents.size > depthLimit &&
            !(data.octet(offset) == 0xFF && (parent == ARRAY || parent == MAP_KEY))
        ) {
            throw ItemFramingError(FramingReason.NESTING_DEPTH, start, offset)
        }
        if (chunked && offset < limit) {
            val octet = data.octet(offset)
            val chunkMajor = if (parent == BYTES) 2 else 3
            if (octet != 0xFF && (octet ushr 5 != chunkMajor || octet and 31 == 31)) {
                throw ItemFramingError(FramingReason.UNDELIMITABLE_INPUT, start, offset + 1)
            }
        }
        // A chunk of an indefinite-length string and a break are no items of their own.
        if (depthLimit != null && offset < limit && parents.size > depthLimit && parent != BYTES && parent != TEXT &&
            !(data.octet(offset) == 0xFF && (parent < 0 && parent != MAP_VALUE))
        ) {
            throw ItemFramingError(FramingReason.NESTING_DEPTH, start, offset)
        }
        val head = readHead(data, offset, start, limit)
        val major = head.major
        val argument = head.argument
        offset = head.end
        if (major == 7 && argument == null) {
            if (parent >= 0 || parent == MAP_VALUE) {
                throw ItemFramingError(FramingReason.UNDELIMITABLE_INPUT, start, offset)
            }
            parents.removeAt(parents.lastIndex)
        } else {
            if (parent > 0) {
                parents[parents.lastIndex] = parent - 1
            } else if (parent == MAP_KEY || parent == MAP_VALUE) {
                parents[parents.lastIndex] = if (parent == MAP_KEY) MAP_VALUE else MAP_KEY
            }
            if (argument == null) {
                parents.add(longArrayOf(BYTES, TEXT, ARRAY, MAP_KEY)[major - 2])
            } else if (major == 2 || major == 3) {
                if (argument > (limit - offset).toULong()) {
                    throw ItemFramingError(FramingReason.TORN_TAIL, start, offset)
                }
                offset += argument.toLong()
            } else if ((major == 4 || major == 5) && argument != 0uL) {
                // A count that exceeds the Long range can never be satisfied by the remaining bytes.
                val children = if (major == 4) argument else argument.coerceAtMost(Long.MAX_VALUE.toULong() / 2uL) * 2uL
                parents.add(children.coerceAtMost(Long.MAX_VALUE.toULong()).toLong())
            } else if (major == 6) {
                parents.add(1L)
            }
        }
        while (parents.isNotEmpty() && parents.last() == 0L) parents.removeAt(parents.lastIndex)
    }
    return offset
}

/**
 * The offset of the first byte of the first item deeper than [NESTING_LIMIT] in [data], a root whose top-level items stand at
 * depth 1 (P1 6.3a), or null when no item is that deep. The walk stops without a result at bytes that are torn or cannot be
 * delimited before such an item; the grammar that owns the bytes judges them.
 */
fun nestingRefusal(data: WireBytes): Long? {
    var offset = 0L
    try {
        while (offset < data.size) offset = itemEnd(data, offset, data.size, NESTING_LIMIT)
    } catch (error: ItemFramingError) {
        return if (error.reason == FramingReason.NESTING_DEPTH) error.examinedEnd else null
    }
    return null
}

/** Yields the bytes of an already delimited byte string, chunk by chunk, as copies in chunk order. */
fun byteStringChunks(data: WireBytes, offset: Long): Sequence<WireBytes> = sequence {
    val head = readHead(data, offset, offset)
    val length = head.argument
    if (length != null) {
        yield(data.slice(head.end, head.end + length.toLong()))
        return@sequence
    }
    var start = head.end
    while (data.octet(start) != 0xFF) {
        val chunk = readHead(data, start, offset)
        val size = checkNotNull(chunk.argument).toLong()
        yield(data.slice(chunk.end, chunk.end + size))
        start = chunk.end + size
    }
}

private fun isVersionKey(data: WireBytes, offset: Long): Boolean {
    val head = readHead(data, offset, offset)
    if (head.major != 3) return false
    var body = head.end
    val length = head.argument
    if (length != null) return length == 1uL && data.octet(body) == 'v'.code
    var found = false
    while (data.octet(body) != 0xFF) {
        val chunk = readHead(data, body, offset)
        body = chunk.end
        if (chunk.argument != 0uL) {
            if (chunk.argument != 1uL || found || data.octet(body) != 'v'.code) return false
            found = true
            body += 1
        }
    }
    return found
}

/**
 * Reads the generation field of a complete first item. Returns null when neither prefix grammar
 * applies; it neither recovers from a torn first item nor decides whether a generation is supported.
 */
fun generationField(data: WireBytes): GenerationField? {
    if (data.size == 0L) return null
    return generationFieldOf(data, itemEnd(data))
}

private fun generationFieldOf(data: WireBytes, end: Long): GenerationField? {
    var head = readHead(data, 0, 0)
    var major = head.major
    var count = head.argument
    var position = head.end
    if (major == 4 && (count == null || count >= 2uL)) {
        val kind = readHead(data, position, 0)
        position = kind.end
        if (kind.major == 0 && (kind.argument == 1uL || kind.argument == 5uL)) {
            val value = readHead(data, position, 0)
            if (value.major == 0 && value.argument != null) return GenerationField(GenerationGrammar.RECORD, value.argument)
        }
        return null
    }
    if (major == 6 && count == 55799uL) {
        head = readHead(data, position, 0)
        major = head.major
        count = head.argument
        position = head.end
    }
    if (major != 5) return null
    val mapEnd = if (count == null) end - 1 else end
    while (position < mapEnd) {
        val valuePosition = itemEnd(data, position)
        if (isVersionKey(data, position)) {
            val value = readHead(data, valuePosition, 0)
            if (value.major == 0 && value.argument != null) {
                return GenerationField(GenerationGrammar.FIRST_GENERATION, value.argument)
            }
            return null
        }
        position = itemEnd(data, valuePosition)
    }
    return null
}

/** A caller holding a single array has representable item boundaries. */
fun itemEnd(data: ByteArray, start: Int = 0, limit: Int = data.size): Int =
    Math.toIntExact(itemEnd(WireBytes.of(data), start.toLong(), limit.toLong()))
