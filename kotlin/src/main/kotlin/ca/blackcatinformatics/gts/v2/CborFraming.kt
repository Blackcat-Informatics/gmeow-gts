// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2

internal enum class StopReason {
    TORN_TAIL,
    UNDELIMITABLE_INPUT,
    ITEMS_PER_READ,

    /** The first item at depth [NESTING_LIMIT] + 1 (P1 section 6.3a); its first byte is the offset of the failure. */
    NESTING_DEPTH,
}

/** The greatest depth of an item in any root for a reader that declares registry version 3 or later (P1 section 6.3a). */
internal const val NESTING_LIMIT = 1024

/** The `count` of a refusal for nesting depth. */
internal const val NESTING_REFUSED_DEPTH = NESTING_LIMIT + 1

/** The registry version from which a reader applies the nesting bound. */
internal const val NESTING_BOUND_REGISTRY = 3uL

/** The nesting bound of a reader that declares [registry], or null when that reader applies none. */
internal fun nestingLimitFor(registry: ULong): Int? = if (registry >= NESTING_BOUND_REGISTRY) NESTING_LIMIT else null

/** The registry version of a segment and the registry version that a reader implements (P1 section 2.7). */
internal data class RegistryVersions(val registry: ULong, val reader: ULong) {
    /** Whether the segment is above the reader's version, so that a value the reader does not hold is unknown. */
    val newer: Boolean get() = registry > reader
}

/** A framing failure; [offset] is set for [StopReason.NESTING_DEPTH] to the first byte of the refused item, else -1. */
internal class FramingException(val reason: StopReason, val offset: Int = -1) : RuntimeException(reason.name)

internal data class CborHead(
    val major: Int,
    val argument: ULong?,
    val end: Int,
    val shortest: Boolean,
)

internal fun ByteArray.octet(offset: Int): Int = this[offset].toInt() and 0xff

internal fun readHead(data: ByteArray, offset: Int, limit: Int): CborHead {
    if (offset == limit) throw FramingException(StopReason.TORN_TAIL)
    val first = data.octet(offset)
    val major = first ushr 5
    val info = first and 31
    val start = offset + 1
    return when {
        info < 24 -> CborHead(major, info.toULong(), start, true)
        info <= 27 -> {
            val width = 1 shl (info - 24)
            if (width > limit - start) throw FramingException(StopReason.TORN_TAIL)
            var value = 0uL
            for (index in start until start + width) {
                value = (value shl 8) or data.octet(index).toULong()
            }
            if (major == 7 && info == 24 && value < 32uL) {
                throw FramingException(StopReason.UNDELIMITABLE_INPUT)
            }
            val minimum =
                when (width) {
                    1 -> 24uL
                    2 -> 256uL
                    4 -> 65536uL
                    else -> 1uL shl 32
                }
            CborHead(major, value, start + width, value >= minimum)
        }
        info == 31 && (major in 2..5 || major == 7) -> CborHead(major, null, start, false)
        else -> throw FramingException(StopReason.UNDELIMITABLE_INPUT)
    }
}

private class Container(
    val major: Int,
    var remaining: ULong?,
    var needsValue: Boolean = false,
)

/**
 * Walks one item and returns its exclusive end. With a [depthLimit] the first item deeper than the limit raises
 * [StopReason.NESTING_DEPTH] before any other check of that item; the chunks of an indefinite-length string and a
 * break byte are not items of their own (P1 section 6.3a). The walk is iterative for any depth.
 */
internal fun itemEnd(data: ByteArray, start: Int, limit: Int = data.size, depthLimit: Int? = null): Int {
    val pending = ArrayDeque<Container>()
    pending.addLast(Container(4, 1uL))
    var offset = start
    while (pending.isNotEmpty()) {
        val parent = pending.last()
        if (parent.remaining == 0uL) {
            pending.removeLast()
            continue
        }
        if (offset == limit) throw FramingException(StopReason.TORN_TAIL)
        val first = data.octet(offset)
        if (depthLimit != null) {
            val isBreak = first == 0xff && parent.remaining == null && !parent.needsValue
            val stringParent = parent.major in 2..3
            if (!isBreak && pending.size - (if (stringParent) 1 else 0) > depthLimit) {
                throw FramingException(StopReason.NESTING_DEPTH, offset)
            }
        }
        if (first == 0xff) {
            if (parent.remaining != null || parent.needsValue) {
                throw FramingException(StopReason.UNDELIMITABLE_INPUT)
            }
            pending.removeLast()
            offset++
            continue
        }
        if (parent.major in 2..3 && (first ushr 5 != parent.major || first and 31 == 31)) {
            throw FramingException(StopReason.UNDELIMITABLE_INPUT)
        }

        val head = readHead(data, offset, limit)
        offset = head.end
        if (parent.major == 5) parent.needsValue = !parent.needsValue
        // Count map pairs without doubling a uint64 length.
        if (!parent.needsValue) parent.remaining = parent.remaining?.minus(1uL)
        val size = head.argument
        when {
            size == null || head.major == 4 || head.major == 5 || head.major == 6 -> {
                if (head.major == 7) throw FramingException(StopReason.UNDELIMITABLE_INPUT)
                pending.addLast(Container(head.major, if (head.major == 6) 1uL else size))
            }
            head.major in 2..3 -> {
                if (size > (limit - offset).toULong()) throw FramingException(StopReason.TORN_TAIL)
                offset += size.toInt()
            }
        }
    }
    return offset
}

/**
 * The offset of the first byte of the first item deeper than [limit] in [data] from [start] to [end], read as one
 * root whose top-level items stand at depth 1, or null when no item is that deep. The walk stops without a result
 * at bytes that are torn or malformed before such an item; the grammar that owns the bytes judges them.
 */
internal fun depthRefusal(data: ByteArray, start: Int, end: Int, limit: Int = NESTING_LIMIT): Int? {
    var offset = start
    while (offset < end) {
        offset =
            try {
                itemEnd(data, offset, end, limit)
            } catch (error: FramingException) {
                return if (error.reason == StopReason.NESTING_DEPTH) error.offset else null
            }
    }
    return null
}
