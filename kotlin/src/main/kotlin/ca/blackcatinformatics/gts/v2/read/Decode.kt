// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.WireBytes

/** Deterministic wire field decoding shared by the P1 records. */

val UINT_MAX: ULong = ULong.MAX_VALUE

enum class WireReason {
    NOT_DETERMINISTIC,
    WRONG_TYPE,
    WRONG_LENGTH,
    OUT_OF_RANGE,
    UNREGISTERED_VALUE,
    FORBIDDEN_COMBINATION,
    UNORDERED_OR_REPEATED,
    INCONSISTENT_COUNTS,
}

/** A malformed wire field and its position. Subclasses name the part that found it. */
open class WireError(val reason: WireReason, val offset: Long) : RuntimeException("$reason at offset $offset")

/** A malformed value in a content record or decoded payload. */
class ContentError(reason: WireReason, offset: Long) : WireError(reason, offset)

/** A content code that a reader of registry version 1 does not hold. */
class UnknownContentCode(val code: ULong, val offset: Long) : RuntimeException("unknown content code $code at offset $offset")

/**
 * A cursor over the deterministic GTS grammar, with checks in byte order. `error` builds the
 * exception of the part that owns the record (a [WireError] or a subclass).
 */
class Decoder(
    val data: WireBytes,
    var offset: Long,
    private val failure: (WireReason, Long) -> WireError = ::WireError,
) {
    constructor(data: ByteArray, offset: Long, failure: (WireReason, Long) -> WireError = ::WireError) : this(WireBytes.of(data), offset, failure)

    fun fail(reason: WireReason, at: Long): Nothing = throw failure(reason, at)

    /** Reads a head of `majorType` and returns its argument, checking determinism in byte order. */
    fun head(majorType: Int): ULong {
        val start = offset
        val head =
            try {
                readHead(data, start, start)
            } catch (framing: ItemFramingError) {
                if (framing.reason == FramingReason.TORN_TAIL && start < data.size) fail(WireReason.WRONG_LENGTH, start + 1)
                fail(WireReason.WRONG_LENGTH, start)
            }
        offset = head.end
        val additional = data.octet(start) and 31
        val argument = head.argument
        if (head.major <= 4 && (argument == null || (additional >= 24 && argument < MINIMUM[additional - 24]))) {
            fail(WireReason.NOT_DETERMINISTIC, start)
        }
        if (head.major == 7 && argument == null) fail(WireReason.WRONG_LENGTH, start)
        if (head.major != majorType || argument == null) fail(WireReason.WRONG_TYPE, start)
        return argument
    }

    fun record(length: Int) {
        val start = offset
        if (head(4) != length.toULong()) fail(WireReason.WRONG_LENGTH, start)
    }

    fun uint(
        minimum: ULong = 0uL,
        maximum: ULong = UINT_MAX,
        reason: WireReason = WireReason.OUT_OF_RANGE,
    ): ULong {
        val start = offset
        val value = head(0)
        if (value < minimum || value > maximum) fail(reason, start)
        return value
    }

    /** Reads an integer: the argument of major type 0, or `-1 - n` of major type 1 as a [java.math.BigInteger]-free pair. */
    fun integer(): Long {
        if (offset < data.size && data.octet(offset) ushr 5 == 1) {
            val argument = head(1)
            return -1L - argument.toLong()
        }
        return head(0).toLong()
    }

    /** Reads an `option`: `[1]` is absent and `[2, value]` is present; the value is decoded by `decode`. */
    fun <T> option(decode: () -> T): T? {
        val start = offset
        val length = head(4)
        if (length == 0uL) fail(WireReason.WRONG_LENGTH, start)
        val tag = uint(1uL, 2uL, WireReason.UNREGISTERED_VALUE)
        if (length != tag) fail(WireReason.WRONG_LENGTH, start)
        return if (tag == 2uL) decode() else null
    }

    fun boolean(): Boolean {
        val start = offset
        val value = head(7)
        if (offset != start + 1 || (value != 20uL && value != 21uL)) fail(WireReason.WRONG_TYPE, start)
        return value == 21uL
    }

    /** Reads a byte string (of `length` bytes when given) and returns a copy of its body. */
    fun bytes(length: Int? = null): ByteArray = byteView(length).toByteArray()

    fun byteView(length: Int? = null): WireBytes {
        val start = offset
        val size = head(2)
        if (length != null && size != length.toULong()) fail(WireReason.WRONG_LENGTH, start)
        val body = offset
        if (size > (data.size - body).toULong()) {
            offset = data.size
            fail(WireReason.WRONG_LENGTH, body)
        }
        offset = body + size.toLong()
        return data.slice(body, offset)
    }

    fun text() { textView() }

    fun textValue(): String = textView().bytes.decodeToString()

    internal fun textView(): ByteKey {
        val start = offset
        val size = head(3)
        if (size > (data.size - offset).toULong()) fail(WireReason.WRONG_LENGTH, offset)
        val body = data.slice(offset, offset + size.toLong())
        val checked = validatedText(body) ?: fail(WireReason.WRONG_TYPE, start)
        offset += size.toLong()
        return checked
    }

    fun array(): ULong = head(4)

    /** Checks P1 section 1.1 at every depth without materializing the value. */
    fun closedItem() {
        var pending = 1uL
        while (pending != 0uL) {
            val major = if (offset < data.size) data.octet(offset) ushr 5 else 0
            pending -= 1uL
            when (major) {
                2 -> byteView()
                3 -> text()
                4 -> {
                    // Each open item takes at least one byte, so the bytes end long before a count held at the maximum is used up.
                    val items = array()
                    pending += minOf(items, UINT_MAX - pending)
                }
                7 -> boolean()
                0, 1 -> head(major)
                else -> fail(WireReason.WRONG_TYPE, offset)
            }
        }
    }

    private companion object {
        val MINIMUM = arrayOf(24uL, 256uL, 65536uL, 4294967296uL)
    }
}

/** A content code in `1..last`; a larger code is unknown in a segment `newer` than the reader and unregistered in any other (P2-57, P2-62). */
fun contentCode(decoder: Decoder, last: ULong, newer: Boolean): ULong {
    val offset = decoder.offset
    val value = decoder.uint(1uL, reason = WireReason.UNREGISTERED_VALUE)
    if (value <= last) return value
    if (newer) throw UnknownContentCode(value, offset)
    decoder.fail(WireReason.UNREGISTERED_VALUE, offset)
}
