// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2

/** A typed failure of a payload grammar: the reason of P1 section 6.3 and its offset from the start of the payload. */
internal data class TypedFailure(val reason: String, val offset: Int)

private class WalkFailure(val reason: String, val offset: Int) : RuntimeException(reason)

/** A code that a later registry version registers: the walk stops without a finding. */
private class UnknownCode : RuntimeException()

/**
 * The first typed failure that the grammar of a binding payload (frame type 6; P3 sections 6.3 and 7.1) finds in byte
 * order in [data] from [start] to [end], or null when the walk reaches none or stops at a code of a later registry
 * version. The walk reads the records only; the checks that need the whole payload (the count of records, the pairs of
 * triple leaves) are decided after every byte and are not part of it. Other frame types have no walk and give null.
 */
internal fun firstTypedFailure(frameType: ULong, data: ByteArray, start: Int, end: Int): TypedFailure? {
    if (frameType != 6uL) return null
    val walk = RecordWalk(data, start, end)
    return try {
        walk.bindings()
        null
    } catch (failure: WalkFailure) {
        TypedFailure(failure.reason, failure.offset - start)
    } catch (_: UnknownCode) {
        null
    }
}

private class RecordWalk(private val data: ByteArray, start: Int, private val end: Int) {
    private var offset = start

    private fun fail(reason: String, at: Int): Nothing = throw WalkFailure(reason, at)

    /** The argument of the head at the cursor, which must have major type [expected] (the deterministic head rules). */
    private fun head(expected: Int): ULong {
        val start = offset
        if (start == end) fail("wrong_length", start)
        val first = data.octet(start)
        val major = first ushr 5
        val info = first and 31
        var next = start + 1
        val argument: ULong? =
            when {
                info < 24 -> info.toULong()
                info <= 27 -> {
                    val width = 1 shl (info - 24)
                    if (width > end - next) fail("wrong_length", start + 1)
                    var value = 0uL
                    for (index in next until next + width) {
                        value = (value shl 8) or data.octet(index).toULong()
                    }
                    next += width
                    if (major == 7 && info == 24 && value < 32uL) fail("wrong_length", start)
                    if (major <= 4 && value < SHORTEST_ARGUMENT[info - 24]) fail("not_deterministic", start)
                    value
                }
                info == 31 && (major in 2..5 || major == 7) -> null
                else -> fail("wrong_length", start)
            }
        if (major <= 4 && argument == null) fail("not_deterministic", start)
        if (major == 7 && argument == null) fail("wrong_length", start)
        if (major != expected || argument == null) fail("wrong_type", start)
        offset = next
        return argument
    }

    /** A record of [arity] fields: the head of an array of that length. */
    private fun record(arity: Int) {
        val start = offset
        if (head(4) != arity.toULong()) fail("wrong_length", start)
    }

    private fun byteString(length: Int? = null) {
        val start = offset
        val size = head(2)
        if (length != null && size != length.toULong()) fail("wrong_length", start)
        val body = offset
        if (size > (end - body).toULong()) fail("wrong_length", body)
        offset = body + size.toInt()
    }

    /** A tag that opens a two-element record: a code from 1 to [last], which a later registry version may extend. */
    private fun tag(last: Int): Int {
        val start = offset
        val size = head(4)
        if (size == 0uL) fail("wrong_length", start)
        val at = offset
        val code = head(0)
        if (code < 1uL) fail("unregistered_value", at)
        if (code > last.toULong()) throw UnknownCode()
        if (size != 2uL) fail("wrong_length", start)
        return code.toInt()
    }

    private fun leaf() {
        var pending = 1
        while (pending > 0) {
            pending--
            when (tag(3)) {
                1 -> head(0)
                2 -> {
                    record(2)
                    byteString(32)
                    byteString()
                }
                else -> {
                    record(3)
                    pending += 3
                }
            }
        }
    }

    private fun blob() {
        record(2)
        val at = offset
        val code = head(0)
        if (code < 1uL) fail("unregistered_value", at)
        if (code > 1uL) throw UnknownCode()
        byteString(32)
    }

    private fun referent() {
        if (tag(3) == 1) blob() else byteString(32)
    }

    private fun binding() {
        record(2)
        leaf()
        referent()
    }

    fun bindings() {
        val count = head(4)
        var index = 0uL
        while (index < count) {
            binding()
            index++
        }
    }
}

private val SHORTEST_ARGUMENT = ulongArrayOf(24uL, 256uL, 65536uL, 1uL shl 32)
