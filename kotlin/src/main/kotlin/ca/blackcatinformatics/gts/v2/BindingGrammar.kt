// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2

internal class WalkFailure(val reason: String, val offset: Int) : RuntimeException(reason)

/** A value that P1 section 2.7 does not let the walk call malformed: the walk stops without a finding. */
internal class UnknownCode : RuntimeException()

/** The registry version of a segment and the registry version a reader implements (P1 section 2.7). */
internal data class RegistryVersions(val registry: ULong, val reader: ULong)

/**
 * The first typed failure that the grammar of a binding payload (frame type 6; P3 sections 6.3 and 7.1) finds in byte
 * order in [data] before [end], the absolute offset of the first item deeper than the nesting limit, or null when the
 * walk reaches none. The walk reads no byte at or after [end]: a read that needs one stops without a finding, as does a
 * code of a later registry version. The walk reads the records only; the checks that need the whole payload (the count
 * of records, the pairs of triple leaves) are not part of it. The other CBOR payload types are walked by [PayloadWalk].
 * [field] holds the payload bytes, whose walk ends before [CborField.end]. [versions] gives the registry version of the
 * segment that holds the frame and the registry version the reader implements. A code the segment's version does not
 * hold is judged by P1 section 2.7 (see [RecordWalk.beyondRegistry]). [content] is the content record of the frame,
 * whose failure is decided before any payload byte and is reported at offset 0.
 */
internal fun firstTypedFailure(
    frameType: ULong,
    field: CborField,
    versions: RegistryVersions,
    content: CborField? = null,
): TypedFailure? {
    if (frameType !in cborPayloadTypes) return null
    val (registry, reader) = versions
    val data = field.data
    val start = field.start
    val end = field.end
    if (content != null && frameType in 2uL..EMPTY_GRAPHS_TYPE.toULong()) {
        val record = RecordWalk(content.data, content.start, content.end, registry, reader)
        try {
            PayloadWalk(record).rowsContent(frameType.toInt())
        } catch (failure: WalkFailure) {
            return TypedFailure(failure.reason, 0)
        } catch (_: UnknownCode) {
            // A value the walk cannot judge stops the walk without a finding, as in every other engine.
            return null
        }
    }
    val walk = RecordWalk(data, start, end, registry, reader)
    return try {
        when (frameType) {
            6uL -> walk.bindings()
            7uL -> walk.suppressions()
            else -> PayloadWalk(walk).walk(frameType.toInt())
        }
        null
    } catch (failure: WalkFailure) {
        TypedFailure(failure.reason, failure.offset - start)
    } catch (_: UnknownCode) {
        null
    }
}

internal class RecordWalk(
    private val data: ByteArray,
    start: Int,
    internal val end: Int,
    private val registry: ULong = 1uL,
    private val reader: ULong = 1uL,
) {
    internal var offset = start

    internal fun fail(reason: String, at: Int): Nothing = throw WalkFailure(reason, at)

    /**
     * A code above the last that registry version 1 registers, judged by P1 section 2.7. [introduced] is the registry
     * version that registers it, or 0 when none does. A segment above the reader's version decides nothing, nor does a
     * code that the segment's own version registers and this grammar does not read. Otherwise the code is
     * `forbidden_combination` when a later version that the reader implements registers it, else `unregistered_value`.
     */
    internal fun beyondRegistry(at: Int, introduced: Int = 0): Nothing {
        if (registry > reader || (introduced != 0 && introduced.toULong() <= registry)) throw UnknownCode()
        fail(if (introduced != 0 && introduced.toULong() <= reader) "forbidden_combination" else "unregistered_value", at)
    }

    /** The argument of the head at the cursor, which must have major type [expected] (the deterministic head rules). */
    internal fun head(expected: Int): ULong {
        val start = offset
        if (start == end) throw UnknownCode()
        val first = data.octet(start)
        val major = first ushr 5
        val info = first and 31
        var next = start + 1
        val argument: ULong? =
            when {
                info < 24 -> info.toULong()
                info <= 27 -> {
                    val width = 1 shl (info - 24)
                    if (width > end - next) throw UnknownCode()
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

    /** The major type of the item at the cursor, or null when no byte is readable. */
    internal fun peekMajor(): Int? = if (offset < end) data.octet(offset) ushr 5 else null

    /** A record of [arity] fields: the head of an array of that length. */
    internal fun record(arity: Int) {
        val start = offset
        if (head(4) != arity.toULong()) fail("wrong_length", start)
    }

    internal fun byteString(length: Int? = null) {
        val start = offset
        val size = head(2)
        if (length != null && size != length.toULong()) fail("wrong_length", start)
        val body = offset
        if (size > (end - body).toULong()) throw UnknownCode()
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
        if (code > last.toULong()) beyondRegistry(at)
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
        if (code > 1uL) beyondRegistry(at)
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

    /** The optional trailing leaf of a suppression: one field with the code 1, or two fields with the code 2 and a leaf. */
    private fun option() {
        val start = offset
        val arity = head(4)
        if (arity == 0uL) fail("wrong_length", start)
        val at = offset
        val code = head(0)
        if (code < 1uL || code > 2uL || code != arity) fail("wrong_length", at)
        if (code == 2uL) leaf()
    }

    /** The entry of a suppression payload (P3 section 9.1). */
    private fun suppression() {
        when (val kind = tag(8)) {
            1, 3, 4 -> leaf()
            5 -> blob()
            8 -> binding()
            else -> {
                val width = if (kind == 6) 2 else 3
                record(width + 1)
                repeat(width) { leaf() }
                option()
            }
        }
    }

    fun suppressions() {
        val count = head(4)
        var index = 0uL
        while (index < count) {
            suppression()
            index++
        }
    }
}

private val SHORTEST_ARGUMENT = ulongArrayOf(24uL, 256uL, 65536uL, 1uL shl 32)
