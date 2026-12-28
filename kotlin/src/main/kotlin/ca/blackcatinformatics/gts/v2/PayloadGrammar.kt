// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2

import java.math.BigInteger

/** The frame type `empty_graphs`, whose content record is `[row_count]` (P3 section 3). */
internal const val EMPTY_GRAPHS_TYPE = 5

private val UINT_MAX: BigInteger = BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE)
private val BLOCK_SIZES = intArrayOf(4, 7, 2, 4, 6, 2, 3)
private const val LAST_FRAME_TYPE = 16
private val UINT_32_LIMIT: ULong = 1uL shl 32

/** Registry versions for keys, sealed, snapshot, certification and structural index (P2). */
private fun frameTypeSince(code: Int): Int =
    when (code) {
        17, 18 -> 2
        in 19..24 -> 3
        else -> 0
    }
private val ROW_PAYLOAD_SIZES = mapOf(2 to 4, 3 to 3, 4 to 5, 5 to 1)

/**
 * A side-effect-free first-failure judge of the typed grammar of the CBOR payloads that [RecordWalk] does not walk: terms
 * (1), rows (2 to 5), recipe and value entries (10, 11), packs (13) and indexes (15 and 21). It reads the fields in byte order
 * over the bytes of the walk, with the reasons and offsets of the reference reader, and builds nothing. The checks that
 * need other frames or the content record (counts, ordering across frames, running term IDs) are not part of it. A read
 * that needs a byte at or after the end ends the walk without a finding ([UnknownCode]), and so does a code that P2
 * section 2.7 does not let the walk call malformed (see [RecordWalk.beyondRegistry]).
 */
internal class PayloadWalk(private val w: RecordWalk) {
    fun walk(frameType: Int) {
        when (frameType) {
            1 -> terms()
            in 2..5 -> rows(frameType)
            10, 11 -> {
                list { w.record(2); w.byteString(32); uint() }
            }
            13 -> pack()
            15, 21 -> index(frameType == 21)
        }
    }

    private fun uint(minimum: ULong = 0uL, reason: String = "out_of_range"): ULong {
        val start = w.offset
        val value = w.head(0)
        if (value < minimum) w.fail(reason, start)
        return value
    }

    private fun list(read: () -> Unit) {
        val count = w.head(4)
        var index = 0uL
        while (index < count) {
            read()
            index++
        }
    }

    private fun text() {
        val size = w.head(3)
        if (size > (w.end - w.offset).toULong()) throw UnknownCode()
        w.offset += size.toInt()
    }

    private fun code(last: Int, since: (Int) -> Int = { 0 }): Int {
        val at = w.offset
        val value = w.head(0)
        if (value < 1uL) w.fail("unregistered_value", at)
        if (value > last.toULong()) w.beyondRegistry(at, if (value < UINT_32_LIMIT) since(value.toInt()) else 0)
        return value.toInt()
    }

    /**
     * The content record of a row frame of type 2 to 5 in the order of its fields: the order code of types 2 to 4, then
     * `row_count`, which is at least 1 (P3-23).
     */
    fun rowsContent(frameType: Int) {
        if (frameType == EMPTY_GRAPHS_TYPE) {
            w.record(1)
        } else {
            w.record(2)
            code(2)
        }
        uint(1uL)
    }

    /** A signed integer: a head of major type 0 or 1, as a value. */
    private fun integer(): BigInteger =
        if (w.peekMajor() == 1) {
            BigInteger.ONE.negate().subtract(BigInteger(w.head(1).toString()))
        } else {
            BigInteger(w.head(0).toString())
        }

    private fun option(read: () -> Unit) {
        val start = w.offset
        val length = w.head(4)
        if (length == 0uL) w.fail("wrong_length", start)
        val tag = uint(1uL, "unregistered_value")
        if (tag > 2uL) w.fail("unregistered_value", start)
        if (length != tag) w.fail("wrong_length", start)
        if (tag == 2uL) read()
    }

    private fun graph(): ULong? {
        val start = w.offset
        val size = w.head(4)
        if (size == 0uL) w.fail("wrong_length", start)
        val tag = code(2)
        if (size != tag.toULong()) w.fail("wrong_length", start)
        return if (tag == 2) uint() else null
    }

    private fun <T> runs(read: () -> T) {
        var seen = false
        var last: T? = null
        list {
            w.record(2)
            val start = w.offset
            val value = read()
            if (seen && last == value) w.fail("not_deterministic", start)
            seen = true
            last = value
            uint(1uL)
        }
    }

    private fun deltas(positive: Boolean) {
        var value = BigInteger.ZERO
        list {
            val start = w.offset
            value = value.add(integer())
            val floor = if (positive) BigInteger.ONE else BigInteger.ZERO
            if (value < floor || value > UINT_MAX) w.fail("out_of_range", start)
        }
    }

    private fun rows(frameType: Int) {
        w.record(ROW_PAYLOAD_SIZES.getValue(frameType))
        if (frameType == 5) {
            deltas(false)
            return
        }
        runs { graph() }
        if (frameType == 2) runs { uint() }
        repeat(if (frameType == 4) 4 else 2) { column -> deltas(column == 3) }
    }

    private fun forms() {
        list { code(4) }
        list { uint() }
        list { uint() }
    }

    private fun value() {
        val start = w.offset
        val size = w.head(4)
        if (size == 0uL) w.fail("wrong_length", start)
        val kind = code(5)
        if (size != (if (kind == 4) 3uL else 2uL)) w.fail("wrong_length", start)
        when (kind) {
            1 -> {
                val at = w.offset
                val simple = w.head(7)
                if (simple != 20uL && simple != 21uL) w.fail("wrong_type", at)
            }
            2 -> uint()
            3 -> integer()
            4 -> {
                integer()
                uint()
            }
            else -> w.byteString()
        }
    }

    private fun block() {
        val start = w.offset
        val size = w.head(4)
        if (size == 0uL) w.fail("wrong_length", start)
        val kind = code(7)
        if (size != BLOCK_SIZES[kind - 1].toULong()) w.fail("wrong_length", start)
        when (kind) {
            1, 2 -> {
                list { uint() }
                list { uint() }
                w.byteString()
                if (kind == 2) forms()
            }
            3 -> list { w.byteString() }
            4 -> repeat(3) { list { uint() } }
            6 -> list { value() }
            else -> {
                list { w.byteString(32) }
                list { uint() }
                if (kind == 5) forms()
            }
        }
    }

    private fun terms() {
        w.record(2)
        list { block() }
        list { text() }
    }

    private fun member() {
        val start = w.offset
        val size = w.head(4)
        if (size == 0uL) w.fail("wrong_length", start)
        val kind = code(4)
        if (size != 3uL) w.fail("wrong_length", start)
        w.record(intArrayOf(1, 2, 4, 3)[kind - 1])
        w.byteString(32)
        val declaration = kind >= 3
        if (declaration) uint()
        if (kind == 2 || kind == 3) option { text() }
        if (declaration) uint()
        uint()
    }

    private fun pack() {
        w.record(2)
        list { member() }
        w.byteString()
    }

    private fun index(structural: Boolean) {
        w.record(if (structural) 4 else 6)
        list {
            w.record(2)
            code(LAST_FRAME_TYPE, ::frameTypeSince)
            uint()
        }
        list {
            w.record(2)
            graph()
            list {
                w.record(4)
                code(LAST_FRAME_TYPE, ::frameTypeSince)
                uint()
                uint()
                uint()
            }
        }
        if (!structural) {
            w.record(4)
            repeat(3) { uint() }
            list {
                w.record(2)
                uint()
                uint()
            }
        }
        w.byteString(32)
        if (!structural) option { w.byteString(32) }
        list {
            w.record(3)
            w.byteString(32)
            uint()
            uint()
        }
    }
}
