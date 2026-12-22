// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.state

import ca.blackcatinformatics.gts.ByteString
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/** P12 layout arithmetic beyond 64 unsigned bits and the ceilings of P12 section 1. */
class StateImageTest {
    private val absent = listOf(1uL)
    private val schema =
        listOf(
            listOf(1uL, "temperature", "0.1 Cel", "int", 32uL, little(-32768), little(32767), absent),
            listOf(2uL, "exposure", "min", "uint", 32uL, little(0), little(65535), absent),
        )
    private val placement = listOf(listOf(1uL, 0uL, 16uL, 32uL, listOf(2uL, 1024uL)), listOf(2uL, 16uL, 16uL, 32uL, absent))

    private fun little(value: Long): List<Any> =
        listOf(2uL, ByteString(ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(value).array()))

    private fun validate(
        placement: List<Any> = this.placement,
        pages: List<ULong> = listOf(64uL, 68uL),
        schema: List<Any> = this.schema,
    ) = validateImage(ByteArray(pages.sum().toInt()), pages, encodeValue(schema), encodeValue(placement), { ByteArray(0) }, emptySet(), 64) { _, _ -> }

    @Test
    fun theCrateLayoutIsAdmitted() {
        assertEquals(setOf(1uL, 2uL), validate().keys)
    }

    @Test
    fun layoutArithmeticBeyond64BitsIsAnOverflow() {
        val top = ULong.MAX_VALUE
        val stride = listOf(2uL, 16uL, 16uL, top, absent)
        val start = listOf(2uL, top, 16uL, 32uL, absent)
        val presence = listOf(2uL, 16uL, 16uL, 32uL, listOf(2uL, top))
        val last = listOf(2uL, top - 14uL - 31uL * 16uL, 16uL, 16uL, absent)
        for (exposure in listOf(stride, start, presence, last)) {
            assertFailsWith<StateOverflow>("$exposure") { validate(listOf(placement[0], exposure)) }
        }
    }

    @Test
    fun aPositionBeyondTheExtentIsInvalid() {
        for (start in listOf(1uL shl 40, ULong.MAX_VALUE - 15uL - 31uL * 16uL)) {
            val refusal = assertFailsWith<InvalidState> { validate(listOf(placement[0], listOf(2uL, start, 16uL, 16uL, absent))) }
            assertEquals(InvalidState::class, refusal::class)
        }
    }

    @Test
    fun aCountAboveACeilingIsACapacity() {
        val refusals =
            listOf(
                assertFailsWith<CapacityExceeded> { validate(pages = List(4097) { 1uL }) },
                assertFailsWith<CapacityExceeded> { validate(pages = listOf(65537uL)) },
                assertFailsWith<CapacityExceeded> { validate(listOf(placement[0]), schema = List(4097) { schema[0] }) },
            )
        assertEquals(listOf("pages" to 4097L, "page_bytes" to 65537L, "fields" to 4097L), refusals.map { it.resource to it.requested })
    }

    /** A record whose limited list has [count] entries, the first of them invalid. */
    private fun listed(count: Int, list: LimitedList): ByteArray {
        val before = if (list == LimitedList.FIELDS) ByteArray(0) else byteArrayOf(0x8a.toByte()) + ByteArray(7)
        return before + byteArrayOf(0x99.toByte(), (count shr 8).toByte(), count.toByte()) + ByteArray(count) { -1 }
    }

    @Test
    fun aListAboveItsCeilingIsRefusedBeforeItsEntries() {
        for (list in LimitedList.entries) {
            val refusal = assertFailsWith<CapacityExceeded> { record(listed(4097, list), list) }
            assertEquals(list.resource to 4097L, refusal.resource to refusal.requested)
            assertFailsWith<InvalidState> { record(listed(4096, list), list) }
        }
    }

    @Test
    fun aRecordAboveOneMebibyteIsACapacity() {
        val size = 1 shl 20
        val raw = ByteBuffer.allocate(size).put(0x81.toByte()).put(0x5a).putInt(size - 6).array()
        assertEquals(1, record(raw).size)
        val refusal = assertFailsWith<CapacityExceeded> { record(raw + 0) }
        assertEquals("record_bytes" to size + 1L, refusal.resource to refusal.requested)
    }
}
