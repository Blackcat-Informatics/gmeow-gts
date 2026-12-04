// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.WireBytes
import ca.blackcatinformatics.gts.encodeUnsignedHead
import java.io.ByteArrayOutputStream
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs

class KeptPrefixTest {
    private val corpus = File(System.getenv("GTS_V2_CORPUS") ?: "../vectors/v2")
    private val forward = ContentCapacity(access = Access.FORWARD, storedBytesPerFrame = 4096uL)

    private fun openers(input: WireBytes, capacity: ContentCapacity, inputs: ReadInputs = ReadInputs()): List<Long> {
        val read = assertIs<TypedRead.Completed>(readTyped(input, capacity, inputs))
        return read.file.segments.map { it.result.offset }
    }

    @Test
    fun firstItemRequiresItsEntireEncodingForForwardRecovery() {
        val source = File(corpus, "P1/resync-first-item-fails.forward.bin").readBytes()
        // Keep the corpus opener at offset five inside a six-element array with a final padding string.
        val prefix = byteArrayOf(0x86.toByte(), 0, 0, 0, 0) + source.copyOfRange(5, source.size)
        fun first(length: Int) = WireBytes.of(listOf(prefix, CborOut.encode(ByteArray(length - prefix.size - 3))))
        val limit = 4096 + RESYNC_MAX
        assertEquals(listOf(5L), openers(first(limit), forward))
        assertEquals(emptyList(), openers(first(limit + 1), forward))
        assertEquals(listOf(5L), openers(first(limit + 1), forward.copy(access = Access.WHOLE)))
    }

    private val seed = WireBytes.of(File(corpus, "P7/resync-stream-prefix-bound.bin").readBytes())
    private val header = seed.slice(0, itemEnd(seed))
    private val place = indexOfPattern(seed, RESYNC_PATTERN, 0, seed.size)
    private val scope = seed.slice(place, itemEnd(seed, place))

    /** Keep the P7 scope at its original physical offset inside one complete byte string. */
    private fun containingItem(bodySize: Long): WireBytes {
        val head = ByteArrayOutputStream().apply { encodeUnsignedHead(this, 2, bodySize.toULong()) }.toByteArray()
        val padding = ByteArray(Math.toIntExact(place - header.size - head.size))
        val remaining = bodySize - padding.size - scope.size
        val unit = ByteArray(1 shl 18)
        val tail = WireBytes.of(List((remaining / unit.size).toInt()) { unit } + listOf(unit.copyOf((remaining % unit.size).toInt())))
        return WireBytes.join(listOf(header, WireBytes.of(head), WireBytes.of(padding), scope, tail))
    }

    @Test
    fun raisedForwardCapacityKeepsAnItemBeyondTheJvmArrayLimit() {
        val stored = 1uL shl 31
        val encodedLength = stored.toLong() + RESYNC_MAX
        // The opener and containing item use two slots. An accepted candidate uses the third.
        val capacity = forward.copy(storedBytesPerFrame = stored, itemsPerRead = 3uL)
        val atLimit = containingItem(encodedLength - 5)
        assertEquals(listOf(0L, place), openers(atLimit, capacity))
        assertEquals(listOf(0L), openers(containingItem(encodedLength + 1 - 5), capacity))
        assertEquals(listOf(0L, place), openers(atLimit, capacity.copy(storedBytesPerFrame = ULong.MAX_VALUE)))
    }

    @Test
    fun undelimitableRegionIsScannedIndependentlyOfAnOversizedPreviousItem() {
        val invalidHead = WireBytes.of(byteArrayOf(0x1c))
        val previous = containingItem(seed.size)
        assertEquals(listOf(0L), openers(WireBytes.join(listOf(previous, invalidHead)), forward))
        // The same scope instead lies in the arriving region, farther than the kept-prefix bound from its start.
        val region = WireBytes.join(listOf(header, invalidHead, seed.slice(header.size + 1, seed.size)))
        assertEquals(listOf(0L, place), openers(region, forward))
    }

    @Test
    fun recoveryUsesTheByteThatMakesTheFollowingItemUndelimitable() {
        val lost = File(corpus, "P1/resync-first-item-fails.forward.bin").readBytes()
        val capacity = forward.copy(storedBytesPerFrame = 64uL)
        val limit = RESYNC_MAX + 64
        fun witness(decision: Int): WireBytes {
            // Indefinite array, three-byte string head, padding, then a two-byte invalid simple value.
            val padding = CborOut.encode(ByteArray(decision - 6))
            return WireBytes.of(listOf(lost, byteArrayOf(0x9f.toByte()), padding, byteArrayOf(0xf8.toByte(), 0), ByteArray(limit)))
        }
        assertEquals(listOf(5L), openers(witness(limit), capacity))
        assertEquals(emptyList(), openers(witness(limit + 1), capacity))
    }

    @Test
    fun recoveryAfterAFailedReadUsesOnlyTheBytesReceived() {
        val lost = File(corpus, "P1/resync-first-item-fails.forward.bin").readBytes()
        val capacity = forward.copy(storedBytesPerFrame = 64uL)
        val limit = RESYNC_MAX + 64
        val input = WireBytes.of(listOf(lost, CborOut.encode(ByteArray(limit * 2))))
        fun failure(received: Int) = ReadInputs(readFailure = ReadFailure(lost.size.toLong() + received, limit.toLong()))
        assertEquals(listOf(5L), openers(input, capacity, failure(limit)))
        assertEquals(emptyList(), openers(input, capacity, failure(limit + 1)))
    }
}
