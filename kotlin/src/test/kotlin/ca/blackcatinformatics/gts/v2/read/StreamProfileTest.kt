// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.WireBytes
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs

class StreamProfileTest {
    private val header = encodeHeader(Header(profile = 3uL))
    private val inputs = ReadInputs(profiles = listOf(3uL to 2uL))

    private fun read(access: Access, vararg items: ByteArray): SegmentRecord {
        val file = WireBytes.of(listOf(header, *items))
        return assertIs<TypedRead.Completed>(readTyped(file, ContentCapacity(access = access), inputs)).file.segments.single()
    }

    private fun parityFindings(segment: SegmentRecord): List<FindingRecord> =
        (segment.findings + segment.frames.flatMap { it.findings }).filter { it.profileCheck == 2 }

    @Test
    fun laterOrdinaryFrameWithoutAnIdentifierMakesBothSpansDue() {
        val opaque = CborOut.encode(ByteArray(2 * PARITY_SPAN_LENGTH))
        // Neither the malformed content nor the stored identifier gives this frame an effective identifier.
        val damaged = CborOut.encode(listOf(2, 1, true, false, false, 0, ByteArray(32), listOf(1), byteArrayOf(), false, emptyList<Any>()))
        val missing = FindingRecord(46, null, 1, null, null, 2uL, SUBJECT_PROFILE to 3uL, step = 21, profileCheck = 2)
        for (access in listOf(Access.WHOLE, Access.FORWARD)) {
            assertEquals(emptyList(), parityFindings(read(access, opaque)))
            val complete = read(access, opaque, damaged)
            assertEquals(LinkState.BROKEN, complete.frames.single().result.link)
            assertEquals(listOf(missing), parityFindings(complete))
        }
    }

    @Test
    fun offsetsAndLocatorDoNotReachAParitySpan() {
        val opener = requireNotNull(decodeHeader(header).identifier).bytes
        val commit = encodePlainFrame(opener, COMMIT, listOf(0, RangeAccumulator(opener).root().digest), byteArrayOf())
        // The opaque item's five-byte CBOR head leaves the protected stream one byte short.
        val opaque = CborOut.encode(ByteArray(PARITY_SPAN_LENGTH - header.size - 6))
        assertEquals(PARITY_SPAN_LENGTH - 1, header.size + opaque.size)
        val offsets = encodeOffsets(listOf(header.size.toULong(), opaque.size.toULong()))
        for (access in listOf(Access.WHOLE, Access.FORWARD)) {
            for (accelerator in listOf(offsets, encodeLocator(1uL))) {
                assertEquals(emptyList(), parityFindings(read(access, opaque, accelerator, commit)))
            }
        }
    }
}
