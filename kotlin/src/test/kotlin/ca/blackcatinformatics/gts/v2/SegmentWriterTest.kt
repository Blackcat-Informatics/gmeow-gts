// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.WireBytes
import ca.blackcatinformatics.gts.v2.read.decodeFrame
import ca.blackcatinformatics.gts.v2.read.recognizeLocator
import ca.blackcatinformatics.gts.encode
import ca.blackcatinformatics.gts.uint
import kotlin.io.path.Path
import kotlin.io.path.readBytes
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs

class SegmentWriterTest {
    @Test
    fun structuralIndexReproducesTheOrdinaryPrefixClaims() {
        assertFailsWith<IllegalStateException> { V2SegmentWriter(canonical = true).structuralIndex() }
        for (name in listOf("P5/structural-index-claims-hold", "P7/idx-structural-index.structural")) {
            val data = Path("../vectors/v2/$name.bin").readBytes()
            val wire = assertIs<WireInspection.VersionTwo>(inspectWire(data, registryVersion = 3uL))
            val writer = V2SegmentWriter()
            val commits = CommitChecks(ByteString(writer.head))
            var indexes = 0
            for (event in wire.events) {
                val item = assertIs<WireEvent.Item>(event, name)
                assertEquals(null, item.problem, name)
                assertEquals(null, item.closingClaimFailure, name)
                if (item.kind != ItemKind.FRAME) continue
                assertEquals(null, commits.observe(item), name)
                val frame = readFrame(CborField(data, item.offset, item.end), 3uL, 3uL)
                when (frame.type) {
                    14uL -> writer.commit()
                    21uL -> {
                        assertEquals(item.offset.toLong(), recognizeLocator(WireBytes.of(data), 3uL))
                        assertEquals(null, recognizeLocator(WireBytes.of(data), 2uL))
                        writer.structuralIndex()
                        assertContentEquals(data.copyOf(item.end), writer.toBytes(), name)
                        indexes++
                    }
                    else -> {
                        val stored = frame.payload.stored
                        writer.append(checkNotNull(frame.type).toInt(), frame.content.encoded(), data.copyOfRange(stored.bytes(), stored.end))
                    }
                }
            }
            assertEquals(1, indexes, name)
            assertEquals(0, commits.tailFrames, name)
        }
    }

    @Test
    fun refusesUnsupportedFrameSemanticsAndFutureReaderVersions() {
        val data = Path("../vectors/v2/P5/structural-index-claims-hold.bin").readBytes()
        val index = checkNotNull(recognizeLocator(WireBytes.of(data), 3uL)).toInt()
        assertEquals(21uL, decodeFrame(data, index, 3uL).frameType)
        assertFailsWith<IllegalArgumentException> { decodeFrame(data, index, 4uL) }
        for (kind in listOf(19, 20, 22, 23, 24)) {
            val input = data.copyOf(index + 2) + encode(uint(kind)) + data.copyOfRange(index + 3, data.size)
            assertFailsWith<UnsupportedOperationException> { decodeFrame(input, index, 3uL) }
        }
    }

    @Test
    fun replaysPublishedPlainFramesAndCommitsIntoRegistryThreeSegments() {
        val fixtures =
            listOf(
                "P5/commit-valid",
                "P5/range-transparent.no-parity",
                "P5/range-transparent.with-parity",
                "P3/state-prefix-fold",
            )
        for (name in fixtures) {
            val data = Path("../vectors/v2/$name.bin").readBytes()
            val wire = assertIs<WireInspection.VersionTwo>(inspectWire(data), name)
            var writer: V2SegmentWriter? = null
            val segments = mutableListOf<ByteArray>()
            for (event in wire.events) {
                val item = assertIs<WireEvent.Item>(event, name)
                val field = CborField(data, item.offset, item.end)
                if (item.kind == ItemKind.HEADER) {
                    writer?.let { segments.add(it.toBytes()) }
                    writer = writerFor(field)
                } else {
                    val segment = checkNotNull(writer)
                    assertEquals(ItemKind.FRAME, item.kind, name)
                    assertEquals(PayloadState.VERIFIED, item.payload?.state, name)
                    val frame = readFrame(field, 1uL)
                    val before = segment.head
                    val id =
                        if (frame.type == 14uL) {
                            segment.commit()
                        } else {
                            val stored = frame.payload.stored
                            segment.append(
                                checkNotNull(frame.type).toInt(),
                                frame.content.encoded(),
                                data.copyOfRange(stored.bytes(), stored.end),
                            )
                        }
                    assertEquals(32, id.size, "$name byte ${item.offset}")
                    if (frame.transparent) assertContentEquals(before, segment.head, name)
                }
            }
            segments.add(checkNotNull(writer).toBytes())
            segments.forEach { assertRegistryThree(it, name) }
            val rewritten = segments.reduce { acc, bytes -> acc + bytes }
            assertEquals(layout(data, 1uL, name), layout(rewritten, 3uL, name), name)
        }
    }

    @Test
    fun encodesFullWidthLineageAndPreservesTheSignedCborGuard() {
        val writer = V2SegmentWriter(6, true, V2Lineage(ByteString(ByteArray(32)), ULong.MAX_VALUE))
        val data = writer.toBytes()
        val item = assertIs<WireInspection.VersionTwo>(inspectWire(data)).events.single()
        assertIs<WireEvent.Item>(item)
        assertEquals(null, item.problem)
        val lineage = CborField(data, 0, data.size).fields(7)
        repeat(6) { lineage.next() }
        lineage.next().option {
            val record = it.fields(2)
            record.next().bytes(32)
            assertEquals(ULong.MAX_VALUE, record.next().uint())
        }
        assertFailsWith<IllegalArgumentException> { encode(uint(-1)) }
    }

    @Test
    fun leavesThePrefixIntactAfterRejectedAppendsAndReturnedValueMutations() {
        val writer = V2SegmentWriter()
        val before = writer.toBytes()
        val head = writer.head
        val empty = ByteArray(0)
        assertFailsWith<IllegalArgumentException> { writer.append(14, "80".hexToByteArray(), empty) }
        assertFailsWith<IllegalArgumentException> { writer.append(2, "8102".hexToByteArray(), empty) }
        assertFailsWith<IllegalArgumentException> { writer.append(2, "8202ff".hexToByteArray(), empty) }
        assertFailsWith<IllegalArgumentException> { writer.append(2, "82020100".hexToByteArray(), empty) }
        assertFailsWith<IllegalArgumentException> { writer.append(9, ("825820" + "00".repeat(32) + "820261ff").hexToByteArray(), empty) }
        assertFailsWith<IllegalArgumentException> { writer.append(8, "815820".hexToByteArray() + ByteArray(32), empty) }
        writer.head.fill(0)
        writer.toBytes().fill(0)
        assertContentEquals(before, writer.toBytes())
        assertContentEquals(head, writer.head)
        val id = writer.commit()
        val expected = V2SegmentWriter()
        assertContentEquals(expected.commit(), id)
        id.fill(0)
        assertContentEquals(expected.head, writer.head)
        assertContentEquals(expected.toBytes(), writer.toBytes())
    }

    /** The item kinds and byte lengths of [data] read under [registryVersion], in file order. */
    private fun layout(data: ByteArray, registryVersion: ULong, name: String): List<Pair<ItemKind, Int>> {
        val wire = assertIs<WireInspection.VersionTwo>(inspectWire(data, registryVersion = registryVersion), name)
        return wire.events.map { event ->
            val item = assertIs<WireEvent.Item>(event, name)
            item.kind to (item.end - item.offset)
        }.toList()
    }

    /** The registry 1 fixtures are reader input; a writer opens every segment at registry 3 (P2-15). */
    private fun assertRegistryThree(data: ByteArray, name: String) {
        val wire = assertIs<WireInspection.VersionTwo>(inspectWire(data, registryVersion = 3uL), name)
        val first = assertIs<WireEvent.Item>(wire.events.first(), name)
        assertEquals(3uL, first.opener?.registry, name)
    }

    private fun writerFor(header: CborField): V2SegmentWriter {
        val fields = header.fields(7)
        repeat(4) { fields.next() }
        var profile: Int? = null
        fields.next().option { profile = it.uint().toInt() }
        var canonical = false
        fields.next().option { canonical = it.uint() == 1uL }
        var lineage: V2Lineage? = null
        fields.next().option {
            val pair = it.fields(2)
            val digest = pair.next()
            val previousHead = ByteString(digest.data.copyOfRange(digest.bytes(32), digest.end))
            lineage = V2Lineage(previousHead, pair.next().uint())
        }
        return V2SegmentWriter(profile, canonical, lineage)
    }

    private fun CborField.encoded(): ByteArray = data.copyOfRange(start, end)
}
