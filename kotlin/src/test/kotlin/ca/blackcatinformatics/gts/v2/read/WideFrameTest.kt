// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.WireBytes
import ca.blackcatinformatics.gts.v2.V2SegmentWriter
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertIs
import org.junit.jupiter.api.Tag

internal fun physicalFrame(
    previous: ByteArray, type: Int, content: List<Any>, payload: WireBytes, digest: ByteArray,
): Pair<WireBytes, ByteArray> {
    val fields = listOf(type, type !in 14..17, false, content, payload.size, digest)
    val identity = frameIdentifier(previous, WireBytes.join(fields.map { CborOut.encodeView(it) }))
    val frame = CborOut.encodeView(listOf(2) + fields + listOf(listOf(1), payload, identity, emptyList<Any>()))
    return frame to identity
}

/** Physical P4, P5 and P8 frames whose fields exceed one JVM byte array. */
class WideFrameTest {
    private fun hex(text: String): ByteArray = java.util.HexFormat.of().parseHex(text)

    @Test
    @Tag("heavy")
    fun foldAndCanonicalBlobRegionsKeepMediaTextAcrossTheArrayBoundary() {
        val piece = ByteArray(1 shl 18) { 'x'.code.toByte() }
        val media = Utf8Field(ByteKey(WireBytes.of(List(8192) { piece })))
        val body = byteArrayOf(97)
        val digest = unitDigest(body)
        val name = BlobName(1uL, ByteString(digest))
        val member = listOf(2, listOf(digest, listOf(2, media)), 1)
        val payload = CborOut.encodeView(listOf(listOf(member), body))
        val writer = V2SegmentWriter()
        val (pack, head) = physicalFrame(writer.head, 13, listOf(1, 1), payload, hex("c77e766a68d9d3c1614fede2edb5b6f373e089da3d11c9e8d84c7b9cc569e6bc"))
        val empty = byteArrayOf()
        val encodedName = listOf(1, digest)
        val short = listOf(encodedName, 1, listOf(2, "z"))
        val long = listOf(encodedName, 1, listOf(2, media))
        val (external, next) = physicalFrame(head, 12, short, WireBytes.of(empty), payloadDigest(empty))
        val (duplicate, _) = physicalFrame(next, 12, long, WireBytes.of(empty), payloadDigest(empty))
        val file = WireBytes.join(listOf(WireBytes.of(writer.toBytes()), pack, external, duplicate))
        val capacity = ContentCapacity(storedBytesPerFrame = payload.size.toULong(), decodedBytesPerFrame = payload.size.toULong())
        val result = assertIs<TypedRead.Completed>(readTyped(file, capacity, ReadInputs())).file
        assertEquals(List(3) { FoldedFrame }, result.segments.single().frames.map { it.result.fold })
        assertContentEquals(hex("6bbff64d18279342b3c11435b0f64e13e30b1930e418e670a55c5b3fc4ce2556"), result.contentDigest?.bytes)

        val declaration = BlobDeclaration(BlobLocation(0, 1), name, 1uL, BlobMedia(media.octets), BlobState.COMPLETE)
        val projected = blobSet(listOf(declaration.copy(state = BlobState.COMPLETE)))
        val encodedMedia = CborOut.encodeView(projected.entries.single().mediaTypes)
        assertEquals(0, encodedMedia.compareTo(CborOut.encodeView(listOf(media))))
        val copied = ExternalBlob(name, 1uL, BlobMedia(media.octets)).copy(length = 2uL)
        assertEquals(media.octets, copied.media.key)
        assertEquals(null, copied.copy(mediaType = null).mediaType)
        val canonical = canonicalBlobFrames(projected, mapOf(name to WireBytes.of(body))).single()
        assertEquals(0, payload.compareTo(canonical.payloadView))
    }

    @Test
    fun indexValidatesAWideFutureGraphDescriptorAfterACriticalStop() {
        val header = CborOut.encode(listOf(1, 2, 4, 1, listOf(1), listOf(1), listOf(1)))
        val opener = requireNotNull(decodeHeader(header).identifier).bytes
        val empty = byteArrayOf()
        val (unknown, head) = physicalFrame(opener, 30, emptyList(), WireBytes.of(empty), payloadDigest(empty))
        val history = RangeAccumulator(opener).apply { append(head) }
        val unit = ByteArray(1 shl 18)
        val wide = WireBytes.of(List(8192) { unit })
        val graph = listOf(listOf(3, wide), emptyList<Any>())
        val payload = CborOut.encodeView(listOf(listOf(listOf(30, 1)), listOf(graph), listOf(0, 0, 0, emptyList<Any>()), history.root().digest, listOf(1), emptyList<Any>()))
        val (index, _) = physicalFrame(head, 15, listOf(1, head), payload, hex("ad41d57476aeb6d7252ee9fcd03e65db8f3c5ef178b494df6d408146f4fa36a9"))
        val wire = WireBytes.join(listOf(WireBytes.of(header), unknown, index))
        val capacity = ContentCapacity(storedBytesPerFrame = payload.size.toULong(), decodedBytesPerFrame = payload.size.toULong())
        val (stop, checked) = assertIs<TypedRead.Completed>(readTyped(wire, capacity, ReadInputs())).file.segments.single().frames
        assertEquals(2147483706L, payload.size)
        assertEquals(index.size, checked.result.length)
        assertEquals(VerifiedPayload, checked.result.payload)
        assertEquals(listOf(1), stop.findings.filter { it.code == FINDING_CODES.getValue("unsupported_critical") }.map { it.position })
        val claims = checked.findings.filter { it.code == FINDING_CODES.getValue("index_claim_failed") }
        assertEquals(listOf(2 to REASON_CODES.getValue("index_directory")), claims.map { it.position to it.reason })
    }

    @Test
    fun keysAuthenticatesAWideContextBeforeReportingItsLength() {
        val header = CborOut.encode(listOf(1, 2, 2, 1, listOf(1), listOf(1), listOf(1)))
        val opener = requireNotNull(decodeHeader(header).identifier).bytes
        val unit = ByteArray(1 shl 18)
        val context = WireBytes.of(List(8192) { unit })
        val payload = CborOut.encodeView(listOf(listOf(listOf(ByteArray(32), 1, context)), emptyList<Any>()))
        val (keys, _) = physicalFrame(opener, 17, listOf(1, 0), payload, hex("57aba6ac631c37d011cb3bccc27d64ddd1ec331df0e68c9150537e836ea8f324"))
        val wire = WireBytes.join(listOf(WireBytes.of(header), keys))
        val capacity = ContentCapacity(storedBytesPerFrame = payload.size.toULong(), decodedBytesPerFrame = payload.size.toULong())
        val frame = assertIs<TypedRead.Completed>(readTyped(wire, capacity, ReadInputs())).file.segments.single().frames.single()
        assertEquals(2147483692L, payload.size)
        assertEquals(keys.size, frame.result.length)
        assertEquals(VerifiedPayload, frame.result.payload)
        val errors = frame.findings.filter { it.code == FINDING_CODES.getValue("malformed_value") }
        assertEquals(listOf(1 to REASON_CODES.getValue("wrong_length")), errors.map { it.position to it.reason })
    }
}
