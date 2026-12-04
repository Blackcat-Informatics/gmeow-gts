// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import java.io.ByteArrayOutputStream

/** Storage level of a claimed segment: stored and canonical bytes (P7 section 4.4). */

private const val INDEX_FRAME = 15uL
private val FRAME_HEAD = byteArrayOf(0x8b.toByte(), 0x02)
private val PLAIN_STORAGE = byteArrayOf(0x81.toByte(), 0x01)
private val NO_SIGNATURES = byteArrayOf(0x80.toByte())

/**
 * Reports whether every stored form of the segment equals its canonical bytes. The canonical bytes
 * are those of steps 13 to 15 of P7 4.3 over the segment's own frames: each frame's storage and
 * payload by the storage choice of P7 4.2 with the reference encoder, the parity frames of P5, the
 * `offsets` item and the locator. The identity fields and the identifier of each frame are kept as
 * stored. The last `commit` frame keeps its stored `signatures` list and every other frame has an
 * empty one, as steps 10 to 12 of P7 4.3 write them. A frame whose payload is not verified has no
 * decoded payload to encode, so the level does not verify. The caller holds the reference encoder.
 */
fun storageVerified(data: ByteArray, segment: WireSegment): Boolean {
    val items = segment.items
    if (items.isEmpty() || items.any { it !is Item }) return false
    val header = items[0] as Item
    val opener = segment.opener.value
    if (header.kind != ItemKind.HEADER || opener !is DecodedHeader || opener.identifier == null) return false
    val frames = HashMap<Int, WireFrame>()
    for (frame in segment.frames) frames[frame.position] = frame
    val lastCommit =
        frames.filter { (_, frame) -> (frame.envelope as? Frame)?.frameType == COMMIT }.keys.maxOrNull()
    val compressor = referenceCompressor()
    val rebuilt = arrayListOf(data.copyOfRange(header.offset, header.end))
    var closingIndex: Int? = null
    for (position in 1 until items.size) {
        val item = items[position] as Item
        if (item.kind == ItemKind.OFFSETS || item.kind == ItemKind.LOCATOR) continue
        val frame = frames[position]
        if (item.kind != ItemKind.FRAME || frame == null) return false
        val envelope = frame.envelope as? Frame ?: return false
        if (envelope.frameType == PARITY) continue
        val decoded = frame.payload.decoded
        if (frame.payload.state != PayloadState.VERIFIED || decoded == null) return false
        if (envelope.frameType == INDEX_FRAME) closingIndex = rebuilt.size
        val signatures =
            if (position == lastCommit) data.copyOfRange(item.end - envelope.encodedSignaturesSize, item.end) else NO_SIGNATURES
        rebuilt.add(canonicalFrame(envelope, decoded.bytes, signatures, compressor))
    }
    if (closingIndex == null) return false
    val placed = placeParity(rebuilt, requireNotNull(opener.identifier).bytes, closingIndex)
    val index = placed.indexPosition ?: return false
    val offsets = encodeOffsets(placed.items.map { it.size.toULong() })
    val locator = encodeLocator((placed.items.drop(index).sumOf { it.size.toLong() } + offsets.size).toULong())
    val canonical = ByteArrayOutputStream()
    for (item in placed.items) canonical.write(item)
    canonical.write(offsets)
    canonical.write(locator)
    val last = items.last()
    return last is Item && data.copyOfRange(header.offset, last.end).contentEquals(canonical.toByteArray())
}

/** Encodes one frame with the storage choice of P7 4.2 for its decoded payload. */
private fun canonicalFrame(envelope: Frame, decoded: ByteArray, signatures: ByteArray, compressor: ZstdCompressor): ByteArray {
    val compressed = compressedPayload(decoded, compressor)
    val storage =
        if (compressed == null) PLAIN_STORAGE else CborOut.encode(listOf(2, ZSTD_CODEC, storedCheck(ZSTD_CODEC, compressed)))
    val out = ByteArrayOutputStream()
    out.write(FRAME_HEAD)
    out.write(envelope.identityFields.bytes)
    out.write(storage)
    out.write(CborOut.encode(compressed ?: decoded))
    out.write(CborOut.encode(envelope.identifier.bytes))
    out.write(signatures)
    return out.toByteArray()
}
