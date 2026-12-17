// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.WireBytes

/** Storage level of a claimed segment: stored and canonical bytes (P7 section 4.4). */

private const val INDEX_FRAME = 15uL
private val FRAME_HEAD = WireBytes.of(byteArrayOf(0x8b.toByte(), 2))
private val NO_SIGNATURES = WireBytes.of(byteArrayOf(0x80.toByte()))

/**
 * Reports whether every stored form of the segment equals its canonical bytes. The canonical bytes
 * are those of steps 13 to 15 of P7 4.3 over the segment's own frames: each frame's storage and
 * payload by the storage choice of P7 4.2 with the reference encoder, the parity frames of P5, the
 * `offsets` item and the locator. The identity fields and the identifier of each frame are kept as
 * stored. The last `commit` frame keeps its stored `signatures` list and every other frame has an
 * empty one, as steps 10 to 12 of P7 4.3 write them. A frame whose payload is not verified has no
 * decoded payload to encode, so the level does not verify. The caller holds the reference encoder.
 */
fun storageVerified(data: WireBytes, segment: WireSegment): Boolean {
    val items = segment.items
    if (items.isEmpty() || items.any { it !is Item }) return false
    val header = items[0] as Item
    val opener = segment.opener.value
    if (header.kind != ItemKind.HEADER || opener !is DecodedHeader || opener.identifier == null) return false
    val frames = segment.frames.associateBy { it.position }
    val lastCommit = segment.frames.lastOrNull { (it.envelope as? Frame)?.frameType == COMMIT }?.position
    val index = segment.frames.lastOrNull { (it.envelope as? Frame)?.frameType == INDEX_FRAME }?.position ?: return false
    val parity = ParityWriter(opener.identifier.bytes)
    var next = 0
    for ((position, span) in items.withIndex()) {
        val item = span as Item
        val raw = data.slice(item.offset, item.end)
        val anchor = when (item.kind) {
            ItemKind.HEADER -> if (position == 0) opener.identifier.bytes else return false
            ItemKind.FRAME -> {
                val frame = frames[position] ?: return false
                val envelope = frame.envelope as? Frame ?: return false
                if (envelope.frameType == PARITY) continue
                if (!canonicalFrame(frame, envelope, raw, position == lastCommit)) return false
                envelope.identifier.bytes
            }
            ItemKind.OFFSETS, ItemKind.LOCATOR -> continue
            else -> return false
        }
        if (position != next) return false
        next++
        for (expected in parity.after(raw, anchor, position == index)) {
            val stored = items.getOrNull(next) as? Item ?: return false
            if (stored.kind != ItemKind.FRAME || !matchesItem(data, stored, WireBytes.of(expected))) return false
            next++
        }
    }
    if (items.size - next != 2) return false
    val offsets = items[next] as Item
    val locator = items[next + 1] as Item
    val lengths = items.subList(0, next).map { (it.end - it.offset).toULong() }
    val indexAt = items[index].offset
    return offsets.kind == ItemKind.OFFSETS && matchesItem(data, offsets, CborOut.encodeView(listOf(4, lengths))) &&
        locator.kind == ItemKind.LOCATOR && matchesItem(data, locator, WireBytes.of(encodeLocator((locator.offset - indexAt).toULong())))
}

private fun matchesItem(data: WireBytes, item: Item, expected: WireBytes): Boolean =
    item.end - item.offset == expected.size && data.slice(item.offset, item.end).compareTo(expected) == 0

/** Compare the original input to the canonical envelope, including when parity repaired a frame. */
private fun canonicalFrame(frame: WireFrame, envelope: Frame, raw: WireBytes, lastCommit: Boolean): Boolean {
    val decoded = frame.payload.decoded ?: return false
    if (frame.payload.state != PayloadState.VERIFIED || envelope.encodedSignaturesSize > raw.size) return false
    val storage = envelope.storage
    val compressed = when (storage) {
        null -> null
        is CompressedStorage -> {
            if (storage.codec != ZSTD_CODEC || frame.payload.storedMatches != true) return false
            envelope.storedPayload.view
        }
        is UnknownStorage, is ReferenceStorage -> return false
    }
    if (!matchesReferenceStorage(decoded.view, compressed)) return false
    val descriptor = if (storage is CompressedStorage) listOf(2, ZSTD_CODEC, storage.check.view) else listOf(1)
    val signatures = if (lastCommit) raw.slice(raw.size - envelope.encodedSignaturesSize, raw.size) else NO_SIGNATURES
    val canonical = WireBytes.join(
        listOf(FRAME_HEAD, envelope.identityFields.view, CborOut.encodeView(descriptor),
            CborOut.encodeView(compressed ?: decoded.view), CborOut.encodeView(envelope.identifier.view), signatures),
    )
    return raw.compareTo(canonical) == 0
}
