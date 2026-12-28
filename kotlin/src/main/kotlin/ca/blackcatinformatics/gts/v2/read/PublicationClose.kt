// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.WireBytes

/** The close that a placed snapshot locator claims (P1 2.6a, P10 QD-2, QD-3 and QD-5). */

/** The position of a snapshot locator: after the header, the root and the commit of its segment. */
internal const val SNAPSHOT_POSITION = 3

private const val CLOSE_LIMIT = 418uL
private const val PAGE_LIMIT = 4096uL
private const val DIGEST_SIZE = 32

/**
 * Whether the claim of the snapshot locator at [SNAPSHOT_POSITION] of `items` stands: the distance leads to the
 * opener, and the header, the root and the commit are the dedicated close. A check that capacity prevents, which
 * `refused` states for the payload of the root, is no evidence of a false claim.
 */
internal fun publicationHolds(data: WireBytes, items: List<Span>, distance: ULong, refused: Boolean): Boolean {
    val opener = items[0]
    val extent = (items[SNAPSHOT_POSITION].offset - opener.offset).toULong()
    val header = opener.end - opener.offset == CARRIER_HEADER.size.toLong() &&
        data.slice(opener.offset, opener.end).compareTo(WireBytes.of(CARRIER_HEADER)) == 0
    val frames = items.subList(1, SNAPSHOT_POSITION).all { it is Item && it.kind == ItemKind.FRAME }
    if (distance != extent || extent > CLOSE_LIMIT || !header || !frames) return false
    val start = decodeHeader(data, opener.offset, DEFAULT_READER_REGISTRY).identifier?.bytes ?: return false
    val root = publicationRoot(data, items[1], start, refused) ?: return false
    val history = RangeAccumulator(start)
    history.append(root)
    val expected = history.root()
    val commit = encodeFrame(root, COMMIT, listOf(expected.count - 1uL, expected.digest), ByteArray(0)).first
    val stored = items[2]
    return data.slice(stored.offset, stored.end).compareTo(WireBytes.of(commit)) == 0
}

/** The identifier of the root of a close, or null when the item is not the linked native role 1 root. */
private fun publicationRoot(data: WireBytes, item: Span, predecessor: ByteArray, refused: Boolean): ByteArray? {
    val frame =
        try {
            decodeFrameAt(data, item.offset, DEFAULT_READER_REGISTRY)
        } catch (_: FrameError) {
            return null
        }
    val identifier = frame.identifier.bytes
    val plain = frame.frameType == SNAPSHOT_FRAME && frame.storage == null && frame.signatures.isEmpty() &&
        frame.content.view.size == 1L && frame.content.view.octet(0) == 0x80
    if (!plain || !frame.computedIdentifier(predecessor).contentEquals(identifier)) return null
    if (refused) return identifier
    val payload = frame.storedPayload.view
    if (!frame.checkDecodedPayload(payload.toByteArray())) return null
    return try {
        checkPublicationRoot(payload, item.offset.toULong())
        identifier
    } catch (_: WireError) {
        null
    }
}

/** The payload `[1, [1, option(binding), located]]`, whose locations are relative to `origin`, the root frame's first byte. */
private fun checkPublicationRoot(payload: WireBytes, origin: ULong) {
    val decoder = Decoder(payload, 0L)
    decoder.record(2)
    decoder.uint(minimum = 1uL, maximum = 1uL)
    decoder.record(3)
    decoder.uint(minimum = 1uL, maximum = 1uL)
    decoder.option {
        decoder.record(4)
        decoder.byteView(DIGEST_SIZE)
        decoder.uint(minimum = 1uL, maximum = 2uL)
        located(decoder, origin, encodedLimit = ULong.MAX_VALUE, decodedLimit = PAGE_LIMIT)
        decoder.option { located(decoder, origin, encodedLimit = ULong.MAX_VALUE, decodedLimit = ULong.MAX_VALUE) }
    }
    located(decoder, origin, encodedLimit = PAGE_LIMIT, decodedLimit = PAGE_LIMIT)
    if (decoder.offset != payload.size) decoder.fail(WireReason.WRONG_LENGTH, decoder.offset)
}

/** `[payload_digest, back, encoded_length, decoded_length]` with `0 < encoded_length <= back <= origin` (P10 QD-2). */
private fun located(decoder: Decoder, origin: ULong, encodedLimit: ULong, decodedLimit: ULong) {
    decoder.record(4)
    decoder.byteView(DIGEST_SIZE)
    val back = decoder.uint(maximum = origin)
    decoder.uint(minimum = 1uL, maximum = minOf(back, encodedLimit))
    decoder.uint(maximum = decodedLimit)
}
