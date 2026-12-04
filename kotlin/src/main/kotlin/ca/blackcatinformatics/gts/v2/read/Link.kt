// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.WireBytes

/** P1 frame link inputs and decisions after item framing (P1 sections 3.4 and 5.1 to 5.2). */

private const val DIGEST_SIZE = 32

enum class LinkState {
    LINKED,
    HEALED,
    BROKEN,
    ;

    val text: String get() = name.lowercase()
}

data class FrameLinkFields(
    val offset: Long,
    val nextOffset: Long,
    val transparent: Boolean,
    val identityFields: ByteString?,
    val storedIdentifier: ByteString?,
)

data class FrameLink(val state: LinkState, val computedIdentifier: ByteString?, val effectiveIdentifier: ByteString?)

// P1 section 3.4 compares a 32-byte value even when its encoding is malformed. The item walk has
// already checked the bounds and the chunk heads.
private fun storedDigest(data: WireBytes, offset: Long): ByteString? {
    if (data.octet(offset) ushr 5 != 2) return null
    val digest = java.io.ByteArrayOutputStream()
    for (chunk in byteStringChunks(data, offset)) {
        if (digest.size() + chunk.size > DIGEST_SIZE) return null
        chunk.forEachChunk(0, chunk.size, digest::write)
    }
    return if (digest.size() == DIGEST_SIZE) ByteString(digest.toByteArray()) else null
}

/**
 * Walks one item and retains the fields needed for a link check. A complete non-frame item returns
 * null and its end. The envelope test uses the deterministic array head and item kind. Other
 * malformed fields leave the item a frame. The caller settles framing and recovery before using an
 * item as a witness.
 */
fun inspectLinkItem(data: WireBytes, offset: Long = 0, known: ULong = READER_LAST_FRAME_TYPE): Pair<FrameLinkFields?, Long> {
    require(offset in 0..data.size) { "item offset is outside the input" }
    if (!(offset + 1 < data.size && data.octet(offset) == 0x8b && data.octet(offset + 1) == 0x02)) {
        return Pair(null, itemEnd(data, offset))
    }
    val starts =
        try {
            frameFieldOffsets(data, offset)
        } catch (error: ItemFramingError) {
            throw ItemFramingError(error.reason, offset, error.examinedEnd).also { it.initCause(error) }
        }
    return Pair(inspectFrameLink(data, offset, starts, known), starts.last())
}

private fun inspectFrameLink(data: WireBytes, offset: Long, starts: List<Long>, known: ULong): FrameLinkFields {
    // Elements one through six are exactly the identity field run.
    val identityStart = starts[0]
    val identityEnd = starts[6]
    val decoder = Decoder(data, identityStart, ::FrameError)
    val identity =
        try {
            decodeIdentity(decoder, null, known)
            ByteString(data.slice(identityStart, identityEnd))
        } catch (_: FrameError) {
            // With value checks deferred, this is a type, length or encoding error.
            null
        }
    return FrameLinkFields(offset, starts.last(), data.octet(starts[2]) == 0xF5, identity, storedDigest(data, starts[8]))
}

/**
 * Resolves a frame link against its predecessor and optional next item. Supply a witness only after
 * framing accepts the next item as a frame in the same segment. A recovery boundary or read limit
 * supplies no witness. The returned effective identifier advances the predecessor when present.
 */
fun checkFrameLink(frame: FrameLinkFields, predecessor: ByteArray, witness: FrameLinkFields? = null): FrameLink {
    val computed = frame.identityFields?.let { ByteString(frameIdentifier(predecessor, it.view)) }
    val stored = frame.storedIdentifier
    var state = LinkState.BROKEN
    if (computed != null && computed == stored) {
        state = LinkState.LINKED
    } else if (!frame.transparent && stored != null && computed != null && witness != null &&
        witness.offset == frame.nextOffset && witness.identityFields != null &&
        ByteString(frameIdentifier(computed.bytes, witness.identityFields.view)) == witness.storedIdentifier
    ) {
        state = LinkState.HEALED
    }
    var effective: ByteString? = null
    if (!frame.transparent) effective = if (state == LinkState.HEALED || stored == null) computed else stored
    return FrameLink(state, computed, effective)
}
