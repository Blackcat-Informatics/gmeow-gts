// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2

import com.github.luben.zstd.Zstd
import com.github.luben.zstd.ZstdException

internal enum class PayloadState { VERIFIED, DAMAGED, UNCHECKED }

internal data class PayloadObservation(
    val state: PayloadState,
    val reason: String? = null,
    val count: ULong? = null,
    val decoded: CborField? = null,
    /** The typed failure of a CBOR payload that stands before a nesting refusal; the payload stays `verified` (P1 section 6.3a). */
    val finding: TypedFailure? = null,
)

/** What a payload check needs besides the bytes: whether to retain them, the depth limit and the type of the frame. */
private class PayloadCheck(val retainDecoded: Boolean, val depthLimit: Int?, val frameType: ULong?)

internal val frameCapacity = 1uL shl 26

/** The frame types whose decoded payload is a CBOR root (P1 section 6.3a); chunk, blob and external payloads are not. */
internal val cborPayloadTypes: Set<ULong> = setOf(1uL, 2uL, 3uL, 4uL, 5uL, 6uL, 7uL, 10uL, 11uL, 13uL, 15uL)

/**
 * Charges frames to the read capacity and checks their payloads. With a [depthLimit] the decoded payload of a frame of a
 * CBOR payload type is measured as a root once its digest is verified; an item deeper than the limit leaves the payload
 * `unchecked` with the reason `nesting_depth` and the count [NESTING_REFUSED_DEPTH].
 */
internal class PayloadBudget(private val readCapacity: ULong = 1uL shl 36, private val depthLimit: Int? = null) {
    private var total = 0uL
    private var exhausted = false

    fun check(payload: FramePayload, retainDecoded: Boolean = false, frameType: ULong? = null): PayloadObservation {
        val length = payload.length ?: return damaged()
        val digest = payload.digest ?: return damaged()
        val storage = payload.storage ?: return damaged()
        if (!payload.deterministicBytes) return damaged()
        val stored = payload.stored
        val start = stored.head().end
        val size = stored.end - start
        admit(payload, length, size)?.let { return it }
        val limit = depthLimit?.takeIf { frameType != null && frameType in cborPayloadTypes }
        val check = PayloadCheck(retainDecoded, limit, frameType)
        return when {
            storage.tag == 1uL -> {
                if (size.toULong() != length) damaged("decoded_length")
                else checkDigest(digest, CborField(stored.data, start, stored.end), check)
            }
            storage.codec?.uint() == 1uL -> checkZstd(digest, stored, start, length.toInt(), check)
            else -> PayloadObservation(PayloadState.UNCHECKED, "unknown_codec")
        }
    }

    private fun admit(payload: FramePayload, length: ULong, storedSize: Int): PayloadObservation? {
        if (!exhausted) {
            val oversized = listOf(storedSize, payload.contentSize, payload.signaturesSize).firstOrNull { it.toULong() > frameCapacity }
            if (oversized != null) return PayloadObservation(PayloadState.UNCHECKED, "stored_size", oversized.toULong())
            if (length > frameCapacity) return PayloadObservation(PayloadState.UNCHECKED, "decoded_size", length)
        }
        val overflow = ULong.MAX_VALUE - total < length
        val next = if (overflow) ULong.MAX_VALUE else total + length
        if (exhausted || overflow || next > readCapacity) {
            exhausted = true
            return PayloadObservation(PayloadState.UNCHECKED, "total_decoded", next)
        }
        total = next
        return null
    }
}

private fun damaged(reason: String? = null) = PayloadObservation(PayloadState.DAMAGED, reason)

/**
 * With a depth limit, a typed failure of the grammar of a binding payload at an offset before the first item deeper than
 * the limit stands: the payload stays `verified` and the frame is judged malformed, with no depth refusal (P1 section
 * 6.3a). Any other too-deep payload is `unchecked` with the reason `nesting_depth`.
 */
private fun checkDigest(digest: CborField, decoded: CborField, check: PayloadCheck): PayloadObservation {
    if (!digest.matchesBytes(payloadDigest(decoded.data, decoded.start, decoded.end))) return damaged("payload_digest")
    val retained = decoded.takeIf { check.retainDecoded }
    val refusal = check.depthLimit?.let { depthRefusal(decoded.data, decoded.start, decoded.end, it) }
    // The typed walk reads no byte at or after the refused item, or the payload end when nothing is refused. A typed
    // failure decided before the refused item stands in place of the refusal.
    val failure =
        check.frameType?.let { firstTypedFailure(it, decoded.data, decoded.start, refusal ?: decoded.end, complete = refusal == null) }
    if (refusal != null && failure == null) {
        return PayloadObservation(PayloadState.UNCHECKED, "nesting_depth", NESTING_REFUSED_DEPTH.toULong())
    }
    return PayloadObservation(PayloadState.VERIFIED, decoded = retained, finding = failure)
}

private fun checkZstd(digest: CborField, stored: CborField, start: Int, length: Int, check: PayloadCheck): PayloadObservation {
    val header = zstdHeader(length)
    if (length == 0 || stored.end - start < header.size || header.indices.any { stored.data[start + it] != header[it] }) {
        return damaged("codec_constraint")
    }
    if (!singleZstdFrame(stored, start + header.size)) return damaged("decode_failed")
    val decoded = ByteArray(length)
    val written =
        try {
            Zstd.decompressByteArray(decoded, 0, length, stored.data, start, stored.end - start)
        } catch (_: ZstdException) {
            return damaged("decode_failed")
        }
    if (Zstd.isError(written) || written != length.toLong()) return damaged("decode_failed")
    return checkDigest(digest, CborField(decoded, 0, length), check)
}

private fun zstdHeader(length: Int): ByteArray {
    val width =
        when {
            length < 256 -> 1
            length <= 65791 -> 2
            else -> 4
        }
    val descriptor = (0x20 + 0x40 * Integer.numberOfTrailingZeros(width)).toByte()
    val encodedLength = if (width == 2) length - 256 else length
    return ByteArray(5 + width) { index ->
        when (index) {
            0 -> 0x28
            1 -> 0xb5.toByte()
            2 -> 0x2f
            3 -> 0xfd.toByte()
            4 -> descriptor
            else -> (encodedLength ushr (8 * (index - 5))).toByte()
        }
    }
}

// After checking the header, delimit a single block stream before using the decoder.
private fun singleZstdFrame(stored: CborField, firstBlock: Int): Boolean {
    val data = stored.data
    var offset = firstBlock
    while (stored.end - offset >= 3) {
        val header = data.octet(offset) or (data.octet(offset + 1) shl 8) or (data.octet(offset + 2) shl 16)
        val kind = (header ushr 1) and 3
        if (kind == 3) return false
        val size = if (kind == 1) 1 else header ushr 3
        offset += 3
        if (size > stored.end - offset) return false
        offset += size
        if ((header and 1) != 0) return offset == stored.end
    }
    return false
}
