// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.WireBytes

/** Parity frame eligibility for resumption (P5 sections 6.4 to 6.6 and 7.2). */

val PARITY_PATTERN: ByteArray = byteArrayOf(0x8b.toByte(), 0x02, 0x10, 0xf4.toByte(), 0xf5.toByte())
const val PARITY_SPAN_LENGTH = 4194304
private const val DIGEST_SIZE = 32
private const val MIN_SHARD = 64
private const val MAX_SHARD = 4096
private const val STRIPE = 64
private const val PARITY_PER_STRIPE = 4
private const val SHARD_DIGEST_ENTRY = 17

/** The result of a recovery test: a resync candidate or refusal, a parity candidate or refusal. */
sealed interface RecoveryResult

/** Shard counts and length of a parity span (geometry 1). */
data class ParityLayout(val dataShards: Int, val parityShards: Int, val shardLength: Int) {
    val parityBytes: Int get() = parityShards * shardLength

    val payloadLength: Int
        get() =
            1 + shortestHeadSize(dataShards) + SHARD_DIGEST_ENTRY * dataShards +
                shortestHeadSize(parityShards) + SHARD_DIGEST_ENTRY * parityShards +
                shortestHeadSize(parityBytes) + parityBytes
}

private fun shortestHeadSize(count: Int): Int {
    if (count < 24) return 1
    for (width in intArrayOf(1, 2, 4)) {
        if (count.toLong() < 1L shl (8 * width)) return 1 + width
    }
    return 9
}

/** The layout of a span of `length` bytes, `1 <= length <= PARITY_SPAN_LENGTH`. */
fun parityLayout(length: Int): ParityLayout {
    val bits = 32 - Integer.numberOfLeadingZeros((length - 1) / 64)
    val shardLength = maxOf(MIN_SHARD, minOf(MAX_SHARD, 1 shl bits))
    val dataShards = (length + shardLength - 1) / shardLength
    val stripes = (dataShards + STRIPE - 1) / STRIPE
    return ParityLayout(dataShards, PARITY_PER_STRIPE * stripes, shardLength)
}

/** A parity frame that resumes the walk at `offset`: the covered span `[first, end)` and the anchor it names. */
data class ParityCandidate(
    val offset: Long,
    val first: ULong,
    val end: ULong,
    val anchor: ByteString,
    val frame: Frame,
) : RecoveryResult

data class ParityRefusal(val offset: Long, val length: Long, val count: ULong) : RecoveryResult

/** The content record of a parity frame: geometry, covered span, anchor and table digest. */
class ParityContent(val geometry: ULong, val first: ULong, val end: ULong, val anchor: ByteArray, val tableDigest: ByteArray) {
    /** The span length, or 0 when the span is negative. */
    val span: ULong get() = if (end >= first) end - first else 0uL
}

fun readParityContent(decoder: Decoder): ParityContent {
    decoder.record(5)
    val geometry = decoder.uint()
    val first = decoder.uint()
    val end = decoder.uint()
    val anchor = decoder.bytes(DIGEST_SIZE)
    val tableDigest = decoder.bytes(DIGEST_SIZE)
    return ParityContent(geometry, first, end, anchor, tableDigest)
}

/** The opener identifier a table digest is bound to, and the digest a parity frame claims. */
class TableClaim(val opener: ByteArray, val digest: ByteArray)

/** Checks the table payload at `[payloadAt, payloadEnd)` of `data` against its layout and claimed digest. */
fun validParityTable(data: WireBytes, payloadAt: Long, payloadEnd: Long, layout: ParityLayout, claim: TableClaim): Boolean {
    val decoder = Decoder(data, payloadAt)
    val firstList: Long
    val lastList: Long
    try {
        decoder.record(3)
        firstList = decoder.offset
        for (count in intArrayOf(layout.dataShards, layout.parityShards)) {
            decoder.record(count)
            repeat(count) { decoder.bytes(16) }
        }
        lastList = decoder.offset
        decoder.bytes(layout.parityBytes)
    } catch (_: WireError) {
        return false
    }
    if (decoder.offset != payloadEnd) return false
    val digest =
        blake3Derive("gts2 parity table") {
            it.update(byteArrayOf(0x83.toByte(), 0x58, 0x20), 0, 3)
            it.update(claim.opener, 0, claim.opener.size)
            data.forEachChunk(firstList, lastList, it::update)
        }
    return digest.contentEquals(claim.digest)
}

/** The earlier parity spans of the current segment, against which a candidate is tested. */
class PriorSpans(val starts: Set<ULong>, val shortSpan: Boolean)

/**
 * Tests a parity occurrence at its position in a damaged region. The caller supplies earlier parity
 * spans from the current segment and orders tests of both resumption kinds by byte offset.
 */
fun checkParityCandidate(data: WireBytes, offset: Long, opener: ByteArray, budget: PayloadBudget, prior: PriorSpans): RecoveryResult? {
    require(offset in 0..data.size) { "candidate offset is outside the input" }
    if (budget.totalRefused || !matchesAt(data, PARITY_PATTERN, offset)) return null
    // These five bytes fix the array, item kind, frame type and both flags.
    val decoder = Decoder(data, offset + PARITY_PATTERN.size)
    val content: ParityContent
    val layout: ParityLayout
    val length: ULong
    val digest: ByteArray
    val identityEnd: Long
    val payload: ByteArray
    val payloadEnd: Long
    val identifier: ByteArray
    try {
        content = readParityContent(decoder)
        val span = content.span
        if (content.geometry != 1uL || content.first % PARITY_SPAN_LENGTH.toULong() != 0uL || span < 1uL || span > PARITY_SPAN_LENGTH.toULong()) return null
        if (prior.shortSpan || content.first in prior.starts) return null
        layout = parityLayout(span.toInt())

        length = decoder.uint()
        digest = decoder.bytes(DIGEST_SIZE)
        identityEnd = decoder.offset
        decoder.record(1)
        decoder.uint(1uL, 1uL)
        payload = decoder.bytes(layout.payloadLength)
        if (length != payload.size.toULong()) return null
        payloadEnd = decoder.offset
        identifier = decoder.bytes(DIGEST_SIZE)
        decoder.record(0)
    } catch (_: WireError) {
        return null
    }

    val identity = data.copyOfRange(offset + 2, identityEnd)
    if (!frameIdentifier(content.anchor, identity).contentEquals(identifier)) return null
    if (!budget.allowsPlainCandidate(length)) return null
    val refused = budget.chargeDecoded(length)
    if (refused != null) return ParityRefusal(offset, decoder.offset - offset, refused)
    if (!payloadDigest(payload).contentEquals(digest)) return null
    if (!validParityTable(data, payloadEnd - payload.size, payloadEnd, layout, TableClaim(opener, content.tableDigest))) return null
    return ParityCandidate(offset, content.first, content.end, ByteString(content.anchor), decodeFrameAt(data, offset, 1uL))
}

/** Tracks one segment's prior parity spans and interleaves recovery tests. */
class ParityScanner(private val data: WireBytes, private val opener: ByteArray, private val budget: PayloadBudget) {
    private val starts = HashSet<ULong>()
    private var short = false

    /** Records the span of a parity frame already read at `offset`; `envelope` is its [Frame] or [FrameError]. */
    fun remember(offset: Long, envelope: Any, newer: Boolean) {
        val start = frameFieldOffsets(data, offset)[3]
        val content =
            try {
                readParityContent(Decoder(data, start))
            } catch (_: WireError) {
                return
            }
        if (newer && content.geometry != 0uL && content.geometry != 1uL && envelope is Frame) return
        starts.add(content.first)
        short = short || content.span in 1uL until PARITY_SPAN_LENGTH.toULong()
    }

    /** Tests the resync and parity occurrences in `[start, end)` in byte order and returns the first result. */
    fun scan(resync: ResyncScanner, start: Long, damaged: Long, end: Long): RecoveryResult? {
        if (budget.totalRefused) return null
        // Neither marker contains an interior 8b, so the matches cannot overlap.
        var position = start
        while (position < end) {
            val resyncMatch = data[position] == RESYNC_PATTERN[0] && position + RESYNC_PATTERN.size <= end && matchesAt(data, RESYNC_PATTERN, position)
            val parityMatch = !resyncMatch && data[position] == PARITY_PATTERN[0] && position + PARITY_PATTERN.size <= end && matchesAt(data, PARITY_PATTERN, position)
            if (!resyncMatch && !parityMatch) {
                position += 1
                continue
            }
            val result: RecoveryResult? =
                if (resyncMatch) {
                    resync.scan(position, position + 1)
                } else if (position >= damaged) {
                    checkParityCandidate(data, position, opener, budget, PriorSpans(starts, short))
                } else {
                    null
                }
            if (result != null) return result
            position += if (resyncMatch) RESYNC_PATTERN.size else PARITY_PATTERN.size
        }
        return null
    }
}
