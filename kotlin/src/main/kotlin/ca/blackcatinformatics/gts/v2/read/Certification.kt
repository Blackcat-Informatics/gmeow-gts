// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.WireBytes

/**
 * The generic R11 checks of an exact-byte `certification` frame (P11 1.1). A generic read judges the carrier and the
 * shape of the evidence only: it parses no CMS or DER, verifies no signature and hashes no prefix.
 */

private const val PAYLOAD_LIMIT = 1L shl 20
private const val MAX_CRLS = 16uL
private const val DOMAIN = "gts2 certification"
private const val REVISION = 1uL
private const val ARCHIVE_BYTES = 32
private const val DIGEST_BYTES = 64
private const val MAX_PURPOSE_BYTES = 255
private const val ARCHIVAL = 2uL
private const val COMMIT_COUNT = 1uL

/** The minimal registry 3 header `[1, 2, 3, 1, [1], [1], [1]]` of a certification carrier and a publication close (P11 1.1, P10 QD-3). */
internal val CARRIER_HEADER = byteArrayOf(0x87.toByte(), 1, 2, 3, 1, 0x81.toByte(), 1, 0x81.toByte(), 1, 0x81.toByte(), 1)

/**
 * Checks the placement of a certification relative to its opener (P11 1.1 step 1): the minimal header, read from a header
 * item at a nonzero boundary, and the certification as the item that follows it. Returns the offset of the header.
 * Throws [ContentError] with `forbidden_combination`.
 */
internal fun certificationHeaderOffset(data: WireBytes, segment: WireSegment, position: Int): Long {
    val opener = segment.items[0]
    val minimal =
        segment.opener.kind == OpenerKind.HEADER && opener.offset > 0 && opener.end - opener.offset == CARRIER_HEADER.size.toLong() &&
            CARRIER_HEADER.indices.all { data.octet(opener.offset + it) == CARRIER_HEADER[it].toInt() and 0xFF }
    if (!minimal || position != 1) throw ContentError(WireReason.FORBIDDEN_COMBINATION, 0)
    return opener.offset
}

/**
 * Checks the item that follows a certification (P11 1.1 step 4): a plain unsigned commit with an empty payload and the
 * count one that ends the segment. Throws [ContentError] with `forbidden_combination`.
 */
internal fun checkCertificationClosing(segment: WireSegment, position: Int) {
    val commit = segment.frames.firstOrNull { it.position == position + 1 }
    val envelope = commit?.envelope
    val closes =
        commit != null && envelope is Frame && segment.items.size == position + 2 && commit.frameType == COMMIT && envelope.storage == null &&
            envelope.signatures.isEmpty() && envelope.decodedLength == 0uL && !commit.transparent &&
            Decoder(envelope.content.bytes, 0).run {
                record(2)
                uint() == COMMIT_COUNT
            }
    if (!closes) throw ContentError(WireReason.FORBIDDEN_COMBINATION, 0)
}

private fun rows(decoder: Decoder, policy: ULong) {
    val countAt = decoder.offset
    if (decoder.array() != policy) decoder.fail(WireReason.INCONSISTENT_COUNTS, countAt)
    var previous = 0uL
    var complete = true
    repeat(policy.toInt()) {
        decoder.record(2)
        val tagAt = decoder.offset
        val tag = decoder.uint(minimum = 1uL, maximum = ARCHIVAL, reason = WireReason.UNREGISTERED_VALUE)
        if (tag <= previous) decoder.fail(WireReason.UNORDERED_OR_REPEATED, tagAt)
        decoder.bytes(DIGEST_BYTES)
        complete = complete && tag == previous + 1uL
        previous = tag
    }
    if (!complete) decoder.fail(WireReason.FORBIDDEN_COMBINATION, countAt)
}

private fun statement(statement: WireBytes, headerOffset: Long): ULong {
    val decoder = Decoder(statement, 0, ::ContentError)
    decoder.record(10)
    val domainAt = decoder.offset
    if (decoder.textValue() != DOMAIN) decoder.fail(WireReason.FORBIDDEN_COMBINATION, domainAt)
    decoder.uint(minimum = REVISION, maximum = REVISION)
    val policy = decoder.uint(minimum = 1uL, maximum = ARCHIVAL, reason = WireReason.UNREGISTERED_VALUE)
    decoder.bytes(ARCHIVE_BYTES)
    val purposeAt = decoder.offset
    if (decoder.textView().size !in 1..MAX_PURPOSE_BYTES) decoder.fail(WireReason.OUT_OF_RANGE, purposeAt)
    val sequence = decoder.uint(minimum = 1uL)
    val previousAt = decoder.offset
    val previous =
        decoder.option {
            decoder.record(4)
            val offset = decoder.uint()
            val lengthAt = decoder.offset
            val length = decoder.uint(minimum = 1uL)
            if (length > headerOffset.toULong() || offset > headerOffset.toULong() - length) decoder.fail(WireReason.OUT_OF_RANGE, lengthAt)
            repeat(2) { decoder.bytes(DIGEST_BYTES) }
        }
    if ((previous != null) != (sequence > 1uL)) decoder.fail(WireReason.FORBIDDEN_COMBINATION, previousAt)
    val lengthAt = decoder.offset
    if (decoder.uint() != headerOffset.toULong()) decoder.fail(WireReason.INCONSISTENT_COUNTS, lengthAt)
    rows(decoder, policy)
    rows(decoder, policy)
    if (decoder.offset != statement.size) decoder.fail(WireReason.WRONG_LENGTH, decoder.offset)
    if (policy == 1uL && sequence != 1uL) throw ContentError(WireReason.FORBIDDEN_COMBINATION, 0)
    return policy
}

/**
 * Checks the decoded payload of a `certification` frame whose carrier header stands at [headerOffset] (P11 1.1 steps 2 and 3),
 * in wire order. Throws [ContentError] with the first violation.
 */
internal fun checkCertificationPayload(payload: WireBytes, headerOffset: Long) {
    if (payload.size > PAYLOAD_LIMIT) throw ContentError(WireReason.OUT_OF_RANGE, 0)
    val decoder = Decoder(payload, 0, ::ContentError)
    decoder.record(4)
    val policy = statement(decoder.byteView(), headerOffset)
    val signaturesAt = decoder.offset
    if (decoder.array() != policy) decoder.fail(WireReason.INCONSISTENT_COUNTS, signaturesAt)
    repeat(policy.toInt()) { decoder.byteView() }
    val stampAt = decoder.offset
    val stamp = decoder.option { decoder.byteView() }
    if ((stamp != null) != (policy == ARCHIVAL)) decoder.fail(WireReason.FORBIDDEN_COMBINATION, stampAt)
    val crlsAt = decoder.offset
    val crls = decoder.array()
    if (crls > MAX_CRLS) decoder.fail(WireReason.OUT_OF_RANGE, crlsAt)
    if (policy == 1uL && crls != 0uL) decoder.fail(WireReason.INCONSISTENT_COUNTS, crlsAt)
    repeat(crls.toInt()) { decoder.byteView() }
    if (decoder.offset != payload.size) decoder.fail(WireReason.WRONG_LENGTH, decoder.offset)
}
