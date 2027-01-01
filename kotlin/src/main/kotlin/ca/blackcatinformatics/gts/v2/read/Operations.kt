// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.WireBytes
import java.math.BigInteger

/**
 * The inert P12 frame grammar that a generic read judges at R11 (P12-4, P12-9): the content record and decoded payload
 * of a `state_page` and of an `executable`. No check unlocks a slot, resolves a pin or runs a guest.
 */

private const val OPERATION_LIMIT = 1uL shl 20
private const val MEMBER_LIMIT = 1024uL
private const val LABEL_BYTES = 255
private const val ASSET_BYTES = 4096
private const val LAST_PAGE_REVISION = 2uL
private const val LAST_EXECUTABLE_REVISION = 1uL
private const val MAX_COORDINATE = 4096uL
private const val MIN_SLOT = 9uL
private const val MAX_SLOT = 65872uL
private const val MAX_PARAMETER_WIDTH = 65536uL
private const val OBJECT_WIDTH = 32uL

private val PARAMETER_TYPES = setOf("int", "uint", "bytes", "object")
private val INTEGER_WIDTHS = setOf(1uL, 2uL, 4uL, 8uL)

/** A definition pin. Its algorithm is a registry value (P1 2.7), judged before the digest and what follows it. */
private fun pin(decoder: Decoder, newer: Boolean) {
    decoder.record(2)
    decoder.record(2)
    contentCode(decoder, 1uL, newer)
    decoder.bytes(DIGEST_WIDTH)
    decoder.uint()
}

private fun label(decoder: Decoder, limit: Int = LABEL_BYTES): ByteArray {
    val start = decoder.offset
    val text = decoder.textView().bytes
    if (text.isEmpty() || text.size > limit) decoder.fail(WireReason.OUT_OF_RANGE, start)
    return text
}

private fun asset(decoder: Decoder, newer: Boolean) {
    decoder.record(2)
    label(decoder, ASSET_BYTES)
    pin(decoder, newer)
}

private fun members(decoder: Decoder): ULong {
    val start = decoder.offset
    val count = decoder.array()
    if (count > MEMBER_LIMIT) decoder.fail(WireReason.OUT_OF_RANGE, start)
    return count
}

/** A set of labels in strictly increasing encoded order. */
private fun labels(decoder: Decoder) {
    var previous: ByteArray? = null
    repeat(members(decoder).toInt()) {
        val start = decoder.offset
        label(decoder)
        val encoded = decoder.data.copyOfRange(start, decoder.offset)
        if (previous != null && java.util.Arrays.compareUnsigned(previous, encoded) >= 0) decoder.fail(WireReason.UNORDERED_OR_REPEATED, start)
        previous = encoded
    }
}

private fun parameters(decoder: Decoder) {
    val names = HashSet<List<Byte>>()
    repeat(members(decoder).toInt()) {
        decoder.record(4)
        val nameAt = decoder.offset
        if (!names.add(label(decoder).toList())) decoder.fail(WireReason.UNORDERED_OR_REPEATED, nameAt)
        val typeAt = decoder.offset
        val type = label(decoder).decodeToString()
        if (type !in PARAMETER_TYPES) decoder.fail(WireReason.FORBIDDEN_COMBINATION, typeAt)
        label(decoder)
        val widthAt = decoder.offset
        val width = decoder.uint(minimum = 1uL, maximum = MAX_PARAMETER_WIDTH)
        if ((type == "object" && width != OBJECT_WIDTH) || ((type == "int" || type == "uint") && width !in INTEGER_WIDTHS)) {
            decoder.fail(WireReason.OUT_OF_RANGE, widthAt)
        }
    }
}

/** A list of field grants `[field, first, count]` in increasing order with disjoint ranges. */
private fun grants(decoder: Decoder) {
    var endKey = BigInteger.ZERO
    var endIndex = BigInteger.ZERO
    repeat(members(decoder).toInt()) {
        decoder.record(3)
        val start = decoder.offset
        val key = decoder.uint(minimum = 1uL).toBig()
        val index = decoder.uint().toBig()
        if (key < endKey || (key == endKey && index < endIndex)) decoder.fail(WireReason.UNORDERED_OR_REPEATED, start)
        endKey = key
        endIndex = index.add(decoder.uint(minimum = 1uL).toBig())
    }
}

private fun descriptor(payload: WireBytes, newer: Boolean, length: ULong) {
    if (length > OPERATION_LIMIT) throw ContentError(WireReason.OUT_OF_RANGE, 0)
    val decoder = Decoder(payload, 0, ::ContentError)
    decoder.record(15)
    label(decoder, ASSET_BYTES)
    asset(decoder, newer)
    label(decoder)
    label(decoder)
    decoder.uint(minimum = 1uL)
    asset(decoder, newer)
    pin(decoder, newer)
    pin(decoder, newer)
    parameters(decoder)
    parameters(decoder)
    labels(decoder)
    grants(decoder)
    grants(decoder)
    labels(decoder)
    decoder.record(5)
    repeat(5) { decoder.uint() }
    if (decoder.offset != payload.size) decoder.fail(WireReason.WRONG_LENGTH, decoder.offset)
}

/**
 * Checks the local P12-4 constraints of a `state_page` or `executable` frame whose envelope was admitted: the revision first,
 * then for a page the release, definition pin, bank, coordinate and slot length against the decoded length, and for an
 * executable the descriptor record of P12-9. Throws [ContentError], or [UnknownContentCode] for a revision above the
 * supported range in a segment newer than the reader's registry (P2-62) and for a pin algorithm that this reader does not hold.
 * [length] is that of the whole payload where [payload] is its first bytes.
 */
internal fun checkOperationFrame(type: ULong, content: WireBytes, payload: WireBytes, newer: Boolean, length: ULong = payload.size.toULong()) {
    val decoder = Decoder(content, 0, ::ContentError)
    decoder.record(if (type == EXECUTABLE_FRAME) 1 else 6)
    val revisionAt = decoder.offset
    val revision = decoder.uint(minimum = 1uL)
    if (revision > (if (type == STATE_PAGE_FRAME) LAST_PAGE_REVISION else LAST_EXECUTABLE_REVISION)) {
        if (newer) throw UnknownContentCode(revision, revisionAt)
        throw ContentError(WireReason.OUT_OF_RANGE, revisionAt)
    }
    if (type == EXECUTABLE_FRAME) {
        descriptor(payload, newer, length)
        return
    }
    decoder.bytes(DIGEST_WIDTH)
    pin(decoder, newer)
    decoder.uint(maximum = 1uL)
    decoder.uint(maximum = MAX_COORDINATE)
    val lengthAt = decoder.offset
    if (decoder.uint(minimum = MIN_SLOT, maximum = MAX_SLOT) != length) throw ContentError(WireReason.INCONSISTENT_COUNTS, lengthAt)
}

private const val DIGEST_WIDTH = 32
