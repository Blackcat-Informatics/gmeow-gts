// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.WireBytes
import java.util.Arrays

/** Resync opener records for GTS v2 (P1 sections 2.4a and 2.4b). */

const val RESYNC_MAX = 4096
private const val RESYNC_MARKS_MAX = 64
private const val CAPACITY_FIELDS = 9uL

/**
 * The highest finding and reason code of each registry version (P2 5.1 and 6.1, P8 3.4 and 3.5, the log of P2
 * "Registry versions"). A mark that names a code above the reader's own version is not applicable (P1-96).
 * Decoding admits the highest version; the result counts the marks that the reader's version does not know.
 */
private fun registryCodes(registry: ULong): Pair<ULong, ULong> =
    when {
        registry <= 1uL -> 48uL to 92uL
        registry == 2uL -> 53uL to 98uL
        else -> 53uL to 104uL
    }

private val REGISTRY_FINDINGS = registryCodes(3uL).first
private val REGISTRY_REASONS = registryCodes(3uL).second
private const val HEADER_CONTEXT = "gts2 header"
private const val BLAKE3_256 = 1uL
private const val DIGEST_SIZE = 32
private const val MARKER_SIZE = 16

private val MARKER: ByteArray =
    CborOut.encode(listOf(5)).let { encoded -> blake3Derive(HEADER_CONTEXT, MARKER_SIZE) { it.update(encoded, 0, encoded.size) } }

val RESYNC_PATTERN: ByteArray = byteArrayOf(0x8b.toByte(), 0x05, 0x02, 0x50) + MARKER

/** An opener grammar error and the stated offset, when already read. */
class ResyncError(reason: WireReason, offset: Long) : WireError(reason, offset) {
    var statedOffset: ULong? = null
}

/** The byte range an advisory mark refers to: `length` bytes at `offset`, ending at or before the opener's stated offset. */
data class ByteTarget(val offset: ULong, val length: ULong)

data class AdvisoryMark(
    val tag: ULong,
    val target: ByteTarget?,
    val encoded: ByteString,
    val finding: ULong? = null,
    val reason: ULong? = null,
)

/**
 * A decoded resync opener. `offset` is the stated offset as read (a uint); `nextOffset` is the input
 * offset after the item; `identifier` is absent when the hash algorithm is unknown.
 */
data class DecodedResync(
    val header: Header,
    val offset: ULong,
    val nextOffset: Long,
    val identifier: ByteString?,
    val storedIdentifier: ByteString,
    val past: ByteString?,
    val displaced: Boolean,
    val marks: List<AdvisoryMark>,
    val marksIgnored: Int,
) : ResyncScan {
    /** The marks that a reader of `registry` does not apply (P1-96). */
    fun marksIgnoredBy(registry: ULong): Int {
        val (findings, reasons) = registryCodes(registry)
        return marksIgnored +
            marks.count { mark -> mark.finding != null && (mark.finding > findings || (mark.reason?.let { it > reasons } ?: false)) }
    }
}

/** The first candidate refused by the read total, at its input offset. */
data class ResyncRefusal(val offset: Long, val count: ULong) : ResyncScan

/** The result of a resync scan: a candidate or a refusal. */
sealed interface ResyncScan : RecoveryResult

/** Whether the bytes are strict UTF-8; a truncated final sequence is accepted unless `final`. */
internal fun validUtf8(bytes: WireBytes, final: Boolean): Boolean {
    var index = 0L
    while (index < bytes.size) {
        val lead = bytes.octet(index)
        var low = 0x80
        var high = 0xBF
        val need =
            when {
                lead < 0x80 -> 0
                lead in 0xC2..0xDF -> 1
                lead == 0xE0 -> {
                    low = 0xA0
                    2
                }
                lead == 0xED -> {
                    high = 0x9F
                    2
                }
                lead in 0xE1..0xEF -> 2
                lead == 0xF0 -> {
                    low = 0x90
                    3
                }
                lead == 0xF4 -> {
                    high = 0x8F
                    3
                }
                lead in 0xF1..0xF3 -> 3
                else -> return false
            }
        for (step in 1..need) {
            if (index + step >= bytes.size) return !final
            val octet = bytes.octet(index + step)
            if (step == 1 && (octet < low || octet > high)) return false
            if (step > 1 && (octet < 0x80 || octet > 0xBF)) return false
        }
        index += need + 1
    }
    return true
}

/** Applies the byte limit at field boundaries without losing earlier errors (the decoder of P1 section 6.7). */
class ResyncDecoder(val data: WireBytes, offset: Long) {
    private val inner = Decoder(data, offset) { reason, at -> ResyncError(reason, at) }
    val limit: Long = offset + RESYNC_MAX

    var offset: Long
        get() = inner.offset
        set(value) {
            inner.offset = value
        }

    fun head(majorType: Int): ULong {
        if (offset >= limit) throw ResyncError(WireReason.OUT_OF_RANGE, limit)
        return inner.head(majorType)
    }

    fun record(length: Int) {
        val start = offset
        if (head(4) != length.toULong()) throw ResyncError(WireReason.WRONG_LENGTH, start)
    }

    fun uint(minimum: ULong = 0uL, maximum: ULong = UINT_MAX, reason: WireReason = WireReason.OUT_OF_RANGE): ULong {
        val start = offset
        val value = head(0)
        if (value < minimum || value > maximum) throw ResyncError(reason, start)
        return value
    }

    fun <T> option(decode: () -> T): T? {
        val start = offset
        val length = head(4)
        if (length == 0uL) throw ResyncError(WireReason.WRONG_LENGTH, start)
        val tag = uint(1uL, 2uL, WireReason.UNREGISTERED_VALUE)
        if (length != tag) throw ResyncError(WireReason.WRONG_LENGTH, start)
        return if (tag == 2uL) decode() else null
    }

    fun boolean(): Boolean {
        val start = offset
        val value = head(7)
        if (offset != start + 1 || (value != 20uL && value != 21uL)) throw ResyncError(WireReason.WRONG_TYPE, start)
        return value == 21uL
    }

    fun bytes(length: Int? = null): ByteArray {
        if (offset >= limit) throw ResyncError(WireReason.OUT_OF_RANGE, limit)
        val result = inner.byteView(length)
        if (offset > limit) throw ResyncError(WireReason.OUT_OF_RANGE, limit)
        return result.toByteArray()
    }

    fun text() {
        val start = offset
        val size = head(3)
        val body = offset
        val fits = body <= limit && size <= (limit - body).toULong()
        val encoded: WireBytes
        if (fits) {
            if (size > (data.size - body).toULong()) throw ResyncError(WireReason.WRONG_LENGTH, body)
            offset = body + size.toInt()
            encoded = data.slice(body, offset)
        } else {
            val from = minOf(body, data.size)
            encoded = data.slice(from, maxOf(from, minOf(limit, data.size)))
        }
        // A partial code point at the cap is not an earlier UTF-8 error.
        if (!validUtf8(encoded, fits)) throw ResyncError(WireReason.WRONG_TYPE, start)
        if (!fits) throw ResyncError(WireReason.OUT_OF_RANGE, limit)
    }

    fun array(): ULong = head(4)

    /** Checks P1 section 1.1 at every depth without materializing the value. */
    fun closedItem() {
        var pending = 1uL
        while (pending != 0uL) {
            val major = if (offset < data.size) data.octet(offset) ushr 5 else 0
            pending -= 1uL
            when (major) {
                2 -> bytes()
                3 -> text()
                4 -> {
                    val count = array()
                    pending = if (UINT_MAX - pending < count) UINT_MAX else pending + count
                }
                7 -> boolean()
                0, 1 -> head(major)
                else -> throw ResyncError(WireReason.WRONG_TYPE, offset)
            }
        }
    }
}

private inline fun times(count: ULong, block: () -> Unit) {
    var remaining = count
    while (remaining > 0uL) {
        remaining -= 1uL
        block()
    }
}

private fun markTarget(decoder: Decoder, statedOffset: ULong): ByteTarget? {
    val length = decoder.array()
    if (length == 1uL) {
        decoder.uint(1uL, 1uL)
        return null
    }
    if (length != 3uL) throw WireError(WireReason.WRONG_LENGTH, decoder.offset)
    decoder.uint(2uL, 2uL)
    val offset = decoder.uint()
    val size = decoder.uint(minimum = 1uL)
    val sum = offset + size
    if (sum < offset || sum > statedOffset) throw WireError(WireReason.OUT_OF_RANGE, decoder.offset)
    return ByteTarget(offset, size)
}

// The closed grammar already holds. A mark outside the shape or code assignments of its tag is
// ignored, including a tag the reader lacks.
private fun applicableMark(encoded: ByteArray, statedOffset: ULong): AdvisoryMark? {
    val decoder = Decoder(encoded, 0)
    val length = decoder.array()
    val tag = decoder.uint()
    val expected = when (tag) {
        1uL -> 4uL
        2uL -> 5uL
        3uL -> 2uL
        else -> return null
    }
    if (length != expected) return null
    val target: ByteTarget?
    var finding: ULong? = null
    var reason: ULong? = null
    try {
        target = markTarget(decoder, statedOffset)
        if (tag == 1uL) {
            decoder.uint(1uL, CAPACITY_FIELDS)
            var lastField = 0uL
            times(decoder.array()) {
                decoder.record(2)
                lastField = decoder.uint(lastField + 1uL, CAPACITY_FIELDS)
                decoder.uint()
            }
        } else {
            if (target == null) return null
            if (tag == 2uL) {
                finding = decoder.uint(1uL, REGISTRY_FINDINGS)
                reason = decoder.option { decoder.uint(1uL, REGISTRY_REASONS) }
                decoder.uint()
            }
        }
    } catch (_: WireError) {
        return null
    }
    return AdvisoryMark(tag, target, ByteString(encoded), finding, reason)
}

private fun readMarks(decoder: ResyncDecoder, statedOffset: ULong): Pair<List<AdvisoryMark>, Int> {
    val count = decoder.array()
    val marks = ArrayList<AdvisoryMark>()
    var previous = ByteArray(0)
    var index = 0uL
    while (index < count) {
        val start = decoder.offset
        val fields = decoder.array()
        if (fields == 0uL) throw ResyncError(WireReason.WRONG_TYPE, start)
        val tagMajor =
            try {
                readHead(decoder.data, decoder.offset, start).major
            } catch (_: ItemFramingError) {
                throw ResyncError(WireReason.WRONG_LENGTH, decoder.offset)
            }
        if (tagMajor != 0) throw ResyncError(WireReason.WRONG_TYPE, start)
        if (index >= RESYNC_MARKS_MAX.toULong()) throw ResyncError(WireReason.OUT_OF_RANGE, start)

        // Complete CBOR items cannot be proper prefixes of each other. The earlier mark's length is
        // enough to decide order and duplication.
        val prefix = decoder.data.copyOfRange(minOf(start, decoder.data.size), minOf(start + previous.size, decoder.data.size))
        if (previous.isNotEmpty() && Arrays.compareUnsigned(prefix, previous) <= 0) {
            throw ResyncError(WireReason.UNORDERED_OR_REPEATED, start)
        }

        times(fields) { decoder.closedItem() }
        if (decoder.offset > decoder.limit) throw ResyncError(WireReason.OUT_OF_RANGE, decoder.limit)
        previous = decoder.data.copyOfRange(start, decoder.offset)
        val mark = applicableMark(previous, statedOffset)
        if (mark != null) marks.add(mark)
        index += 1uL
    }
    return Pair(marks, count.toInt() - marks.size)
}

/** E(resync_body) consists of the array head and elements 0 through 9. */
private fun computedIdentifier(data: WireBytes, from: Long, to: Long): ByteString =
    ByteString(
        blake3Derive(HEADER_CONTEXT) {
            it.update(byteArrayOf(0x8a.toByte()), 0, 1)
            data.forEachChunk(from, to, it::update)
        },
    )

private fun resyncOpenerFields(decoder: ResyncDecoder, requireKnownHash: Boolean, readerRegistry: ULong): OpenerFields {
    val registry = decoder.uint(minimum = 1uL)
    val algorithm =
        if (requireKnownHash || registry <= readerRegistry) {
            decoder.uint(1uL, BLAKE3_256, WireReason.UNREGISTERED_VALUE)
        } else {
            decoder.uint(1uL, reason = WireReason.UNREGISTERED_VALUE)
        }
    val profile = decoder.option { decoder.uint(minimum = 1uL, reason = WireReason.UNREGISTERED_VALUE) }
    return OpenerFields(registry, algorithm, profile)
}

private fun resyncLineage(decoder: ResyncDecoder, digestSize: Int?): Lineage? =
    decoder.option {
        decoder.record(2)
        val head = decoder.bytes(digestSize)
        Lineage(ByteString(head), decoder.uint(minimum = 1uL))
    }

private fun decodePrefix(decoder: ResyncDecoder, scan: Boolean = false, readerRegistry: ULong = 1uL): Pair<Header, ULong> {
    decoder.record(11)
    decoder.uint(5uL, 5uL, WireReason.UNREGISTERED_VALUE)
    decoder.uint(2uL, 2uL)
    val markerAt = decoder.offset
    if (!decoder.bytes().contentEquals(MARKER)) throw ResyncError(WireReason.OUT_OF_RANGE, markerAt)
    val (registry, algorithm, profile) = resyncOpenerFields(decoder, scan, readerRegistry)
    val digestSize = if (algorithm == BLAKE3_256) DIGEST_SIZE else null
    val lineage = resyncLineage(decoder, digestSize)
    return Pair(Header(registry, algorithm, profile, lineage = lineage), decoder.uint())
}

private fun decodeTail(decoder: ResyncDecoder, offset: Long, header: Header, statedOffset: ULong): DecodedResync {
    val digestSize = if (header.hashAlgorithm == BLAKE3_256) DIGEST_SIZE else null
    val past: ByteArray?
    val marks: List<AdvisoryMark>
    val marksIgnored: Int
    val bodyEnd: Long
    val storedIdentifier: ByteArray
    try {
        past = decoder.option { decoder.bytes(digestSize) }
        val read = readMarks(decoder, statedOffset)
        marks = read.first
        marksIgnored = read.second
        bodyEnd = decoder.offset
        storedIdentifier = decoder.bytes(digestSize)
    } catch (error: ResyncError) {
        if (error.offset >= decoder.limit && error.reason != WireReason.OUT_OF_RANGE) {
            val capped = ResyncError(WireReason.OUT_OF_RANGE, decoder.limit)
            capped.statedOffset = statedOffset
            capped.initCause(error)
            throw capped
        }
        error.statedOffset = statedOffset
        throw error
    }

    val identifier = if (digestSize != null) computedIdentifier(decoder.data, offset + 1, bodyEnd) else null
    return DecodedResync(
        header,
        statedOffset,
        decoder.offset,
        identifier,
        ByteString(storedIdentifier),
        past?.let { ByteString(it) },
        statedOffset != offset.toULong(),
        marks,
        marksIgnored,
    )
}

/**
 * Decodes a resync item at a known boundary and computes its opener identifier. A walked item can be
 * displaced or carry a different stored identifier; the recovery scan checks candidate acceptance
 * separately.
 */
fun decodeResync(data: WireBytes, offset: Long = 0, readerRegistry: ULong = 1uL): DecodedResync {
    require(offset in 0..data.size) { "resync offset is outside the input" }
    val decoder = ResyncDecoder(data, offset)
    val (header, statedOffset) = decodePrefix(decoder, readerRegistry = readerRegistry)
    return decodeTail(decoder, offset, header, statedOffset)
}

/** Returns the first index in `[start, end)` where `pattern` matches fully inside `end`, or -1. */
fun indexOfPattern(data: WireBytes, pattern: ByteArray, start: Long, end: Long): Long {
    var position = maxOf(start, 0)
    val last = minOf(end, data.size) - pattern.size
    while (position <= last) {
        if (matchesAt(data, pattern, position)) return position
        position += 1
    }
    return -1
}

/** Whether `pattern` occurs at `offset` within `data`. */
fun matchesAt(data: WireBytes, pattern: ByteArray, offset: Long): Boolean {
    if (offset < 0 || offset + pattern.size > data.size) return false
    for (index in pattern.indices) {
        if (data[offset + index] != pattern[index]) return false
    }
    return true
}

/** Tests resync candidates in the reader's recovery runs (P1 section 6.7). */
class ResyncScanner(private val data: WireBytes, private val budget: PayloadBudget) {
    private var testedUntil = 0L
    private var lastStart = 0L

    /** A candidate's marker must start inside the run, including when its bytes cross the lost-item boundary. */
    internal fun mayStart(start: Long, end: Long): Boolean {
        val limit = end + minOf(data.size - end, RESYNC_PATTERN.size.toLong() - 1)
        return indexOfPattern(data, RESYNC_PATTERN, maxOf(start, testedUntil), limit) >= 0
    }

    /** A speculative scan has the same tested offsets and decoded allowance through this prefix. */
    internal fun atPrefix(prefix: WireBytes, allowance: PayloadBudget): ResyncScanner =
        ResyncScanner(prefix, allowance).also { it.testedUntil = testedUntil; it.lastStart = lastStart }

    /**
     * Finds the first candidate starting in `[start, end)`, or a refusal. Supply runs in ascending order
     * of their starts. Runs may overlap and a candidate's final bytes may lie past the end of its run.
     */
    fun scan(start: Long, end: Long): ResyncScan? {
        require(start >= lastStart && start <= end && end <= data.size) { "resync scan runs must start in order within the input" }
        lastStart = start
        if (budget.refusedAtAdmission()) return null

        var position = maxOf(start, testedUntil)
        val searchEnd = minOf(data.size, end + RESYNC_PATTERN.size - 1)
        while (position < end) {
            position = indexOfPattern(data, RESYNC_PATTERN, position, searchEnd)
            if (position == -1L) break
            testedUntil = position + 1
            val prefix = ResyncDecoder(data, position)
            val header: Header
            val statedOffset: ULong
            try {
                val decoded = decodePrefix(prefix, scan = true)
                header = decoded.first
                statedOffset = decoded.second
            } catch (_: ResyncError) {
                position = testedUntil
                continue
            }
            if (statedOffset == position.toULong()) {
                val refused = budget.chargeDecoded(RESYNC_MAX.toULong())
                if (refused != null) return ResyncRefusal(position, refused)
                val candidate = candidateTail(position, prefix.offset, header)
                if (candidate != null) return candidate
            }
            position = testedUntil
        }

        testedUntil = maxOf(testedUntil, end)
        return null
    }

    private fun candidateTail(position: Long, tailAt: Long, header: Header): DecodedResync? {
        val window = data.slice(position, minOf(data.size, position + RESYNC_MAX))
        val decoder = ResyncDecoder(window, 0)
        decoder.offset = tailAt - position
        val candidate =
            try {
                decodeTail(decoder, 0, header, position.toULong())
            } catch (_: ResyncError) {
                return null
            }
        if (candidate.identifier != candidate.storedIdentifier) return null
        return candidate.copy(nextOffset = position + candidate.nextOffset, displaced = false)
    }
}
