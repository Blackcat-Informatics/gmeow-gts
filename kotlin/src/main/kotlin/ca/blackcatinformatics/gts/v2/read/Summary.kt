// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.WireBytes
import java.io.OutputStream
import java.math.BigInteger
import java.security.DigestOutputStream
import java.security.MessageDigest
import java.util.TreeMap

/** P5 section 4.5 segment summaries: the payload grammar, interval admission and the R19 comparison over clear row occurrences. */

private const val PAYLOAD_LIMIT = 65536L
private const val MIN_FILTER_BITS = 8uL
private const val MAX_FILTER_BITS = 524288uL
private const val MAX_HASHES = 8uL
private const val SEED_BYTES = 8
private const val VALUE_RANGE = 1uL
private const val LAST_SUMMARY_CODE = 2uL
private const val LAST_RANGE_KIND = 4
private const val FRAME_ROWS_FIRST = 2uL
private const val FRAME_ROWS_LAST = 5uL
private const val LAST_FRAME_BEFORE_SOURCE_INDEX = 24uL
private const val SEALED_TYPE = 18uL

// A kind outside the term registry, for the ids that an opened frame reserves.
private const val SEALED_RUN = 8uL
private val BY_REFERENCE = setOf(5uL, 7uL)

/** The verdict of one summary claim after its comparison (P5-23c). */
enum class SummaryVerdict {
    VERIFIED,
    UNVERIFIED,
    CONTRADICTED,
    ;

    val text: String get() = name.lowercase()
}

/** A bound of a typed value ordered as P5 4.5 orders it: numbers numerically, times by seconds then nanoseconds. */
internal data class Bound(val major: BigInteger, val minor: Int) : Comparable<Bound> {
    override fun compareTo(other: Bound): Int = compareValuesBy(this, other, { it.major }, { it.minor })
}

internal fun bound(value: TypedValue): Bound =
    when (val raw = value.value) {
        is Boolean -> Bound(if (raw) BigInteger.ONE else BigInteger.ZERO, 0)
        is ULong -> Bound(raw.toBig(), 0)
        is BigInteger -> Bound(raw, 0)
        is TimeValue -> Bound(BigInteger.valueOf(raw.seconds), raw.nanoseconds)
        else -> throw IllegalArgumentException("a summary bound is a Boolean, a number or a time")
    }

/** The `value_range` entry of a summary: the predicate term id, the common kind and the endpoints. */
class ValueRange internal constructor(val law: ULong, val predicate: ULong, val kind: Int, internal val low: Bound, internal val high: Bound)

/** The `membership` entry of a summary: a filter over the digests of term occurrences. */
class MembershipFilter internal constructor(val law: ULong, val hashes: Int, val seed: ByteArray, val bits: ByteArray) {
    /** Tests a digest with the P5-23b positions: positive exactly when every selected bit is set. */
    fun contains(digest: ByteArray): Boolean {
        val modulus = BigInteger.valueOf(bits.size.toLong() * 8)
        for (index in 0 until hashes) {
            val hashed = MessageDigest.getInstance("SHA-256").run {
                update(index.toByte())
                update(seed)
                update(digest)
                digest()
            }
            val position = BigInteger(1, hashed).mod(modulus).toInt()
            if (bits[position / 8].toInt() and (1 shl (position % 8)) == 0) return false
        }
        return true
    }
}

/** One admitted summary with the verdicts of its claims. `ordinary` is its ordinary position. */
@Suppress("LongParameterList")
class Summary internal constructor(
    val segment: Int,
    val position: Int,
    val ordinary: Int,
    val identifier: ByteString,
    val first: ULong,
    val count: ULong,
    val bounds: ValueRange?,
    val membership: MembershipFilter?,
    val predicate: String?,
    val rangeStatus: SummaryVerdict?,
    val membershipStatus: SummaryVerdict?,
)

private fun readRange(decoder: Decoder, law: ULong): ValueRange {
    val predicate = decoder.uint()
    val datatype = decoder.textValue()
    var start = decoder.offset
    val low = readValue(decoder, newer = true)
    if (low.kind > LAST_RANGE_KIND || low.literal().second != datatype) decoder.fail(WireReason.FORBIDDEN_COMBINATION, start)
    start = decoder.offset
    val high = readValue(decoder, newer = true)
    if (high.kind != low.kind) decoder.fail(WireReason.FORBIDDEN_COMBINATION, start)
    if (bound(high) < bound(low)) decoder.fail(WireReason.OUT_OF_RANGE, start)
    return ValueRange(law, predicate, low.kind, bound(low), bound(high))
}

/**
 * Checks the decoded payload of a `summary` frame (P5 4.5): at most 65536 bytes, one or two entries in strictly increasing
 * kind order, and the field constraints of each entry. Throws [ContentError], or [UnknownContentCode] for a kind or law
 * of a later registry version. [length] is that of the whole payload where [payload] is its first bytes.
 */
internal fun checkSummaryPayload(payload: WireBytes, length: ULong = payload.size.toULong()): Pair<ValueRange?, MembershipFilter?> {
    if (length > PAYLOAD_LIMIT.toULong()) throw ContentError(WireReason.OUT_OF_RANGE, 0)
    val decoder = Decoder(payload, 0, ::ContentError)
    val size = decoder.array()
    if (size != 1uL && size != 2uL) throw ContentError(WireReason.WRONG_LENGTH, 0)
    var range: ValueRange? = null
    var membership: MembershipFilter? = null
    var previous = 0uL
    repeat(size.toInt()) {
        val entry = decoder.offset
        val fields = decoder.array()
        if (fields == 0uL) decoder.fail(WireReason.WRONG_LENGTH, entry)
        // An entry is a variant: its kind is read before its length is judged (P1-9).
        val start = decoder.offset
        val kind = contentCode(decoder, LAST_SUMMARY_CODE, newer = true)
        if (fields != 3uL) decoder.fail(WireReason.WRONG_LENGTH, entry)
        if (kind <= previous) decoder.fail(WireReason.UNORDERED_OR_REPEATED, start)
        previous = kind
        val law = contentCode(decoder, LAST_SUMMARY_CODE, newer = true)
        decoder.record(4)
        if (kind == VALUE_RANGE) {
            range = readRange(decoder, law)
        } else {
            val bitsAt = decoder.offset
            val bits = decoder.uint(minimum = MIN_FILTER_BITS, maximum = MAX_FILTER_BITS)
            if (bits % 8uL != 0uL) decoder.fail(WireReason.OUT_OF_RANGE, bitsAt)
            val hashes = decoder.uint(minimum = 1uL, maximum = MAX_HASHES).toInt()
            val seed = decoder.bytes(SEED_BYTES)
            membership = MembershipFilter(law, hashes, seed, decoder.bytes((bits / 8uL).toInt()))
        }
    }
    if (decoder.offset != payload.size) decoder.fail(WireReason.WRONG_LENGTH, decoder.offset)
    return range to membership
}

/** Hashes the encoding as it is written, so a wide term needs no array of its whole record. */
internal fun digestOf(record: Any): ByteArray {
    val digest = MessageDigest.getInstance("SHA-256")
    CborOut.write(DigestOutputStream(OutputStream.nullOutputStream(), digest), record)
    return digest.digest()
}

private class HeldRows(val ordinary: Int, val frameType: ULong, val decoded: DecodedRows?, val nextId: BigInteger, val hiddenBefore: ULong)

/** Slots of a row that name a term, without the count of an annotation and the marker of the default graph (P5-23b). */
private fun occurrences(row: Row): List<Int> =
    when (row) {
        is QuadRow -> listOfNotNull(row.predicate, row.obj, row.subject, row.graph)
        is ReifierBindingRow -> listOfNotNull(row.reifier, row.triple, row.graph)
        is AnnotationRow -> listOfNotNull(row.reifier, row.predicate, row.obj, row.graph)
        is EmptyGraphRow -> listOf(row.graph)
    }

/** The ordinary frames of a segment and the part of them that its admitted summaries cover (P5-23a). */
internal class SummaryIntervals {
    /** The number of the ordinary frames so far. */
    var ordinary = 0
        private set

    /** The ordinary position after the interval of the last admitted summary. */
    var end = 0uL
        private set

    /** The first position and the count that the content record of a summary covers. Throws [ContentError]. */
    fun check(content: WireBytes): Pair<ULong, ULong> {
        val reader = Decoder(content, 0, ::ContentError)
        reader.record(2)
        val first = reader.uint()
        val count = reader.uint(minimum = 1uL)
        if (first > ordinary.toULong() || count > ordinary.toULong() - first) throw ContentError(WireReason.OUT_OF_RANGE, 0)
        if (first < end) throw ContentError(WireReason.UNORDERED_OR_REPEATED, 0)
        return first to count
    }

    /** Closes the interval of an admitted summary, which [check] gave. */
    fun admit(interval: Pair<ULong, ULong>) {
        end = interval.first + interval.second
    }

    /** Counts one ordinary frame. */
    fun advance() {
        ordinary += 1
    }
}

/**
 * Retains the decoded rows of a segment until the interval of a summary is judged, with the definitions known when each
 * row frame arrived (P5-23c). An ordinary frame that could contribute terms or rows without being read blocks every
 * later comparison.
 */
internal class SummaryStore(
    private val segment: Int,
    /** The position of the first lost item of the segment, an opaque item or a damaged region (P3 2.8). */
    private val lostAt: Int,
) {
    val summaries = ArrayList<Summary>()
    private val intervals = SummaryIntervals()
    private var blocked = false
    private val rows = ArrayDeque<HeldRows>()
    private val pool = TermPool()
    private val dictionary = TermDictionary(pool, segment)
    private val values = HashMap<Long, TypedValue>()
    private val digests = HashMap<Int, ByteArray>()
    private val texts = HashMap<ByteKey, ByteArray>()
    private val reserved = TreeMap<Long, Long>()
    private val residuals = HashSet<Long>()
    private var frozen = false

    /** The next term id of the dictionary; it is `2^64` once the last id is defined. */
    val nextId: BigInteger get() = dictionary.nextId

    /** Advances one ordinary position, using only the definitions known on arrival. */
    fun observe(frameType: ULong?, contribution: Any?, hiddenBefore: ULong, doubt: Boolean) {
        if (frameType == null || frameType == SEALED_TYPE || (frameType > LAST_FRAME_BEFORE_SOURCE_INDEX && frameType != STRING_INDEX_FRAME && frameType != SOURCE_INDEX_FRAME) || doubt) {
            blocked = true
        }
        // A dictionary in doubt stays as it was; the claims after it name no term of it.
        frozen = frozen || doubt || (contribution is DecodedTerms && contribution.idBase.toBig() != dictionary.nextId)
        if (!frozen) {
            when (contribution) {
                is TermReservation -> reserve(contribution)
                // The definitions of an opened frame reserve their ids and give no term.
                is DecodedTerms ->
                    if (frameType != SEALED_TYPE) define(contribution) else reserve(TermReservation(listOf(SEALED_RUN to contribution.terms.size.toULong())))
            }
        }
        if (!blocked && frameType != null && frameType in FRAME_ROWS_FIRST..FRAME_ROWS_LAST) {
            rows.addLast(HeldRows(intervals.ordinary, frameType, contribution as? DecodedRows, dictionary.nextId, hiddenBefore))
        }
        intervals.advance()
    }

    /** Whether a term depends on a definition by value reference, tag 5 or 7 (P5 4.7). */
    fun residual(id: Long): Boolean = id in residuals || dictionary.kindAt(id.toInt()) in BY_REFERENCE

    /** The pool reference of a term under the dictionary rules at its use, or null. */
    fun valueAt(id: Int, hiddenBefore: ULong): Int? = dictionary.valueAt(id, hiddenBefore)

    fun resolvedId(id: Int): Int? = dictionary.resolvedId(id)

    fun term(ref: Int): Any = pool.term(ref)

    /** The digest `D` of a resolved definition. */
    fun digest(ref: Int): ByteArray = digests.getValue(ref)

    private fun reserve(reservation: TermReservation) {
        var start = dictionary.nextId.toLong()
        for ((_, count) in reservation.runs) {
            reserved[start] = start + count.toLong()
            start += count.toLong()
        }
        dictionary.reserve(reservation.runs)
    }

    private fun define(batch: DecodedTerms) {
        dictionary.add(batch)
        for ((offset, wire) in batch.terms.withIndex()) {
            val id = batch.idBase.toLong() + offset
            val dependsBelow = wire is TripleTerm && listOf(wire.subject, wire.predicate, wire.obj).any { it < id && residual(it.toLong()) }
            if (termKind(wire).toULong() in BY_REFERENCE || dependsBelow) residuals.add(id)
            if (wire is TypedValueTerm && wire.value is TypedValue) values[id] = wire.value
            val ref = dictionary.resolvedId(id.toInt()) ?: continue
            if (ref !in digests) digests[ref] = source(ref)
        }
    }

    /** The digest `D` of a resolved term (P5-23b); components of a triple are earlier definitions. */
    private fun source(ref: Int): ByteArray =
        when (val term = pool.term(ref)) {
            is Iri -> digestOf(listOf(1, Utf8Field(term.octets)))
            is Blank -> digestOf(listOf(0, term.octets.view))
            is Triple -> digestOf(listOf(3, digests.getValue(term.subject), digests.getValue(term.predicate), digests.getValue(term.obj)))
            is TypedLiteral -> literal(term.lexical, 1, term.datatypeIri.octets)
            is LanguageLiteral -> literal(term.lexical, if (term.direction == null) 2 else if (term.direction == Direction.LTR) 3 else 4, term.languageTag)
            else -> throw IllegalArgumentException("a summary digest needs a resolved term")
        }

    private fun literal(lexical: ByteKey, form: Int, suffix: ByteKey): ByteArray =
        digestOf(listOf(2, Utf8Field(lexical), form, texts.getOrPut(suffix) { digestOf(Utf8Field(suffix)) }))

    private fun resolve(term: Int, frame: HeldRows): Int? =
        if (BigInteger.valueOf(term.toLong()) >= frame.nextId) null else dictionary.valueAt(term, frame.hiddenBefore)

    /** Whether the segment defines a term id of an opaque frame (P5-23c: a missing definition leaves the range unverified). */
    private fun reservedId(id: Int): Boolean = reserved.floorEntry(id.toLong())?.let { it.value > id } ?: false

    /** The first position and the count that the content record of a summary covers (P5-23a). Throws [ContentError]. */
    fun interval(content: WireBytes): Pair<ULong, ULong> = intervals.check(content)

    /**
     * Admits the interval of a summary after the grammar checks and compares its claims. Throws [ContentError] or
     * [UnknownContentCode] for a fault; the interval then stays open for a later summary (P5-23a).
     */
    @Suppress("CyclomaticComplexMethod", "LongMethod")
    fun admit(position: Int, identifier: ByteString, content: WireBytes, payload: WireBytes, hiddenBefore: ULong): Summary {
        val interval = interval(content)
        val (first, count) = interval
        val (bounds, membership) = checkSummaryPayload(payload)
        intervals.admit(interval)
        val end = intervals.end
        val predicate =
            bounds?.let { dictionary.valueAt(it.predicate.clampTermId(), hiddenBefore) }?.let { pool.term(it) as? Iri }
        val selected = predicate?.let { pool.lookup(it) }
        // P5-23c: a lost item before the summary could have held a frame of the interval.
        val lost = position >= lostAt
        var unknownRange = blocked || lost || predicate == null
        var unknownMembership = blocked || lost
        var badRange = false
        var badMembership = false
        var low: Bound? = null
        var high: Bound? = null
        while (rows.isNotEmpty() && rows.first().ordinary.toULong() < end) {
            val frame = rows.removeFirst()
            if (frame.ordinary.toULong() < first) continue
            val decoded = frame.decoded
            if (decoded == null) {
                unknownMembership = true
                if (frame.frameType == FRAME_ROWS_FIRST) unknownRange = true
                continue
            }
            for (row in decoded.rows) {
                if (membership != null) {
                    for (term in occurrences(row)) {
                        val ref = resolve(term, frame)
                        if (ref == null) unknownMembership = true else if (!membership.contains(digests.getValue(ref))) badMembership = true
                    }
                }
                if (bounds == null || row !is QuadRow || selected == null) continue
                val ref = resolve(row.predicate, frame)
                if (ref == null) {
                    unknownRange = true
                } else if (ref == selected) {
                    val value = values[row.obj.toLong()]
                    if (BigInteger.valueOf(row.obj.toLong()) >= frame.nextId || row.obj.toULong() < frame.hiddenBefore) {
                        unknownRange = true
                    } else if (value != null) {
                        if (value.kind != bounds.kind) {
                            badRange = true
                        } else {
                            val point = bound(value)
                            low = if (low == null || point < low) point else low
                            high = if (high == null || point > high) point else high
                        }
                    } else if (reservedId(row.obj)) {
                        unknownRange = true
                    } else {
                        badRange = true
                    }
                }
            }
        }
        if (bounds != null && (low != bounds.low || high != bounds.high)) badRange = true
        val summary =
            Summary(
                segment, position, intervals.ordinary, identifier, first, count, bounds, membership, predicate?.text,
                bounds?.let { verdict(unknownRange, badRange) }, membership?.let { verdict(unknownMembership, badMembership) },
            )
        summaries.add(summary)
        return summary
    }

    private fun verdict(unknown: Boolean, contradicted: Boolean): SummaryVerdict =
        if (unknown) SummaryVerdict.UNVERIFIED else if (contradicted) SummaryVerdict.CONTRADICTED else SummaryVerdict.VERIFIED
}
