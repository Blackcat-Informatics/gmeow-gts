// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.WireBytes
import java.math.BigInteger

/** Validate and fold term blocks and graph row frames in item order. */

private val UINT_LIMIT: BigInteger = UINT_MAX.toBig()

/** The IDs that an opaque terms frame reserves: its runs `(kind, count)`. */
class TermReservation(val runs: List<Pair<ULong, ULong>>)

/**
 * The outcome of one graph frame. `contribution` is a [DecodedTerms], a [DecodedRows], a
 * [TermReservation] or null. `error` is the [ContentError], [UnknownContentCode] or
 * [FormedCapacityError] that made the frame opaque.
 */
class GraphFrame(val contribution: Any? = null, val error: RuntimeException? = null)

/** Checks one segment's graph payloads before rebuilding any values. */
class GraphContent(private val budget: FormedBudget, private val newer: Boolean = false) {
    /** The next term ID of the segment; it is `2^64` once the last ID is reserved. */
    var nextId: BigInteger = BigInteger.ZERO
        private set
    private val byId = HashMap<Long, Int>()
    private val written = HashMap<List<Any?>, Int>()
    private val previousRows = HashMap<Int, Row>()

    private fun writtenAlike(termId: Int): Pair<Boolean, Int> {
        val key = byId[termId.toLong()] ?: return false to termId
        return true to key
    }

    private fun reserve(content: WireBytes?): TermReservation {
        // A reservation that starts beyond the uint range admits no run.
        val runs =
            if (content == null || nextId > UINT_LIMIT) {
                emptyList()
            } else {
                reservedTermRuns(content, nextId.toLong().toULong(), newer)
            }
        for ((_, length) in runs) nextId = nextId.add(length.toBig())
        return TermReservation(runs)
    }

    /** A terms frame can only start at the next ID; beyond the uint range no wire value matches it. */
    private fun decodeTermsFrame(content: WireBytes, decoded: WireBytes, formed: FormedBudget): DecodedTerms {
        if (nextId <= UINT_LIMIT) return decodeTerms(content, decoded, nextId.toLong().toULong(), formed, newer)
        val record = Decoder(content, 0) { reason, offset -> ContentError(reason, offset) }
        record.record(4)
        val offset = record.offset
        record.uint()
        throw ContentError(WireReason.INCONSISTENT_COUNTS, offset)
    }

    /** Judges a frame at the next term ID without a change to the state of the segment or to the formed total. */
    internal fun check(frameType: Int, content: WireBytes, payload: WireBytes) {
        if (frameType == 1) decodeTermsFrame(content, payload, FormedBudget(UINT_MAX)) else decodeRows(frameType, content, payload, RowOptions(newer))
    }

    /** Advances the next term ID past a terms frame that is not decoded. */
    internal fun pass(content: WireBytes) {
        reserve(content)
    }

    /**
     * Processes the nearest graph frame of its type, including opaque frames. Supply decoded
     * bytes only after its envelope, link, and payload pass. When available, pass the raw content
     * even for an opaque terms frame so its valid runs can reserve their IDs. Throws
     * [IllegalArgumentException] for a frame outside the graph row and term types.
     */
    fun read(frameType: Int, content: WireBytes?, decoded: WireBytes?): GraphFrame {
        require(frameType in 1..5) { "frame is outside the graph row and term types" }
        val previous = previousRows.remove(frameType)
        if (content == null || decoded == null) return GraphFrame(if (frameType == 1) reserve(content) else null)
        val terms: DecodedTerms
        try {
            if (frameType != 1) {
                val rows = decodeRows(frameType, content, decoded, RowOptions(newer, previous, ::writtenAlike))
                if (rows.order == RowOrder.CANONICAL) previousRows[frameType] = rows.rows.last()
                return GraphFrame(rows)
            }
            terms = decodeTermsFrame(content, decoded, budget)
        } catch (error: ContentError) {
            return GraphFrame(if (frameType == 1) reserve(content) else null, error)
        } catch (error: UnknownContentCode) {
            return GraphFrame(if (frameType == 1) reserve(content) else null, error)
        } catch (error: FormedCapacityError) {
            return GraphFrame(if (frameType == 1) reserve(content) else null, error)
        }

        for (term in terms.terms) {
            val key = writtenTermKey(term, ::writtenAlike)
            byId[nextId.toLong()] = written.getOrPut(key) { written.size }
            nextId = nextId.add(BigInteger.ONE)
        }
        return GraphFrame(terms)
    }
}

/** Resolves validated terms and rows, applying the segment's dictionary rules. */
class GraphFold(pool: TermPool, segment: Int, private val lines: LineFold, byReference: Boolean = false) {
    /** The segment's resolved term dictionary. */
    val dictionary = TermDictionary(pool, segment, byReference)

    /** Applies a frame after preparing its preceding value declarations; returns a [TermResolution], a [RowResolution] or null. */
    fun add(frame: GraphFrame, values: Map<ValueReference, WireBytes?>? = null, inDoubt: Boolean = false, hiddenBefore: ULong = 0uL): Any? {
        when (val contribution = frame.contribution) {
            is TermReservation -> dictionary.reserve(contribution.runs)
            is DecodedTerms -> return dictionary.add(contribution, values, inDoubt)
            is DecodedRows -> {
                val result = dictionary.resolveRows(contribution, hiddenBefore, inDoubt)
                lines.add(result)
                return result
            }
        }
        return null
    }

    fun result(): LineResult = lines.result()
}
