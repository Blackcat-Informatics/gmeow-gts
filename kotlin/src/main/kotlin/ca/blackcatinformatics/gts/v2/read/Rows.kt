// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.WireBytes

import java.math.BigInteger

/** Read and write graph row frames (P3 sections 1.4, 3 and 11.2). */

private const val QUADS = 2
private const val REIFIER_BINDINGS = 3
private const val ANNOTATIONS = 4
private const val EMPTY_GRAPHS = 5
private val PAYLOAD_SIZES = mapOf(QUADS to 4, REIFIER_BINDINGS to 3, ANNOTATIONS to 5, EMPTY_GRAPHS to 1)

/** The earlier frame or row against which a canonical frame is checked (a [DecodedRows] or a [Row]). */
sealed interface PreviousRows

/** A graph row of a v2 frame. */
sealed interface Row : PreviousRows

data class QuadRow(val subject: Int, val predicate: Int, val obj: Int, val graph: Int? = null) : Row

data class ReifierBindingRow(val reifier: Int, val triple: Int, val graph: Int? = null) : Row

data class AnnotationRow(
    val count: ULong,
    val reifier: Int,
    val predicate: Int,
    val obj: Int,
    val graph: Int? = null,
) : Row

data class EmptyGraphRow(val graph: Int) : Row

enum class RowOrder {
    CANONICAL,
    UNORDERED,
    ;

    val text: String get() = name.lowercase()
}

/** Maps a term id to an equality key for checking written-alike annotations. */
typealias TermIdentity = (Int) -> Any

private val IDENTITY: TermIdentity = { it }

/** An unsigned integer with its value cut to the term id range: ids at or above `Int.MAX_VALUE` all become `Int.MAX_VALUE`. */
fun ULong.clampTermId(): Int = if (this >= Int.MAX_VALUE.toULong()) Int.MAX_VALUE else toInt()

private val TWO_POW_64: BigInteger = BigInteger.ONE.shiftLeft(64)

/** Returns the exact value of an unsigned integer. */
fun ULong.toBig(): BigInteger {
    val bits = toLong()
    return if (bits >= 0) BigInteger.valueOf(bits) else BigInteger.valueOf(bits).add(TWO_POW_64)
}

/** Returns the sum of unsigned values, or null when the sum exceeds `UINT_MAX`. */
fun sumOrNull(values: Iterable<ULong>): ULong? {
    var total = 0uL
    for (value in values) {
        val next = total + value
        if (next < total) return null
        total = next
    }
    return total
}

/** An integer of major type 0 (`negative` false, value `argument`) or 1 (value `-1 - argument`). */
data class SignedInteger(val negative: Boolean, val argument: ULong) {
    fun toBigInteger(): BigInteger = if (negative) BigInteger.ONE.negate().subtract(argument.toBig()) else argument.toBig()
}

/** Reads an integer as the decoder's `integer` does, without losing the range beyond a signed 64-bit value. */
fun Decoder.signedInteger(): SignedInteger {
    if (offset < data.size && data.octet(offset) ushr 5 == 1) return SignedInteger(true, head(1))
    return SignedInteger(false, head(0))
}

/** Replaces a row's term ids, keeping options and annotation counts. */
fun remapRow(row: Row, term: (Int) -> Int): Row {
    if (row is EmptyGraphRow) return EmptyGraphRow(term(row.graph))
    return when (row) {
        is QuadRow -> QuadRow(term(row.subject), term(row.predicate), term(row.obj), row.graph?.let(term))
        is ReifierBindingRow -> ReifierBindingRow(term(row.reifier), term(row.triple), row.graph?.let(term))
        is AnnotationRow ->
            AnnotationRow(row.count, term(row.reifier), term(row.predicate), term(row.obj), row.graph?.let(term))
        is EmptyGraphRow -> row
    }
}

/** The rows of one frame with the order its content declares and whether the order holds. */
data class DecodedRows(
    val frameType: Int,
    val rows: List<Row>,
    val order: RowOrder?,
    val orderHolds: Boolean?,
) : PreviousRows

/**
 * A row split into its frame type, graph and columns: quads `(predicate, object, subject)`,
 * reifier bindings `(reifier, triple)`, annotations `(reifier, predicate, object, count)` and
 * empty graphs `(graph)`.
 */
data class RowParts(val frameType: Int, val graph: ULong?, val columns: List<ULong>)

fun rowParts(row: Row): RowParts =
    when (row) {
        is QuadRow ->
            RowParts(QUADS, row.graph?.toULong(), listOf(row.predicate.toULong(), row.obj.toULong(), row.subject.toULong()))
        is ReifierBindingRow -> RowParts(REIFIER_BINDINGS, row.graph?.toULong(), listOf(row.reifier.toULong(), row.triple.toULong()))
        is AnnotationRow ->
            RowParts(
                ANNOTATIONS,
                row.graph?.toULong(),
                listOf(row.reifier.toULong(), row.predicate.toULong(), row.obj.toULong(), row.count),
            )
        is EmptyGraphRow -> RowParts(EMPTY_GRAPHS, null, listOf(row.graph.toULong()))
    }

/**
 * The canonical sort key of a row as unsigned values: an absent graph sorts first, then the
 * columns (without the annotation count). Keys of one frame type compare lexicographically.
 */
fun rowKey(parts: RowParts): List<ULong> {
    if (parts.frameType == EMPTY_GRAPHS) return parts.columns
    val columns = if (parts.frameType == ANNOTATIONS) parts.columns.dropLast(1) else parts.columns
    val key = ArrayList<ULong>(columns.size + 2)
    key.add(if (parts.graph == null) 0uL else 1uL)
    key.add(parts.graph ?: 0uL)
    key.addAll(columns)
    return key
}

fun rowKey(row: Row): List<ULong> = rowKey(rowParts(row))

/** Compares sort keys of rows lexicographically; a key that is a prefix of another is smaller. */
fun compareRowKeys(left: List<ULong>, right: List<ULong>): Int {
    for (index in 0 until minOf(left.size, right.size)) {
        val order = left[index].compareTo(right[index])
        if (order != 0) return order
    }
    return left.size.compareTo(right.size)
}

private fun graphOf(decoder: Decoder, registryVersion: ULong): ULong? {
    val offset = decoder.offset
    val size = decoder.array()
    if (size == 0uL) throw ContentError(WireReason.WRONG_LENGTH, offset)
    val tag = contentCode(decoder, 2uL, registryVersion)
    if (size != tag) throw ContentError(WireReason.WRONG_LENGTH, offset)
    return if (tag == 2uL) decoder.uint() else null
}

private fun <T> readRuns(decoder: Decoder, read: () -> T): List<Pair<T, ULong>> {
    val runs = ArrayList<Pair<T, ULong>>()
    val length = decoder.array()
    var done = 0uL
    while (done < length) {
        decoder.record(2)
        val offset = decoder.offset
        val value = read()
        if (runs.isNotEmpty() && runs.last().first == value) throw ContentError(WireReason.NOT_DETERMINISTIC, offset)
        runs.add(value to decoder.uint(minimum = 1uL))
        done += 1uL
    }
    return runs
}

private fun deltas(decoder: Decoder, minimum: ULong = 0uL): List<ULong> {
    val values = ArrayList<ULong>()
    var value = 0uL
    val length = decoder.array()
    var done = 0uL
    while (done < length) {
        val offset = decoder.offset
        val delta = decoder.signedInteger()
        if (delta.negative) {
            if (delta.argument == UINT_MAX || delta.argument + 1uL > value) throw ContentError(WireReason.OUT_OF_RANGE, offset)
            value -= delta.argument + 1uL
        } else {
            val sum = value + delta.argument
            if (sum < value) throw ContentError(WireReason.OUT_OF_RANGE, offset)
            value = sum
        }
        if (value < minimum) throw ContentError(WireReason.OUT_OF_RANGE, offset)
        values.add(value)
        done += 1uL
    }
    return values
}

private fun <T> expand(runs: List<Pair<T, ULong>>): List<T> {
    val values = ArrayList<T>()
    for ((value, count) in runs) {
        var done = 0uL
        while (done < count) {
            values.add(value)
            done += 1uL
        }
    }
    return values
}

private fun ascending(keys: List<List<ULong>>, earlier: List<ULong>?): Boolean {
    if (earlier != null && compareRowKeys(earlier, keys[0]) >= 0) return false
    for (index in 1 until keys.size) {
        if (compareRowKeys(keys[index - 1], keys[index]) >= 0) return false
    }
    return true
}

private fun distinctAnnotations(parts: Iterable<RowParts>, writtenAlike: TermIdentity): Boolean {
    fun identity(raw: ULong): Any = if (raw < Int.MAX_VALUE.toULong()) writtenAlike(raw.toInt()) else false to raw
    val seen = HashSet<List<Any?>>()
    for (row in parts) {
        if (row.frameType != ANNOTATIONS) continue
        val key =
            listOf(
                row.graph?.let(::identity),
                identity(row.columns[0]),
                identity(row.columns[1]),
                identity(row.columns[2]),
            )
        if (!seen.add(key)) return false
    }
    return true
}

/** The optional inputs of [decodeRows]. */
data class RowOptions(
    val registryVersion: ULong = 1uL,
    val previous: PreviousRows? = null,
    val writtenAlike: TermIdentity = IDENTITY,
)

private fun endOf(decoder: Decoder) {
    if (decoder.offset != decoder.data.size) throw ContentError(WireReason.WRONG_LENGTH, decoder.offset)
}

private fun previousRow(frameType: Int, previous: PreviousRows?): Row? =
    when (previous) {
        null -> null
        is DecodedRows -> if (previous.frameType == frameType && previous.order == RowOrder.CANONICAL) previous.rows.last() else null
        is Row -> if (rowParts(previous).frameType == frameType) previous else null
    }

/**
 * Checks one row frame after its envelope, link and payload checks. `options.previous` is the
 * nearest earlier decoded frame of this type or its last row when it declares canonical order;
 * `options.writtenAlike` maps term ids to equality keys for the written-alike annotation check.
 * Throws [IllegalArgumentException] for a frame type that is not a row frame or a registry
 * version below 1. Term ids at or above `Int.MAX_VALUE` are cut to `Int.MAX_VALUE` in the rows;
 * the order and repetition checks of the frame still use the exact values.
 */
fun decodeRows(frameType: Int, content: WireBytes, payload: WireBytes, options: RowOptions = RowOptions()): DecodedRows {
    require(frameType in PAYLOAD_SIZES) { "frame type is not a row frame" }
    require(options.registryVersion >= 1uL) { "registry version must be positive" }
    val registryVersion = options.registryVersion

    val record = Decoder(content, 0) { reason, offset -> ContentError(reason, offset) }
    var order: RowOrder? = null
    if (frameType == EMPTY_GRAPHS) {
        record.record(1)
    } else {
        record.record(2)
        order = if (contentCode(record, 2uL, registryVersion) == 1uL) RowOrder.CANONICAL else RowOrder.UNORDERED
    }
    val count = record.uint(minimum = 1uL)
    if (record.offset != record.data.size) throw ContentError(WireReason.WRONG_LENGTH, record.offset)

    val decoder = Decoder(payload, 0) { reason, offset -> ContentError(reason, offset) }
    decoder.record(PAYLOAD_SIZES.getValue(frameType))
    if (frameType == EMPTY_GRAPHS) {
        val offset = decoder.offset
        val graphs = deltas(decoder)
        endOf(decoder)
        if (graphs.size.toULong() != count) throw ContentError(WireReason.INCONSISTENT_COUNTS, offset)
        return DecodedRows(frameType, graphs.map { EmptyGraphRow(it.clampTermId()) }, null, null)
    }

    val graphsAt = decoder.offset
    val graphRuns = readRuns(decoder) { graphOf(decoder, registryVersion) }
    var predicates: List<Pair<ULong, ULong>> = emptyList()
    val predicatesAt = decoder.offset
    if (frameType == QUADS) predicates = readRuns(decoder) { decoder.uint() }
    val columns = ArrayList<List<ULong>>()
    val columnOffsets = ArrayList<Long>()
    for (index in 0 until (if (frameType == ANNOTATIONS) 4 else 2)) {
        columnOffsets.add(decoder.offset)
        columns.add(deltas(decoder, minimum = if (index == 3) 1uL else 0uL))
    }
    endOf(decoder)

    if (sumOrNull(graphRuns.map { it.second }) != count) throw ContentError(WireReason.INCONSISTENT_COUNTS, graphsAt)
    for ((column, offset) in columns.zip(columnOffsets)) {
        if (column.size.toULong() != count) throw ContentError(WireReason.INCONSISTENT_COUNTS, offset)
    }
    if (frameType == QUADS && sumOrNull(predicates.map { it.second }) != count) {
        throw ContentError(WireReason.INCONSISTENT_COUNTS, predicatesAt)
    }

    val scopes = expand(graphRuns)
    val size = count.toInt()
    val parts = ArrayList<RowParts>(size)
    val rows = ArrayList<Row>(size)
    val expandedPredicates = if (frameType == QUADS) expand(predicates) else emptyList()
    for (index in 0 until size) {
        val graph = scopes[index]
        val graphId = graph?.clampTermId()
        when (frameType) {
            QUADS -> {
                rows.add(QuadRow(columns[1][index].clampTermId(), expandedPredicates[index].clampTermId(), columns[0][index].clampTermId(), graphId))
                parts.add(RowParts(frameType, graph, listOf(expandedPredicates[index], columns[0][index], columns[1][index])))
            }
            REIFIER_BINDINGS -> {
                rows.add(ReifierBindingRow(columns[0][index].clampTermId(), columns[1][index].clampTermId(), graphId))
                parts.add(RowParts(frameType, graph, listOf(columns[0][index], columns[1][index])))
            }
            else -> {
                rows.add(
                    AnnotationRow(
                        columns[3][index],
                        columns[0][index].clampTermId(),
                        columns[1][index].clampTermId(),
                        columns[2][index].clampTermId(),
                        graphId,
                    ),
                )
                parts.add(RowParts(frameType, graph, columns.map { it[index] }))
            }
        }
    }
    if (frameType == ANNOTATIONS && !distinctAnnotations(parts, options.writtenAlike)) {
        throw ContentError(WireReason.UNORDERED_OR_REPEATED, 0)
    }
    val earlier = previousRow(frameType, options.previous)
    val holds = if (order == RowOrder.CANONICAL) ascending(parts.map { rowKey(it) }, earlier?.let { rowKey(it) }) else null
    return DecodedRows(frameType, rows, order, holds)
}

private fun <T> runsOf(values: List<T>): List<Pair<T, Int>> {
    val runs = ArrayList<Pair<T, Int>>()
    for (value in values) {
        if (runs.isNotEmpty() && runs.last().first == value) {
            runs[runs.lastIndex] = value to runs.last().second + 1
        } else {
            runs.add(value to 1)
        }
    }
    return runs
}

private fun encodeDeltas(values: List<ULong>): List<Any> {
    val encoded = ArrayList<Any>(values.size)
    encoded.add(values[0])
    for (index in 1 until values.size) {
        val previous = values[index - 1]
        val current = values[index]
        encoded.add(if (current >= previous) current - previous else previous.toBig().subtract(current.toBig()).negate())
    }
    return encoded
}

/** A frame type, its content record and its decoded payload. */
class EncodedRows(val frameType: Int, val content: List<Any>, val payload: ByteArray)

/**
 * Returns a frame type, content record and decoded payload for one row type.
 * Throws [IllegalArgumentException] for no rows, mixed row types, a zero annotation count,
 * a repeated annotation key or, when `canonical`, rows that are not strictly ascending.
 */
fun encodeRows(
    rows: List<Row>,
    canonical: Boolean = false,
    previous: DecodedRows? = null,
    writtenAlike: TermIdentity = IDENTITY,
): EncodedRows {
    require(rows.isNotEmpty()) { "a row frame requires at least one row" }
    val frameType = rowParts(rows[0]).frameType
    val allParts = ArrayList<RowParts>(rows.size)
    for (row in rows) {
        val parts = rowParts(row)
        require(parts.frameType == frameType) { "a row frame cannot mix row types" }
        for (value in listOfNotNull(parts.graph) + parts.columns.take(if (parts.frameType == ANNOTATIONS) 3 else parts.columns.size)) {
            require(value <= Int.MAX_VALUE.toULong()) { "row values must be uint values" }
        }
        require(parts.frameType != ANNOTATIONS || parts.columns.last() != 0uL) { "an annotation count must be positive" }
        allParts.add(parts)
    }
    require(frameType != ANNOTATIONS || distinctAnnotations(allParts, writtenAlike)) {
        "an annotation frame cannot repeat an annotation key"
    }
    var earlier = previousRow(frameType, previous)
    if (frameType == EMPTY_GRAPHS && previous != null && previous.frameType == frameType) earlier = previous.rows.last()
    require(!canonical || ascending(allParts.map { rowKey(it) }, earlier?.let { rowKey(it) })) {
        "canonical rows must be strictly ascending"
    }

    val columns = allParts[0].columns.indices.map { column -> allParts.map { it.columns[column] }.toMutableList() }.toMutableList()
    if (frameType == EMPTY_GRAPHS) return EncodedRows(frameType, listOf(rows.size), CborOut.encode(listOf(encodeDeltas(columns[0]))))
    val payload: List<Any> =
        runsOf(allParts.map { it.graph }).map { (graph, count) -> listOf(if (graph == null) listOf(1) else listOf(2, graph), count) }
    val encoded = ArrayList<Any>()
    encoded.add(payload)
    if (frameType == QUADS) encoded.add(runsOf(columns.removeAt(0)).map { (value, count) -> listOf(value, count) })
    for (column in columns) encoded.add(encodeDeltas(column))
    return EncodedRows(frameType, listOf(if (canonical) 1 else 2, rows.size), CborOut.encode(encoded))
}
