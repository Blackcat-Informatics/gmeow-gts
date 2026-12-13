// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import java.math.BigInteger

/** Read and project a first-generation file as the typed source fold of P9. */

private const val SOURCE_CONTEXT = "gts2 source bytes"
private const val STREAM_DIGEST = "https://w3id.org/gts/stream#digest"
private val TWO_64: BigInteger = BigInteger.ONE.shiftLeft(64)

/** Why a conversion stopped without a result (P9 section 6). */
enum class ConversionReason {
    SOURCE_DAMAGED,
    SOURCE_NOT_DECODABLE,
    UNREPRESENTABLE_TERM,
    UNREPRESENTABLE_FRAME,
    SOURCE_NOT_DETERMINISTIC,
    SOURCE_EXCEEDS_CAPACITY,
    CONTENT_MISMATCH,
    ;

    val text: String get() = name.lowercase()
}

/** The outcome of folding a source: a [FoldedSource] or a [ConversionStop]. */
sealed interface FoldResult

/** The outcome of preparing a conversion: a [ConversionCandidate] or a [ConversionStop]. */
sealed interface PrepareResult

/** The outcome of a conversion that was not refused or cancelled. */
sealed interface ConversionResult

/** A conversion that stopped with a reason and the offset of the source item that caused it. */
data class ConversionStop(val reason: ConversionReason, val offset: Int) : FoldResult, PrepareResult, ConversionResult

@Suppress("LongParameterList")
class FoldedSource(
    val digest: ByteArray,
    val segments: Int,
    val signatures: Int,
    val terms: TermPool,
    val lines: LineResult,
    val records: RecordFold,
    val blobs: BlobSet,
    val declarations: List<BlobDeclaration>,
    val values: Set<Pair<Int, TypedValue>>,
    val conversionGraph: Int,
    val sourceVisibility: SourceVisibility,
) : FoldResult {
    /** Applies P9's visibility comparison once the candidate digests agree. */
    fun visibilityStop(): ConversionStop? {
        if (sourceVisibility.agrees(lines.lines, records, conversionGraph)) return null
        // The admitted term forms preserve source value equality. A mismatch within this domain
        // has no source term entry with a shared image.
        return ConversionStop(ConversionReason.UNREPRESENTABLE_TERM, 0)
    }
}

private fun stopReason(rule: Int): ConversionReason =
    when {
        rule == 0 -> ConversionReason.SOURCE_EXCEEDS_CAPACITY
        rule <= 6 -> ConversionReason.SOURCE_DAMAGED
        rule <= 8 -> ConversionReason.SOURCE_NOT_DECODABLE
        rule <= 11 -> ConversionReason.UNREPRESENTABLE_TERM
        else -> ConversionReason.UNREPRESENTABLE_FRAME
    }

private fun fieldsOf(item: Value): Map<String, Value> {
    val result = LinkedHashMap<String, Value>()
    if (item is MapValue) for ((key, value) in item.entries) if (key is TextValue) result[key.text] = value
    return result
}

private fun digestLiteral(data: ByteArray): String = "blake3:" + legacyBlake3(data).joinToString("") { "%02x".format(it) }

private class Footer(val count: BigInteger, val offset: Int, val valid: Boolean)

/** Tracks the last observed footer and the first unannounced inline blob. */
private class Layout(val headerOffset: Int, var previous: Value) {
    private val announced = HashSet<ByteKey>()
    private var firstUnannounced: Pair<Int, Int>? = null
    private var footer: Footer? = null
    private var coveredUnannounced: Int? = null

    fun observe(item: SourceItem, ordinal: Int, identifier: Value, rows: List<Row>, terms: TermPool) {
        val before = previous
        previous = identifier
        if (!item.idHolds) return
        val offset = item.boundary.offset
        for (row in rows) {
            if (row is QuadRow && terms.term(row.predicate) == Iri(STREAM_DIGEST)) {
                when (val obj = terms.term(row.obj)) {
                    is Iri -> announced.add(obj.octets)
                    is TypedLiteral -> announced.add(obj.lexical)
                    is LanguageLiteral -> announced.add(obj.lexical)
                    else -> Unit
                }
            }
        }
        val payload = item.payload
        if (item.kind == "blob" && payload is BytesValue && firstUnannounced == null && ByteKey(digestLiteral(payload.bytes).encodeToByteArray()) !in announced) {
            firstUnannounced = (ordinal + 1) to offset
        }
        if (item.kind == "index" && (item.rule == null || item.rule == 3)) {
            val fields = fieldsOf(payload)
            val count = (fields["count"] as? IntValue)?.value
            val head = fields["head"]
            if (count != null && count.signum() >= 0 && count < TWO_64 && head is BytesValue && head.bytes.size == 32) {
                val valid = count.signum() > 0 && count == BigInteger.valueOf(ordinal.toLong()) && head == before
                footer = Footer(count, offset, valid)
                val unseen = firstUnannounced
                if (valid && unseen != null && BigInteger.valueOf(unseen.first.toLong()) <= count) coveredUnannounced = unseen.second
            }
        }
    }

    fun failure(complete: Boolean): Int? {
        if (!complete) return coveredUnannounced
        val last = footer ?: return headerOffset
        val unseen = firstUnannounced
        if (unseen != null && BigInteger.valueOf(unseen.first.toLong()) <= last.count) return unseen.second
        return if (last.valid) null else last.offset
    }
}

private class SegmentState(val ordinal: Int, val node: Int, val rdf: ConversionSegment, val layout: Layout?) {
    val metadata = LinkedHashMap<String, Pair<Value, Int>>()
    var frameCount = 0
}

private fun headerRule(header: MapValue): Int? {
    val fields = fieldsOf(header)
    val catalog = fields["cat"]
    check(catalog is MapValue) { "a valid source header carries a codec catalogue" }
    val text = listOf(fields["prof"] ?: TextValue("generic"), fields["layout"] ?: TextValue(""))
    val carried = listOf(fields["meta"], extensions(header, HEADER_FIELDS), catalogExtensions(catalog))
    if (text.any { it is InvalidText } || carried.any { it != null && containsInvalidText(it) }) return 9
    if (text.any { it !is TextValue }) return 14
    return null
}

private class SourceFold {
    val terms = TermPool()
    val lines = LineFold()
    val graph = ConversionGraph(terms)
    val blobs = ConversionBlobs()
    val suppression = ConversionSuppression(blobs)
    var segment: SegmentState? = null
    var segments = 0
    var signatures = 0
    private var stop: Pair<Int, Int>? = null
    private val blobOffsets = HashMap<RecordLocation, Int>()

    fun note(offset: Int, rule: Int) {
        val current = stop
        if (current == null || offset < current.first || (offset == current.first && rule < current.second)) stop = offset to rule
    }

    fun finishSegment(complete: Boolean) {
        val current = segment ?: return
        val failed = current.layout?.failure(complete)
        if (failed != null) note(failed, 3)
        if (!complete) return
        for ((value, offset) in current.metadata.values) if (containsInvalidText(value)) note(offset, 9)
        if (stop == null) {
            graph.addSegmentMetadata(current.node, MapValue(current.metadata.map { (key, entry) -> TextValue(key) to entry.first }))
        }
    }

    fun addHeader(item: SourceItem) {
        finishSegment(true)
        val envelope = item.envelope
        val fields = fieldsOf(envelope)
        val offset = item.boundary.offset
        val rule = if (item.rule == 1) 1 else headerRule(envelope)
        if (rule != null) note(offset, rule)
        val layout = if (fields["layout"] == TextValue("streamable") && item.rule != 1) Layout(offset, fields["id"] ?: NullValue) else null
        segment =
            SegmentState(
                segments,
                if (rule == null) graph.addSegment(segments, envelope) else 0,
                ConversionSegment(terms, lines, segments),
                layout,
            )
        segments += 1
    }

    private fun metadata(state: SegmentState, value: Value, offset: Int) {
        if (value !is MapValue) {
            note(offset, 14)
            return
        }
        for ((key, child) in value.entries) {
            if (key is TextValue) state.metadata[key.text] = child to offset else note(offset, if (key is InvalidText) 9 else 14)
        }
    }

    private fun holdOnlyDigests(item: SourceItem, kind: String) {
        when (kind) {
            "blob" -> blobs.holdDigest(fieldsOf(fieldsOf(item.envelope)["pub"] ?: NullValue)["digest"])
            "snapshot" -> {
                val entries = fieldsOf(item.payload)["blobs"]
                if (entries is MapValue) for ((key, _) in entries.entries) blobs.holdDigest(key)
            }
            "suppress" -> suppression.holdDigests(item.payload)
        }
    }

    fun addFrame(item: SourceItem, state: SegmentState, kind: String) {
        val fields = fieldsOf(item.envelope)
        if ("sig" in fields) signatures += 1
        val identifier = fields["id"] ?: NullValue
        val ordinal = state.frameCount
        state.frameCount += 1
        val offset = item.boundary.offset
        val location = RecordLocation(state.ordinal, ordinal)
        var rows: List<Row> = emptyList()
        var notes: List<TermNote> = emptyList()
        if (!item.idHolds || item.rule == 7 || item.rule == 12) {
            holdOnlyDigests(item, kind)
        } else {
            if (kind == "blob" || kind == "snapshot") {
                val here = BlobLocation(state.ordinal, ordinal)
                blobOffsets[location] = offset
                if (kind == "blob") blobs.addFrame(item.envelope, item.payload, here) else blobs.addSnapshot(item.payload, here)
            }
            if (kind == "meta") {
                metadata(state, item.payload, offset)
            } else if (kind == "snapshot") {
                val snapshot = fieldsOf(item.payload)
                val meta = snapshot["meta"]
                if (meta != null) metadata(state, meta, offset)
            }
            try {
                val rdfKind = RdfFrameType.of(kind)
                if (rdfKind != null) {
                    val contribution = state.rdf.addFrame(rdfKind, ordinal, item.payload, item.envelope)
                    rows = contribution.rows
                    notes = contribution.notes
                } else if (kind == "suppress") {
                    suppression.addDirective(state.node, ordinal, state.rdf, item.payload, item.envelope)
                }
            } catch (error: RdfSourceError) {
                note(offset, error.rule)
            } catch (error: SuppressionSourceError) {
                note(offset, error.rule)
            }
            try {
                graph.addFrame(state.node, ordinal, item, notes)
            } catch (_: InvalidCarriedText) {
                note(offset, 9)
            }
        }
        if (identifier is BytesValue) suppression.addFrame(identifier.bytes, location, rows)
        state.layout?.observe(item, ordinal, identifier, rows, terms)
    }

    private fun blobFailure(error: BlobSourceError) {
        val where = RecordLocation(error.location.segment, error.location.position)
        note(checkNotNull(blobOffsets[where]), error.rule)
    }

    private fun stopped(): ConversionStop {
        val (offset, rule) = checkNotNull(stop)
        return ConversionStop(stopReason(rule), offset)
    }

    fun result(digest: ByteArray, complete: Boolean): FoldResult {
        if (!complete) {
            blobs.itemFailure?.let { blobFailure(it) }
            return stopped()
        }
        val binary =
            try {
                blobs.project(graph)
            } catch (error: BlobSourceError) {
                blobFailure(error)
                return stopped()
            }
        if (stop != null) return stopped()
        val rawLines = lines.result()
        val records = suppression.project(graph, rawLines.lines, binary)
        val union = LinkedHashSet<Row>(rawLines.lines)
        union.addAll(graph.rows)
        return FoldedSource(
            digest,
            segments,
            signatures,
            terms,
            LineResult(union, rawLines.heldRows, rawLines.widthRefused),
            records,
            blobSet(binary.declarations),
            binary.declarations,
            LinkedHashSet(graph.values.entries.map { it.key to it.value }),
            graph.dataset,
            suppression.sourceVisibility(graph, rawLines.lines, binary),
        )
    }
}

/** Compares two source reads before judging their ordered item observations. */
fun foldSource(read: () -> ByteArray, capacity: SourceCapacity = SourceCapacity()): FoldResult {
    val first = read().copyOf()
    val second = read()
    val digest = contextDigest(SOURCE_CONTEXT, first)
    if (!digest.contentEquals(contextDigest(SOURCE_CONTEXT, second))) return ConversionStop(ConversionReason.SOURCE_NOT_DETERMINISTIC, 0)
    val before = sourceBoundaries(first).iterator()
    val after = sourceBoundaries(second).iterator()
    while (before.hasNext() || after.hasNext()) {
        if (!before.hasNext() || !after.hasNext()) return ConversionStop(ConversionReason.SOURCE_NOT_DETERMINISTIC, 0)
        val a = before.next()
        val b = after.next()
        if (a.offset != b.offset || a.end != b.end) return ConversionStop(ConversionReason.SOURCE_NOT_DETERMINISTIC, 0)
    }
    val fold = SourceFold()
    var complete = true
    for (item in readSourceItems(second, capacity)) {
        val offset = item.boundary.offset
        if (item.exceedsCapacity) {
            fold.note(offset, 0)
            complete = false
            break
        }
        if (item.rule != null) fold.note(offset, item.rule)
        val current = fold.segment
        if (item.header) {
            fold.addHeader(item)
        } else if (item.kind != null && current != null) {
            fold.addFrame(item, current, item.kind)
        }
    }
    fold.finishSegment(complete)
    return fold.result(digest, complete)
}
