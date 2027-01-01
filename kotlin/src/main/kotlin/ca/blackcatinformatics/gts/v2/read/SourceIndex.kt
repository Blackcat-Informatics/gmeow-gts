// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.WireBytes
import java.math.BigInteger
import java.security.MessageDigest
import java.util.Arrays

/** P5 4.7 source indexes: the admission of the content record and payload (P5-23g) and the comparison at R19 (P5-23h). */

private const val LAST_FAMILY = 6uL
private const val LAST_REVISION = 1uL
private const val LAST_LAW = 2uL
private const val TYPED_VALUE_FAMILY = 6uL
private const val KEY_SIZE = 32
private const val TYPED_KEY_SIZE = 17

private const val BINDING_FAMILY = 1uL
private const val STATEMENT_FAMILY = 2uL
private const val SUPPRESSION_FAMILY = 3uL
private const val ADJACENCY_FAMILY = 4uL
private const val DICTIONARY_FAMILY = 5uL
private const val SEALED_TYPE = 18uL
private const val LAST_KNOWN_TYPE = 26uL
private const val INT_KIND = 3
private const val ORDERED_SIZE = 16
private const val SECONDS_SIZE = 12
private const val NANOSECONDS_SIZE = 4

// The frame types whose records give the keys of each family (P5-23h, revision 1).
private val SOURCES: Map<ULong, Set<ULong>> =
    mapOf(
        BINDING_FAMILY to setOf(6uL, 9uL, 10uL, 12uL, 13uL),
        STATEMENT_FAMILY to setOf(3uL, 4uL),
        SUPPRESSION_FAMILY to setOf(7uL),
        ADJACENCY_FAMILY to setOf(2uL, 3uL, 4uL, 5uL),
        DICTIONARY_FAMILY to setOf(1uL),
        TYPED_VALUE_FAMILY to setOf(1uL),
    )
private val TWO_TO_64: BigInteger = BigInteger.ONE.shiftLeft(64)
private val RESIDUAL_KEY: ByteKey = ByteKey(digestOf(emptyList<Any>()))
private val ORDERED_RESIDUAL_KEY: ByteKey = ByteKey(ByteArray(TYPED_KEY_SIZE))
private val REIFIES: ByteArray by lazy { digestOf(listOf(1, "http://www.w3.org/1999/02/22-rdf-syntax-ns#reifies")) }

/** One admitted index with the verdict of its comparison. */
class SourceIndex internal constructor(val segment: Int, val position: Int, val status: SummaryVerdict)

private data class Posting(val key: ByteKey, val position: ULong, val ordinal: ULong)

internal class IndexClaim(val family: ULong, val first: ULong, val count: ULong)

/** The decoded records of one ordinary frame, by reference; `available` when it is folded and no lost item stands before it. */
private class SourceFrame(val frameType: ULong?, val records: Any?, val nextId: BigInteger, val hiddenBefore: ULong, val available: Boolean)

/** A term of an occurrence cannot be determined, or depends on a value reference or is foreign. */
private class Underivable(val residual: Boolean) : RuntimeException(null, null, false, false)

private fun known(frameType: ULong?): Boolean = frameType != null && frameType != SEALED_TYPE && frameType in 1uL..LAST_KNOWN_TYPE

/**
 * Admits the source indexes of one segment and compares each as it arrives. The dictionary, the term digests and the
 * residual flags are those of the segment's summary store (P7 3.8).
 */
internal class SourceStore(private val segment: Int, private val terms: SummaryStore) {
    val indexes = ArrayList<SourceIndex>()
    private val frames = ArrayList<SourceFrame>()
    private val ends = HashMap<ULong, ULong>()
    private var blocked = false

    /** Advances one ordinary position, after the summary store has done so. */
    fun observe(frameType: ULong?, records: Any?, hiddenBefore: ULong, folded: Boolean, lost: Boolean) {
        if (!known(frameType) || lost) blocked = true
        frames.add(SourceFrame(frameType, records, terms.nextId, hiddenBefore, folded && !lost))
    }

    /** Checks and compares one index; throws [ContentError] or [UnknownContentCode] on an admission fault. */
    fun admit(position: Int, content: WireBytes, payload: WireBytes, newer: Boolean): SourceIndex {
        val claim = admitSourceIndex(content, payload, frames.size.toULong(), ends, newer)
        val index = SourceIndex(segment, position, compare(claim, payload))
        indexes.add(index)
        return index
    }

    private fun compare(claim: IndexClaim, payload: WireBytes): SummaryVerdict {
        val derived = HashSet<Posting>()
        // The frames and the occurrences whose keys cannot be determined.
        val opaque = HashSet<ULong>()
        val unknown = HashSet<Pair<ULong, ULong>>()
        for (at in claim.first until claim.first + claim.count) {
            val frame = frames[at.toInt()]
            // A frame of a type that gives the family no occurrence proves a posting at its position false, folded or not.
            val read =
                known(frame.frameType) &&
                    (frame.frameType !in SOURCES.getValue(claim.family) ||
                        frame.available && occurrences(claim.family, frame) { ordinal, keys ->
                            if (keys == null) unknown.add(at to ordinal) else keys.forEach { derived.add(Posting(it, at, ordinal)) }
                        })
            if (!read) opaque.add(at)
        }
        var matched = 0
        var extra = false
        forEachPosting(payload) { posting ->
            if (posting in derived) {
                matched += 1
            } else if (posting.position !in opaque && (posting.position to posting.ordinal) !in unknown) {
                extra = true
            }
        }
        return when {
            extra || matched != derived.size -> SummaryVerdict.CONTRADICTED
            blocked || opaque.isNotEmpty() || unknown.isNotEmpty() -> SummaryVerdict.UNVERIFIED
            else -> SummaryVerdict.VERIFIED
        }
    }

    /** Gives each ordinal of a frame with its keys, null when they cannot be determined; false for a frame that is not read. */
    private fun occurrences(family: ULong, frame: SourceFrame, emit: (ULong, List<ByteKey>?) -> Unit): Boolean {
        when (val records = frame.records) {
            is MemberContent -> declarations(listOf(records.member), emit)
            is PackContent -> declarations(records.members, emit)
            is ExternalBlob -> emit(0uL, listOf(declaration(records.name.algorithm, records.name.digest.bytes)))
            is DecodedTerms -> definitions(family, records, emit)
            is DecodedRows -> records.rows.forEachIndexed { ordinal, row -> emit(ordinal.toULong(), derive { rowKeys(family, row, frame) }) }
            is List<*> -> records.forEachIndexed { ordinal, entry -> emit(ordinal.toULong(), derive { entryKeys(entry, frame) }) }
            else -> return false
        }
        return true
    }

    private fun derive(keys: () -> List<ByteKey>): List<ByteKey>? =
        try {
            keys()
        } catch (error: Underivable) {
            if (error.residual) listOf(RESIDUAL_KEY) else null
        }

    private fun key(vararg parts: Any): ByteKey = ByteKey(digestOf(parts.asList()))

    private fun declaration(algorithm: ULong, digest: ByteArray): ByteKey = key("decl", listOf(algorithm, digest))

    // A pack member keeps its index as its ordinal; chunk and value members declare no blob.
    private fun declarations(members: List<PackMember>, emit: (ULong, List<ByteKey>?) -> Unit) {
        members.forEachIndexed { ordinal, member ->
            if (member.kind == MemberKind.BLOB || member.kind == MemberKind.RECIPE) {
                emit(ordinal.toULong(), listOf(declaration(1uL, member.digest)))
            }
        }
    }

    private fun definitions(family: ULong, batch: DecodedTerms, emit: (ULong, List<ByteKey>?) -> Unit) {
        batch.terms.forEachIndexed { index, wire ->
            val ordinal = index.toULong()
            if (family == TYPED_VALUE_FAMILY) {
                if (wire is TypedValueTerm) {
                    val value = wire.value
                    emit(ordinal, listOf(if (value is TypedValue) orderedKey(value) else ORDERED_RESIDUAL_KEY))
                }
            } else {
                val id = batch.idBase.toLong() + index
                emit(ordinal, if (terms.residual(id)) listOf(RESIDUAL_KEY) else definitionKeys(id.toInt(), wire))
            }
        }
    }

    private fun definitionKeys(id: Int, wire: WireTerm): List<ByteKey>? {
        val ref = terms.resolvedId(id) ?: return null
        val own = key("def", terms.digest(ref))
        return if (wire is TripleTerm) listOf(own) + parts(ref) else listOf(own)
    }

    private fun parts(ref: Int): List<ByteKey> {
        val triple = terms.term(ref) as? Triple ?: throw Underivable(false)
        return listOf(triple.subject, triple.predicate, triple.obj).mapIndexed { index, part -> key("part", index, terms.digest(part)) }
    }

    /** Resolves the terms of one occurrence; the residual rule decides before resolution. */
    private fun resolve(ids: List<ULong>, frame: SourceFrame): List<Int> {
        if (ids.any { it.toBig() >= frame.nextId }) throw Underivable(false)
        if (ids.any { terms.residual(it.toLong()) }) throw Underivable(true)
        return ids.map { terms.valueAt(it.clampTermId(), frame.hiddenBefore) ?: throw Underivable(false) }
    }

    /** The digests of a row's terms and of its graph, empty for the default graph. */
    private fun rowTerms(frame: SourceFrame, graph: Int?, vararg ids: Int): Pair<List<Int>, ByteArray> {
        val named = if (graph == null) ids.asList() else ids.asList() + graph
        val refs = resolve(named.map { it.toULong() }, frame)
        return if (graph == null) refs to ByteArray(0) else refs.dropLast(1) to terms.digest(refs.last())
    }

    private fun rowKeys(family: ULong, row: Row, frame: SourceFrame): List<ByteKey> =
        if (family == STATEMENT_FAMILY) statementKeys(row, frame) else adjacencyKeys(row, frame)

    private fun statementKeys(row: Row, frame: SourceFrame): List<ByteKey> =
        when (row) {
            is AnnotationRow -> {
                val (refs, graph) = rowTerms(frame, row.graph, row.reifier, row.predicate, row.obj)
                listOf(key("r", graph, terms.digest(refs[0])), key("ap", terms.digest(refs[1])), key("ao", terms.digest(refs[2])))
            }
            is ReifierBindingRow -> {
                val (refs, graph) = rowTerms(frame, row.graph, row.reifier, row.triple)
                listOf(key("r", graph, terms.digest(refs[0])), key("target", terms.digest(refs[1]))) + parts(refs[1])
            }
            else -> throw Underivable(false)
        }

    private fun adjacencyKeys(row: Row, frame: SourceFrame): List<ByteKey> =
        when (row) {
            is EmptyGraphRow -> listOf(key("empty", terms.digest(rowTerms(frame, null, row.graph).first[0])))
            is QuadRow -> {
                val (refs, graph) = rowTerms(frame, row.graph, row.subject, row.obj, row.predicate)
                edges(graph, terms.digest(refs[0]), terms.digest(refs[2]), terms.digest(refs[1]))
            }
            is AnnotationRow -> {
                val (refs, graph) = rowTerms(frame, row.graph, row.reifier, row.obj, row.predicate)
                edges(graph, terms.digest(refs[0]), terms.digest(refs[2]), terms.digest(refs[1]))
            }
            is ReifierBindingRow -> {
                val (refs, graph) = rowTerms(frame, row.graph, row.reifier, row.triple)
                edges(graph, terms.digest(refs[0]), REIFIES, terms.digest(refs[1]))
            }
        }

    private fun edges(graph: ByteArray, subject: ByteArray, predicate: ByteArray, obj: ByteArray): List<ByteKey> =
        listOf(key("out", graph, predicate, subject), key("in", graph, predicate, obj), key("pred", graph, predicate))

    private fun entryKeys(entry: Any?, frame: SourceFrame): List<ByteKey> =
        when (entry) {
            is Binding -> listOf(key("term", leaves(listOf(entry.term), frame)[0]), key("ref", referent(entry.referent)))
            is SuppressionEntry -> listOf(key("hide", listOf(entry.kind.code, suppressionBody(entry.target, frame))))
            else -> throw Underivable(false)
        }

    /** The digests of the leaves of one entry; a blank pair or a triple leaf is residual. */
    private fun leaves(entry: List<Leaf>, frame: SourceFrame): List<ByteArray> {
        val ids = entry.map { (it[0] as? TermId)?.id ?: throw Underivable(true) }
        return resolve(ids, frame).map { terms.digest(it) }
    }

    /** The target of a suppression entry with each leaf replaced by the digest of its term. */
    private fun suppressionBody(target: SuppressionTarget, frame: SourceFrame): Any =
        when (target) {
            is LineTarget -> {
                val digests = leaves(target.terms + listOfNotNull(target.graph), frame)
                digests.take(target.terms.size) + listOf(if (target.graph == null) listOf(1) else listOf(2, digests.last()))
            }
            is BlobReference -> listOf(target.algorithm, target.digest.bytes)
            is Binding -> listOf(leaves(listOf(target.term), frame)[0], referent(target.referent))
            is LeafTarget -> leaves(listOf(target.leaf), frame)[0]
        }

    private fun referent(referent: Referent): List<Any> =
        when (referent) {
            is BlobReference -> listOf(1, listOf(referent.algorithm, referent.digest.bytes))
            is FrameReference -> listOf(2, referent.identifier.bytes)
            is StateReference -> listOf(3, referent.identifier.bytes)
        }
}

/** The kind byte and the 16-byte body of a typed value (P5-23h). */
private fun orderedKey(value: TypedValue): ByteKey {
    val body =
        when (val held = value.value) {
            is TimeValue -> fixed(BigInteger.valueOf(held.seconds) + TWO_TO_64, SECONDS_SIZE) +
                fixed(held.nanoseconds.toBigInteger(), NANOSECONDS_SIZE)
            is Boolean -> fixed(if (held) BigInteger.ONE else BigInteger.ZERO, ORDERED_SIZE)
            is ULong -> fixed(held.toBig(), ORDERED_SIZE)
            is BigInteger -> fixed(if (value.kind == INT_KIND) held + TWO_TO_64 else held, ORDERED_SIZE)
            else -> {
                val octets = checkNotNull(value.octetView()).toByteArray()
                MessageDigest.getInstance("SHA-256").digest(octets).copyOf(ORDERED_SIZE)
            }
        }
    return ByteKey(byteArrayOf(value.kind.toByte()) + body)
}

private fun fixed(value: BigInteger, size: Int): ByteArray {
    val octets = value.toByteArray()
    return ByteArray(size) { at -> octets.getOrElse(octets.size - size + at) { 0 } }
}

/** Streams the postings of an admitted payload. */
private fun forEachPosting(payload: WireBytes, take: (Posting) -> Unit) {
    val decoder = Decoder(payload, 0, ::ContentError)
    var groups = decoder.array()
    while (groups > 0uL) {
        groups -= 1uL
        decoder.record(5)
        val key = ByteKey(decoder.byteView().toByteArray())
        val position = decoder.uint()
        val base = decoder.uint()
        if (decoder.boolean()) {
            val bitmap = decoder.byteView()
            for (at in 0 until bitmap.size) {
                for (bit in 0 until 8) {
                    if (bitmap.octet(at) and (1 shl bit) != 0) take(Posting(key, position, base + at.toULong() * 8uL + bit.toULong()))
                }
            }
        } else {
            var ordinal = base
            take(Posting(key, position, ordinal))
            var remaining = decoder.array()
            while (remaining > 0uL) {
                remaining -= 1uL
                ordinal += decoder.uint()
                take(Posting(key, position, ordinal))
            }
        }
    }
}

/**
 * Admits the index that stands after `ordinary` ordinary frames. `ends` holds the exclusive end of the admitted
 * intervals of each family in the segment, and only a successful admission advances it. Throws [ContentError], or
 * [UnknownContentCode] for a code above the registry in a segment `newer` than the reader.
 */
internal fun admitSourceIndex(content: WireBytes, payload: WireBytes, ordinary: ULong, ends: MutableMap<ULong, ULong>, newer: Boolean): IndexClaim {
    val decoder = Decoder(content, 0, ::ContentError)
    decoder.record(5)
    val family = contentCode(decoder, LAST_FAMILY, newer)
    contentCode(decoder, LAST_REVISION, newer)
    contentCode(decoder, LAST_LAW, newer)
    val first = decoder.uint()
    val count = decoder.uint()
    if (count == 0uL || first > ordinary || count > ordinary - first) throw ContentError(WireReason.OUT_OF_RANGE, 0)
    if (first < (ends[family] ?: 0uL)) throw ContentError(WireReason.UNORDERED_OR_REPEATED, 0)
    checkSourceGroups(payload, if (family == TYPED_VALUE_FAMILY) TYPED_KEY_SIZE else KEY_SIZE, first, count)
    ends[family] = first + count
    return IndexClaim(family, first, count)
}

private fun checkSourceGroups(payload: WireBytes, keySize: Int, first: ULong, count: ULong) {
    val decoder = Decoder(payload, 0, ::ContentError)
    var previousKey: ByteArray? = null
    var previousPosition = 0uL
    var remaining = decoder.array()
    while (remaining > 0uL) {
        remaining -= 1uL
        decoder.record(5)
        val key = decoder.bytes(keySize)
        val positionAt = decoder.offset
        val position = decoder.uint()
        if (position < first || position - first >= count) decoder.fail(WireReason.OUT_OF_RANGE, positionAt)
        val earlier = previousKey
        if (earlier != null) {
            val order = Arrays.compareUnsigned(earlier, key)
            if (order > 0 || (order == 0 && previousPosition >= position)) decoder.fail(WireReason.UNORDERED_OR_REPEATED, positionAt)
        }
        previousKey = key
        previousPosition = position
        val base = decoder.uint()
        if (decoder.boolean()) checkBitmap(decoder, base) else checkDifferences(decoder, base)
    }
    if (decoder.offset != payload.size) decoder.fail(WireReason.WRONG_LENGTH, decoder.offset)
}

/** The sparse form: positive differences after `base`, written only when the bitmap is not shorter. */
private fun checkDifferences(decoder: Decoder, base: ULong) {
    val start = decoder.offset
    var remaining = decoder.array()
    var size = shortestHeadSize(remaining).toULong()
    var last = base
    while (remaining > 0uL) {
        remaining -= 1uL
        val at = decoder.offset
        val difference = decoder.uint()
        if (difference == 0uL) decoder.fail(WireReason.UNORDERED_OR_REPEATED, at)
        if (difference > ULong.MAX_VALUE - last) decoder.fail(WireReason.OUT_OF_RANGE, at)
        last += difference
        size += shortestHeadSize(difference).toULong()
    }
    val bitmap = (last - base) / 8uL + 1uL
    if (shortestHeadSize(bitmap).toULong() + bitmap < size) decoder.fail(WireReason.NOT_DETERMINISTIC, start)
}

/** The dense form: bit `j` names `base + j`; bit zero is set, the last byte is not zero and the list is longer. */
private fun checkBitmap(decoder: Decoder, base: ULong) {
    val start = decoder.offset
    val bitmap = decoder.byteView()
    if (bitmap.size == 0L || bitmap.octet(0) and 1 == 0 || bitmap.octet(bitmap.size - 1) == 0) {
        decoder.fail(WireReason.NOT_DETERMINISTIC, start)
    }
    var ordinals = 0uL
    var differences = 0uL
    var last = base
    for (at in 0 until bitmap.size) {
        val byte = bitmap.octet(at)
        for (bit in 0 until 8) {
            if (byte and (1 shl bit) == 0) continue
            val offset = at.toULong() * 8uL + bit.toULong()
            if (offset > ULong.MAX_VALUE - base) decoder.fail(WireReason.OUT_OF_RANGE, start)
            val ordinal = base + offset
            if (ordinals > 0uL) differences += shortestHeadSize(ordinal - last).toULong()
            ordinals += 1uL
            last = ordinal
        }
    }
    val length = bitmap.size.toULong()
    val list = differences + shortestHeadSize(ordinals - 1uL).toULong()
    if (shortestHeadSize(length).toULong() + length >= list) decoder.fail(WireReason.NOT_DETERMINISTIC, start)
}
