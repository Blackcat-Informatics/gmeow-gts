// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.WireBytes

/** Canonical dictionary and row frames for the graph of a P3 fold. */

private const val TERMS_FRAME_BYTES = 1 shl 22
const val ROWS_PER_FRAME: Int = 1 shl 20
private const val RESTART_GROUP = 64uL
private const val LITERAL_REF_BYTES = 1 shl 20
private const val VALUE_REF_BYTES = 1 shl 19

/** An encoded frame: its frame type, its content record and its decoded payload. */
class EncodedFrame(val kind: ULong, val content: List<Any>, val payloadView: WireBytes) {
    constructor(kind: ULong, content: List<Any>, payload: ByteArray) : this(kind, content, WireBytes.of(payload))
    val payload: ByteArray get() = payloadView.toByteArray()
}

/** The canonical terms, rows and value octets of a fold, and the canonical id of each pool term. */
class CanonicalGraph(
    val termIds: Map<Int, Int>,
    val terms: List<WireTerm>,
    val rows: List<Row>,
    val valueOctets: List<WireBytes>,
) {
    /** Yields terms and row frames in canonical order for the segment writer. */
    fun frames(): Sequence<EncodedFrame> =
        sequence {
            var first = 0
            var used = 0L
            for ((index, term) in terms.withIndex()) {
                val weight = 8 + termTextLength(term)
                if (index > first && used + weight > TERMS_FRAME_BYTES) {
                    yield(termsFrame(terms.subList(first, index), first))
                    first = index
                    used = 0
                }
                used += weight
            }
            if (first < terms.size) yield(termsFrame(terms.subList(first, terms.size), first))
            var start = 0
            while (start < rows.size) {
                val frameType = rowParts(rows[start]).frameType
                var end = start
                while (end < rows.size && rowParts(rows[end]).frameType == frameType) end += 1
                for (batch in rows.subList(start, end).chunked(ROWS_PER_FRAME)) {
                    val encoded = encodeRows(batch, canonical = true)
                    yield(EncodedFrame(encoded.frameType.toULong(), encoded.content, encoded.payload))
                }
                start = end
            }
        }
}

private fun termsFrame(terms: List<WireTerm>, base: Int): EncodedFrame {
    val encoded = encodeTermsRecord(terms, base.toULong(), RESTART_GROUP, canonical = true)
    return EncodedFrame(1uL, encoded.content, encoded.payloadView)
}

private fun termTextLength(term: WireTerm): Long =
    when {
        term is IriTerm -> term.text.size.toLong()
        term is BlankTerm -> term.label.size.toLong()
        term is LiteralTerm && term.lexical is InlineText -> term.lexical.text.size
        term is TypedValueTerm && term.value is TypedValue -> CborOut.encodeView(valueRecord(term.value)).size
        else -> 0
    }

private fun reachable(pool: TermPool, roots: Sequence<Int>): LinkedHashMap<Int, Term> {
    val terms = LinkedHashMap<Int, Term>()
    val pending = ArrayList<Int>()
    for (root in roots) {
        pending.add(root)
        while (pending.isNotEmpty()) {
            val ref = pending.removeAt(pending.lastIndex)
            if (ref in terms) continue
            val term = pool.term(ref)
            terms[ref] = term
            if (term is Triple) {
                pending.add(term.subject)
                pending.add(term.predicate)
                pending.add(term.obj)
            }
        }
    }
    return terms
}

private fun rowTerms(rows: Iterable<Row>): Sequence<Int> =
    sequence {
        for (row in rows) yieldAll(requireNotNull(slots(row)).orderedTerms())
    }

/** Returns the terms reachable from the canonical dictionary's roots. */
fun dictionaryTerms(
    pool: TermPool,
    rows: Iterable<Row>,
    records: RecordFold,
    typedValues: Iterable<Int>,
): Map<Int, Term> =
    reachable(pool, rowTerms(rows) + namedRecordTerms(records) + typedValues.asSequence())

private fun reference(octets: WireBytes, values: MutableMap<ByteString, ValueReference>): ValueReference =
    values.getOrPut(ByteString(octets)) { ValueReference(unitDigest(octets), octets.size.toULong()) }

private fun literal(
    term: Term,
    value: TypedValue?,
    iris: Map<String, Int>,
    stored: MutableMap<ByteString, ValueReference>,
): WireTerm {
    if (value != null) {
        val octets = value.octetView()
        if (value.kind == 5 && octets != null) {
            if (octets.size >= VALUE_REF_BYTES) return TypedValueTerm(reference(octets, stored))
            return TypedValueTerm(TypedValue(5, octets.toByteArray()))
        }
        return TypedValueTerm(value)
    }
    val lexicalText = if (term is TypedLiteral) term.lexical else (term as LanguageLiteral).lexical
    val lexical = lexicalText.view
    val text: Lexical = if (lexical.size >= LITERAL_REF_BYTES) reference(lexical, stored) else InlineText(lexical.toByteArray())
    if (term is TypedLiteral) return LiteralTerm(text, datatype = iris.getValue(term.datatype))
    val language = term as LanguageLiteral
    return LiteralTerm(text, language = language.language, direction = language.direction)
}

private fun tripleLayers(terms: Map<Int, Term>): Map<Int, List<Pair<Int, Triple>>> {
    val layers = HashMap<Int, MutableList<Pair<Int, Triple>>>()
    val depths = HashMap<Int, Int>()
    // The fold interns all components before the triple that names them.
    for (ref in terms.keys.sorted()) {
        val term = terms.getValue(ref)
        if (term is Triple) {
            val depth = 1 + maxOf(depths[term.subject] ?: 0, depths[term.predicate] ?: 0, depths[term.obj] ?: 0)
            depths[ref] = depth
            layers.getOrPut(depth) { ArrayList() }.add(ref to term)
        }
    }
    return layers
}

private class Scalar(val key: OrderKey, val ref: Int, val wire: WireTerm)

private fun utf8Order(left: String, right: String): Int = compareByteArrays(left.toByteArray(Charsets.UTF_8), right.toByteArray(Charsets.UTF_8))

/** Builds dictionary and row frames using positions or the stored blank names. */
fun canonicalGraph(
    pool: TermPool,
    rows: Iterable<Row>,
    records: RecordFold,
    values: Iterable<Pair<Int, TypedValue>>,
    blankPositions: Map<Int, Int>?,
): CanonicalGraph {
    val originalRows = rows.toList()
    val typedValues = LinkedHashMap<Int, TypedValue>()
    for ((ref, value) in values) typedValues[ref] = value
    val terms = dictionaryTerms(pool, originalRows, records, typedValues.keys)

    val iriNames = HashSet<String>()
    for (term in terms.values) if (term is Iri) iriNames.add(term.text)
    for ((ref, term) in terms) if (term is TypedLiteral && ref !in typedValues) iriNames.add(term.datatype)
    val iris = LinkedHashMap<String, Int>()
    for ((ident, text) in iriNames.sortedWith(::utf8Order).withIndex()) iris[text] = ident
    val iriText = HashMap<Int, ByteArray>()
    for ((text, ident) in iris) iriText[ident] = text.toByteArray(Charsets.UTF_8)
    val ordered = ArrayList<WireTerm>()
    for (ident in 0 until iris.size) ordered.add(IriTerm(iriText.getValue(ident)))
    val ids = HashMap<Int, Int>()
    for ((ref, term) in terms) if (term is Iri) ids[ref] = iris.getValue(term.text)
    val stored = LinkedHashMap<ByteString, ValueReference>()
    val scalars = ArrayList<Scalar>()
    for ((ref, term) in terms) {
        val wire: WireTerm =
            if (term is Blank) {
                BlankTerm(if (blankPositions == null) term.label else CborOut.encode(blankPositions.getValue(ref)))
            } else if (term is TypedLiteral || term is LanguageLiteral) {
                literal(term, typedValues[ref], iris, stored)
            } else {
                continue
            }
        scalars.add(Scalar(requireNotNull(termOrderKey(wire, { iriText[it] }, 0)), ref, wire))
    }
    for (scalar in scalars.sortedWith { left, right -> compareOrderKeys(left.key, right.key) }) {
        ids[scalar.ref] = ordered.size
        ordered.add(scalar.wire)
    }

    val layers = tripleLayers(terms)
    for (depth in layers.keys.sorted()) {
        val triples =
            layers.getValue(depth).map { (ref, term) ->
                ref to TripleTerm(ids.getValue(term.subject), ids.getValue(term.predicate), ids.getValue(term.obj))
            }
        val sorted =
            triples.sortedWith(
                compareBy<Pair<Int, TripleTerm>> { it.second.subject }.thenBy { it.second.predicate }.thenBy { it.second.obj },
            )
        for ((ref, triple) in sorted) {
            ids[ref] = ordered.size
            ordered.add(triple)
        }
    }

    val sortedRows =
        originalRows.map { remapRow(it, ids::getValue) }.sortedWith { left, right ->
            val leftParts = rowParts(left)
            val rightParts = rowParts(right)
            val order = leftParts.frameType.compareTo(rightParts.frameType)
            if (order != 0) order else compareRowKeys(rowKey(leftParts), rowKey(rightParts))
        }
    val valueOctets = stored.keys.sortedWith { left, right -> compareByteArrays(stored.getValue(left).digest, stored.getValue(right).digest) }
    return CanonicalGraph(ids, ordered, sortedRows, valueOctets.map { it.view })
}
