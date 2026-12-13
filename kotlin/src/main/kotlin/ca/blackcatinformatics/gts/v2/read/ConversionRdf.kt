// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import java.math.BigInteger

/** Map legacy RDF terms, rows, and snapshot dictionaries for P9 conversion. */

private const val STRING_DATATYPE = "http://www.w3.org/2001/XMLSchema#string"
private const val RDF_NAMESPACE = "http://www.w3.org/1999/02/22-rdf-syntax-ns#"
private val TERM_FIELDS =
    listOf(
        setOf("k", "v"),
        setOf("k", "v", "l", "dt", "dir"),
        setOf("k", "v"),
        setOf("k", "tt"),
    )

/** The frame types whose payload carries RDF. */
enum class RdfFrameType {
    TERMS,
    QUADS,
    REIFIES,
    ANNOT,
    SNAPSHOT,
    ;

    val text: String get() = name.lowercase()

    companion object {
        /** Returns the RDF frame type named `text`, or null for any other frame type. */
        fun of(text: String): RdfFrameType? = entries.firstOrNull { it.text == text }
    }
}

/** The three frame types that carry rows, and the width of their rows without a graph. */
enum class RowKind(val width: Int) {
    QUADS(3),
    REIFIES(4),
    ANNOT(3),
}

/** One of the P9 item rules (5, 8, 9, 10 or 13) that judges a source RDF field. */
class RdfSourceError(val rule: Int, detail: String) : RuntimeException(detail)

data class TermNote(val index: Int, val term: Int, val keys: MapValue)

data class RdfContribution(val rows: List<Row>, val notes: List<TermNote>)

private fun fieldsOf(value: Value): Map<String, Value> {
    val result = LinkedHashMap<String, Value>()
    if (value is MapValue) {
        for ((key, field) in value.entries) if (key is TextValue) result[key.text] = field
    }
    return result
}

private fun integer(value: Value?): BigInteger? = (value as? IntValue)?.value

private fun termReferenceValues(fields: Map<String, Value>): List<Value> {
    val kind = integer(fields["k"])
    if (kind == BigInteger.ONE && "dt" in fields) return listOf(fields.getValue("dt"))
    val triple = fields["tt"]
    if (kind == BigInteger.valueOf(3) && triple is ListValue) return triple.items
    return emptyList()
}

private fun text(value: Value?): String {
    if (value !is TextValue) throw RdfSourceError(9, "source term field must be valid UTF-8 text")
    return value.text
}

private fun integerIds(values: List<Value>): List<Int> =
    values.map { value ->
        val id = integer(value) ?: throw RdfSourceError(9, "source term ID must be an integer")
        // Reference checking has bounded every integer ID before any term is mapped.
        id.toInt()
    }

private fun blankLabel(value: Value, anonymous: Int, snapshot: Int?): ByteArray {
    val scope: List<Any> = if (snapshot == null) listOf(1) else listOf(2, snapshot)
    val label = if (value is InvalidText) value.octets else text(value).toByteArray(Charsets.UTF_8)
    val name: List<Any> = if (label.isNotEmpty()) listOf(2, label) else listOf(1, anonymous)
    return CborOut.encode(listOf(scope, name))
}

private fun rowsInput(frameType: RdfFrameType, payload: Value): Pair<Value, Map<RowKind, Value>> {
    if (frameType == RdfFrameType.SNAPSHOT) {
        if (payload !is MapValue) throw RdfSourceError(8, "snapshot payload must be a map")
        val fields = fieldsOf(payload)
        val groups = LinkedHashMap<RowKind, Value>()
        for (kind in RowKind.entries) {
            val group = fields[kind.name.lowercase()]
            if (group != null) groups[kind] = group
        }
        return (fields["terms"] ?: ListValue.EMPTY) to groups
    }
    if (frameType == RdfFrameType.TERMS) return payload to emptyMap()
    return ListValue.EMPTY to mapOf(RowKind.valueOf(frameType.name) to payload)
}

private fun undefined(reference: Value, limit: Int): Boolean {
    val id = integer(reference) ?: return false
    return id.signum() < 0 || id >= BigInteger.valueOf(limit.toLong())
}

/** Judges references before the later rules over any field of the same item. */
private fun referenceCheck(terms: Value, rows: Map<RowKind, Value>, alreadyDefined: Int, snapshot: Boolean) {
    val shift = if (snapshot) 0 else alreadyDefined
    if (terms is ListValue) {
        for ((index, term) in terms.items.withIndex()) {
            if (termReferenceValues(fieldsOf(term)).any { undefined(it, shift + index) }) {
                throw RdfSourceError(5, "source term references an undefined earlier ID")
            }
        }
    }
    val available = if (snapshot && terms is ListValue) terms.items.size else shift
    for ((kind, group) in rows) {
        if (group !is ListValue) continue
        for (row in group.items) {
            if (row is ListValue && row.items.take(kind.width + 1).any { undefined(it, available) }) {
                throw RdfSourceError(5, "source row references an undefined ID")
            }
        }
    }
}

/** Resolves one segment's source IDs into a common v2 term pool and line fold. */
class ConversionSegment(private val pool: TermPool, private val lines: LineFold, private val ordinal: Int) {
    private val refs = ArrayList<Int>()

    /** Resolves an ID defined by an already accepted source frame. */
    fun term(sourceId: BigInteger): Int {
        if (sourceId.signum() < 0 || sourceId >= BigInteger.valueOf(refs.size.toLong())) {
            throw RdfSourceError(5, "source term ID is undefined")
        }
        return refs[sourceId.toInt()]
    }

    private fun ref(ident: Int, pending: List<Int>): Int {
        val existing = refs.size
        return if (ident < existing) refs[ident] else pending[ident - existing]
    }

    private fun literal(fields: Map<String, Value>, base: Int, pending: List<Int>): Term {
        val lexical = text(fields["v"])
        var datatype: String? = null
        if ("dt" in fields) {
            val (reference) = integerIds(listOf(fields.getValue("dt")))
            val target = pool.term(ref(base + reference, pending))
            if (target !is Iri) throw RdfSourceError(9, "literal datatype must name an IRI")
            datatype = target.text
        }
        if ("l" !in fields) {
            if ("dir" in fields) throw RdfSourceError(9, "literal direction requires language")
            return TypedLiteral(lexical, datatype ?: STRING_DATATYPE)
        }
        val language = text(fields["l"])
        var direction: Direction? = null
        if ("dir" in fields) {
            val value = fields.getValue("dir")
            direction =
                when ((value as? TextValue)?.text) {
                    "ltr" -> Direction.LTR
                    "rtl" -> Direction.RTL
                    else -> throw RdfSourceError(9, "source direction must be ltr or rtl")
                }
        }
        val expected = RDF_NAMESPACE + if (direction == null) "langString" else "dirLangString"
        if (datatype != null && datatype != expected) {
            throw RdfSourceError(9, "language literal datatype differs from its variant")
        }
        return LanguageLiteral(lexical, language, direction)
    }

    private fun mapTerm(fields: Map<String, Value>, kind: Int, pending: List<Int>, snapshot: Int?): Term {
        val base = if (snapshot != null) refs.size else 0
        return when (kind) {
            0 -> Iri(text(fields["v"]))
            1 -> literal(fields, base, pending)
            2 -> Blank(ordinal, blankLabel(fields["v"] ?: TextValue(""), refs.size + pending.size, snapshot))
            3 -> {
                val value = fields["tt"]
                if (value !is ListValue || value.items.size != 3) throw RdfSourceError(9, "triple term must hold three source IDs")
                val (a, b, c) = integerIds(value.items)
                Triple(ref(base + a, pending), ref(base + b, pending), ref(base + c, pending))
            }
            else -> throw RdfSourceError(9, "source term kind is outside the source registry")
        }
    }

    private fun node(ident: Int): Boolean = pool.term(ident).let { it is Iri || it is Blank }

    private fun triplePositions(subject: Int, predicate: Int): Boolean = node(subject) && pool.term(predicate) is Iri

    /** Judges the term kind of each present position of a row: IRI predicate, IRI or blank elsewhere. */
    fun rowPositions(kind: RowKind, refs: List<Int?>) {
        val predicate = if (kind == RowKind.REIFIES) 2 else 1
        for ((index, ref) in refs.withIndex()) {
            if (ref == null) continue
            if (index == predicate && pool.term(ref) !is Iri) throw RdfSourceError(10, "source predicate must name an IRI")
            if ((index < predicate || index == kind.width) && !node(ref)) {
                throw RdfSourceError(10, "source row position must name an IRI or blank")
            }
        }
    }

    private fun mapRow(kind: RowKind, refs: List<Int>): Row {
        val graph = if (refs.size > kind.width) refs.last() else null
        if (kind == RowKind.REIFIES) {
            val triple = pool.intern(Triple(refs[1], refs[2], refs[3]))
            return ReifierBindingRow(refs[0], triple, graph)
        }
        if (kind == RowKind.ANNOT) return AnnotationRow(1uL, refs[0], refs[1], refs[2], graph)
        return QuadRow(refs[0], refs[1], refs[2], graph)
    }

    private fun mappedRows(groups: Map<RowKind, Value>, base: Int, pending: List<Int>): List<Row> {
        var malformed = false
        val mapped = ArrayList<Row>()
        for ((kind, group) in groups) {
            for (row in (group as ListValue).items) {
                if (row !is ListValue) {
                    malformed = true
                    continue
                }
                val resolved = row.items.take(kind.width + 1).map { ident -> integer(ident)?.let { ref(base + it.toInt(), pending) } }
                rowPositions(kind, resolved)
                val present = resolved.filterNotNull()
                if (present.size != row.items.size || (present.size != kind.width && present.size != kind.width + 1)) {
                    malformed = true
                    continue
                }
                mapped.add(mapRow(kind, present))
            }
        }
        if (malformed) throw RdfSourceError(13, "source row has invalid arity or ID fields")
        return mapped
    }

    /** Projects one decoded RDF payload and retains its frame contribution. */
    fun addFrame(frameType: RdfFrameType, frameOrdinal: Int, payload: Value, envelope: MapValue = MapValue.EMPTY): RdfContribution {
        val (terms, groups) = rowsInput(frameType, payload)
        val snapshot = if (frameType == RdfFrameType.SNAPSHOT) frameOrdinal else null
        referenceCheck(terms, groups, refs.size, snapshot != null)
        if (terms !is ListValue || groups.values.any { it !is ListValue }) {
            throw RdfSourceError(8, "source RDF payload must be an array")
        }
        if (frameType == RdfFrameType.SNAPSHOT && fieldsOf(payload)["blobs"].let { it != null && it !is MapValue }) {
            throw RdfSourceError(8, "snapshot blobs must be a map")
        }
        if (frameValues(frameType.text, envelope, payload).any { (_, value) -> containsInvalidText(value) }) {
            throw RdfSourceError(9, "source frame field contains invalid UTF-8")
        }

        val pending = ArrayList<Int>()
        val notes = ArrayList<TermNote>()
        var invalidTriple = false
        for ((index, raw) in terms.items.withIndex()) {
            val fields = fieldsOf(raw)
            val kind = integer(fields["k"])
            if (raw !is MapValue || kind == null || kind.signum() < 0 || kind > BigInteger.valueOf(3)) {
                throw RdfSourceError(9, "source term has no registered kind")
            }
            val mapped = mapTerm(fields, kind.toInt(), pending, snapshot)
            if (mapped is Triple) invalidTriple = invalidTriple || !triplePositions(mapped.subject, mapped.predicate)
            val ref = pool.intern(mapped)
            pending.add(ref)
            val known = TERM_FIELDS[kind.toInt()]
            val keys = MapValue(raw.entries.filter { (key, _) -> key !is TextValue || key.text !in known })
            if (keys.entries.isNotEmpty()) {
                if (containsInvalidText(keys)) throw RdfSourceError(9, "ignored source term field contains invalid UTF-8")
                notes.add(TermNote(index, ref, keys))
            }
        }
        if (invalidTriple) throw RdfSourceError(10, "source triple has an inadmissible term")
        val base = if (snapshot != null) refs.size else 0
        val mappedRows = mappedRows(groups, base, pending)
        lines.add(RowResolution(mappedRows, emptySet()))
        refs.addAll(pending)
        return RdfContribution(mappedRows, notes)
    }
}
