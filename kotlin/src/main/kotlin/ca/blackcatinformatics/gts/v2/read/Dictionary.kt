// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.WireBytes
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction

/** Resolve segment-local IDs to P3 term values and graph lines. */

private val RANGE_END: BigInteger = BigInteger.ONE.shiftLeft(64)

/** A resolved term value. */
sealed interface Term

/** A term whose lexical or structural value is available to the labeller. */
sealed interface LabelTerm : Term

data class Iri(val octets: ByteKey) : LabelTerm {
    constructor(text: String) : this(ByteKey(text.encodeToByteArray()))
    val text: String get() = octets.bytes.decodeToString()
}

data class TypedLiteral(val lexical: ByteKey, val datatypeIri: Iri) : LabelTerm {
    constructor(lexical: ByteKey, datatype: String) : this(lexical, Iri(datatype))
    constructor(lexical: String, datatype: String) : this(ByteKey(lexical.encodeToByteArray()), datatype)
    val datatype: String get() = datatypeIri.text
}

data class LanguageLiteral(val lexical: ByteKey, val languageTag: ByteKey, val direction: Direction?) : LabelTerm {
    constructor(lexical: ByteKey, language: String, direction: Direction?) : this(lexical, ByteKey(language.encodeToByteArray()), direction)
    constructor(lexical: String, language: String, direction: Direction?) : this(ByteKey(lexical.encodeToByteArray()), language, direction)
    val language: String get() = languageTag.bytes.decodeToString()
}

class Blank(val segment: Int, val octets: ByteKey) : LabelTerm {
    constructor(segment: Int, label: ByteArray) : this(segment, ByteKey(label))
    val label: ByteArray get() = octets.bytes

    override fun equals(other: Any?): Boolean = other is Blank && segment == other.segment && octets == other.octets
    override fun hashCode(): Int = 31 * segment + octets.hashCode()
    override fun toString(): String = "Blank($segment, ${octets.size} bytes)"
}

/** A resolved triple term. Within the read package this name stands for it, not for `kotlin.Triple`. */
data class Triple(val subject: Int, val predicate: Int, val obj: Int) : LabelTerm

/**
 * A term of status `by_reference` (P7 3.8, P7-63): a `literal_ref` or `literal_value_ref` term that a declaration before
 * its `terms` frame provides, whose value a read with the access `forward` does not rebuild. `kind` is the term kind,
 * `form` the datatype text, the language or the direction that tells equal references apart.
 */
data class ByReference(val value: ValueReference, val kind: Int, val form: List<Any?>) : Term

enum class TermFinding {
    ILL_FORMED_TERM,
    FORWARD_REFERENCE,
    POSITION_CONSTRAINT,
    ;

    val text: String get() = name.lowercase()
}

enum class RowFinding {
    FORWARD_REFERENCE,
    OPAQUE_TERM,
    POSITION_CONSTRAINT,
    ;

    val text: String get() = name.lowercase()
}

/** A sort key: [Int], [ULong], [Long], [BigInteger], [Boolean] and [ByteArray] parts compared as Python tuples are. */
typealias OrderKey = List<Any>

/** Returns the text of well-formed UTF-8 octets, or null when they are ill formed. */
fun strictUtf8(octets: ByteArray): String? =
    try {
        Charsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(octets))
            .toString()
    } catch (_: CharacterCodingException) {
        null
    }


/** Interns semantic values. */
class TermPool {
    private val terms = ArrayList<Term>()
    private val ids = HashMap<Term, Int>()
    private val referenceTexts = HashMap<ValueReference, ByteKey?>()
    private val referenceOctets = HashMap<ValueReference, TypedLiteral>()

    fun term(termId: Int): Term = terms[termId]

    /** Finds a resolved term by value without adding it to the pool. */
    fun lookup(term: Term): Int? = ids[term]

    fun intern(term: Term): Int {
        val found = lookup(term)
        if (found != null) return found
        val termId = terms.size
        terms.add(term)
        ids[term] = termId
        return termId
    }

    fun referenceText(reference: ValueReference, octets: WireBytes): ByteKey? {
        if (!referenceTexts.containsKey(reference)) referenceTexts[reference] = validatedText(octets)
        return referenceTexts[reference]
    }

    fun referenceValue(reference: ValueReference, octets: WireBytes): TypedLiteral =
        referenceOctets.getOrPut(reference) { TypedLiteral(hexLexical(octets), XSD_NS + "hexBinary") }
}

/**
 * The outcome of adding one terms frame: its findings, the value references that no preceding
 * declaration rebuilt, whether canonical order holds (null for an unordered frame) and the typed
 * values resolved in it.
 */
data class TermResolution(
    val findings: Set<TermFinding>,
    val missingValues: List<ValueReference>,
    val orderHolds: Boolean?,
    val values: List<Pair<Int, TypedValue>>,
)

/** The accepted rows of a frame, resolved, and as the frame numbers them. */
data class RowResolution(
    val rows: List<Row>,
    val findings: Set<RowFinding>,
    val accepted: List<Row> = emptyList(),
)

private class DictionaryEntry(
    val wire: WireTerm,
    val resolved: Int?,
    val writtenKey: Int,
    val depth: Int?,
    val firstSource: ULong,
)

private fun literalForm(term: LiteralTerm): Int =
    if (term.datatype != null) {
        1
    } else {
        when (term.direction) {
            null -> 2
            Direction.LTR -> 3
            Direction.RTL -> 4
        }
    }

private fun bigOf(value: Any): BigInteger =
    when (value) {
        is Int -> BigInteger.valueOf(value.toLong())
        is Long -> BigInteger.valueOf(value)
        is ULong -> value.toBig()
        else -> {
            require(value is BigInteger) { "numeric order key part required, got ${value.javaClass.name}" }
            value
        }
    }

private fun compareElement(left: Any, right: Any): Int {
    if (left is ByteKey || right is ByteKey) {
        val lhs = if (left is ByteKey) left.view else WireBytes.of(left as ByteArray)
        val rhs = if (right is ByteKey) right.view else WireBytes.of(right as ByteArray)
        return lhs.compareTo(rhs)
    }
    if (left is ByteArray && right is ByteArray) {
        for (index in 0 until minOf(left.size, right.size)) {
            val order = (left[index].toInt() and 0xff).compareTo(right[index].toInt() and 0xff)
            if (order != 0) return order
        }
        return left.size.compareTo(right.size)
    }
    if (left is Int && right is Int) return left.compareTo(right)
    if (left is ULong && right is ULong) return left.compareTo(right)
    if (left is Boolean && right is Boolean) return left.compareTo(right)
    return bigOf(left).compareTo(bigOf(right))
}

/** Compares sort keys as Python compares tuples: part by part, a key that is a prefix of another being smaller. */
fun compareOrderKeys(left: OrderKey, right: OrderKey): Int {
    for (index in 0 until minOf(left.size, right.size)) {
        val order = compareElement(left[index], right[index])
        if (order != 0) return order
    }
    return left.size.compareTo(right.size)
}

/** Returns the dictionary-order key of a term, or null when its datatype text is not known. */
fun termOrderKey(term: WireTerm, datatypeText: (Int) -> ByteArray?, depth: Int): OrderKey? =
    wideOrderKey(term, { datatypeText(it)?.let(::ByteKey) }, depth)?.map { if (it is ByteKey && term !is TypedValueTerm) it.bytes else it }

internal fun wideOrderKey(term: WireTerm, datatypeText: (Int) -> ByteKey?, depth: Int): OrderKey? =
    when (term) {
        is IriTerm -> listOf(0, term.octets)
        is BlankTerm -> listOf(5, term.octets)
        is TripleTerm -> listOf(6, depth, term.subject, term.predicate, term.obj)
        is TypedValueTerm ->
            when (val value = term.value) {
                is ValueReference -> listOf(4, value.digest, value.length)
                is TypedValue ->
                    when (val inner = value.value) {
                        is TimeValue -> listOf(3, value.kind, inner.seconds, inner.nanoseconds)
                        else -> listOf(3, value.kind, inner)
                    }
            }
        is LiteralTerm -> {
            val formValue: ByteKey? =
                if (term.datatype != null) datatypeText(term.datatype) else requireNotNull(term.languageTag)
            if (formValue == null) {
                null
            } else {
                val suffix = listOf(literalForm(term), formValue)
                when (val lexical = term.lexical) {
                    is ValueReference -> listOf<Any>(2, lexical.digest, lexical.length) + suffix
                    is InlineText -> listOf<Any>(1, lexical.text) + suffix
                }
            }
        }
    }

/** Returns the equality key of a term as written, before value rebuilding; `lookup` is [TermDictionary.writtenAlike]. */
fun writtenTermKey(term: WireTerm, lookup: (Int) -> Pair<Boolean, Int>): List<Any?> {
    if (term is LiteralTerm && term.datatype != null) return listOf(termKind(term), term.lexical, lookup(term.datatype))
    if (term is TripleTerm) return listOf(4, lookup(term.subject), lookup(term.predicate), lookup(term.obj))
    return listOf(termKind(term), term)
}

private class Resolved(val term: Term?, val finding: TermFinding? = null, val missing: ValueReference? = null)

private fun bisectRight(values: List<ULong>, target: ULong): Int {
    var low = 0
    var high = values.size
    while (low < high) {
        val middle = (low + high) ushr 1
        if (target < values[middle]) high = middle else low = middle + 1
    }
    return low
}

/** Maintains one segment's IDs and resolves them into a shared [TermPool]. */
class TermDictionary(private val pool: TermPool, private val segment: Int, private val byReference: Boolean = false) {
    private var next: BigInteger = BigInteger.ZERO
    private val entries = HashMap<Long, DictionaryEntry>()
    private val opaqueStarts = ArrayList<ULong>()
    private val opaqueRuns = ArrayList<Pair<BigInteger, ULong>>()
    private val written = HashMap<List<Any?>, Int>()
    private var previousKey: OrderKey? = null

    /** The next ID to define; it is `2^64` once the last ID is defined, which is why it is a [BigInteger]. */
    val nextId: BigInteger get() = next

    /** Reserves an opaque frame's IDs from its runs `(kind, count)` without expanding counts. */
    fun reserve(runs: List<Pair<ULong, ULong>>) {
        var end = next
        for ((_, count) in runs) end = end.add(count.toBig())
        require(end <= RANGE_END && runs.none { it.first < 1uL || it.second < 1uL }) { "invalid term runs for ID reservation" }
        for ((kind, count) in runs) {
            opaqueStarts.add(next.toLong().toULong())
            next = next.add(count.toBig())
            opaqueRuns.add(next to kind)
        }
        previousKey = null
    }

    /** Returns an annotation equality key before value rebuilding: `(true, written key)` for a defined ID, else `(false, id)`. */
    fun writtenAlike(termId: Int): Pair<Boolean, Int> {
        val found = entries[termId.toLong()] ?: return false to termId
        return true to found.writtenKey
    }

    fun resolvedId(termId: Int): Int? = entries[termId.toLong()]?.resolved

    /** Resolves an ID under the dictionary rules at its use. */
    fun valueAt(termId: Int, hiddenBefore: ULong = 0uL, inDoubt: Boolean = false): Int? {
        val entry = entries[termId.toLong()]
        if (entry == null || inDoubt || entry.firstSource < hiddenBefore) return null
        return entry.resolved
    }

    /** Finds a readable blank label defined by this segment. */
    fun blankId(label: ByteArray): Int? = blankId(ByteKey(label))
    internal fun blankId(label: ByteKey): Int? = pool.lookup(Blank(segment, label))

    internal fun kindAt(termId: Int): ULong? {
        val entry = entries[termId.toLong()]
        if (entry != null) return termKind(entry.wire).toULong()
        val index = bisectRight(opaqueStarts, termId.toULong()) - 1
        if (index >= 0) {
            val (end, kind) = opaqueRuns[index]
            if (BigInteger.valueOf(termId.toLong()) < end) return kind
        }
        return null
    }

    private fun invalidPosition(termId: Int, valid: List<Int>): Boolean {
        val kind = kindAt(termId)
        return kind != null && kind <= 7uL && kind.toInt() !in valid
    }

    private fun writtenKey(term: WireTerm): Int {
        val key = writtenTermKey(term, ::writtenAlike)
        return written.getOrPut(key) { written.size }
    }

    private fun datatypeText(termId: Int): ByteKey? = (entries[termId.toLong()]?.wire as? IriTerm)?.octets

    private fun orderKey(term: WireTerm): Pair<OrderKey?, Int?> {
        var depth = 0
        if (term is TripleTerm) {
            for (component in listOf(term.subject, term.predicate, term.obj)) {
                val entry = entries[component.toLong()]
                if (entry == null) {
                    val kind = kindAt(component)
                    if (kind == null || kind == 4uL || kind > 7uL) return null to null
                    continue
                }
                depth = maxOf(depth, entry.depth ?: return null to null)
            }
            depth += 1
        }
        return wideOrderKey(term, ::datatypeText, depth) to depth
    }

    private fun beyondNext(source: Int): Boolean = BigInteger.valueOf(source.toLong()) >= next

    private fun literal(term: LiteralTerm, termId: ULong, values: Map<ValueReference, WireBytes?>): Resolved {
        val lexical = term.lexical
        val octets = if (lexical is ValueReference) values[lexical] else (lexical as InlineText).text.view
        var text: ByteKey? = null
        if (octets != null) {
            text = if (lexical is ValueReference) pool.referenceText(lexical, octets) else validatedText(octets)
            if (text == null) return Resolved(null, TermFinding.ILL_FORMED_TERM)
        }
        var datatype: Iri? = null
        val declared = term.datatype
        if (declared != null) {
            if (declared.toULong() >= termId) return Resolved(null, TermFinding.FORWARD_REFERENCE)
            if (invalidPosition(declared, listOf(1))) return Resolved(null, TermFinding.POSITION_CONSTRAINT)
            val resolved = resolvedId(declared) ?: return Resolved(null)
            datatype = pool.term(resolved) as Iri
        }
        if (text == null) {
            val reference = lexical as ValueReference
            if (byReference && values.containsKey(reference)) return Resolved(ByReference(reference, termKind(term), listOf(datatype, term.languageTag, term.direction)))
            return Resolved(null, null, if (values.containsKey(reference)) null else reference)
        }
        if (datatype != null) return Resolved(TypedLiteral(text, datatype))
        return Resolved(LanguageLiteral(text, requireNotNull(term.languageTag), term.direction))
    }

    private fun resolve(term: WireTerm, termId: ULong, values: Map<ValueReference, WireBytes?>): Resolved =
        when (term) {
            is IriTerm -> {
                val text = validatedText(term.octets.view)
                if (text == null) Resolved(null, TermFinding.ILL_FORMED_TERM) else Resolved(Iri(text))
            }
            is BlankTerm -> Resolved(Blank(segment, term.octets))
            is LiteralTerm -> literal(term, termId, values)
            is TripleTerm -> resolveTriple(term, termId)
            is TypedValueTerm -> {
                val value = term.value
                if (value is ValueReference) {
                    val rebuilt = values[value]
                    if (rebuilt == null) {
                        if (byReference && values.containsKey(value)) {
                            Resolved(ByReference(value, termKind(term), emptyList()))
                        } else {
                            Resolved(null, null, if (values.containsKey(value)) null else value)
                        }
                    } else {
                        Resolved(pool.referenceValue(value, rebuilt))
                    }
                } else {
                    Resolved((value as TypedValue).resolvedLiteral())
                }
            }
        }

    private fun resolveTriple(term: TripleTerm, termId: ULong): Resolved {
        if (listOf(term.subject, term.predicate, term.obj).any { it.toULong() >= termId }) {
            return Resolved(null, TermFinding.FORWARD_REFERENCE)
        }
        if (invalidPosition(term.subject, listOf(1, 3)) || invalidPosition(term.predicate, listOf(1))) {
            return Resolved(null, TermFinding.POSITION_CONSTRAINT)
        }
        val subject = resolvedId(term.subject)
        val predicate = resolvedId(term.predicate)
        val obj = resolvedId(term.obj)
        if (subject == null || predicate == null || obj == null) return Resolved(null)
        return Resolved(Triple(subject, predicate, obj))
    }

    /**
     * Resolves terms using rebuilt values available before this frame. A present `values` entry
     * with no bytes means candidates exist but none rebuilt successfully; an absent entry means no
     * preceding declaration provides the pair. Mark frames in doubt after a damaged region or an
     * opaque item puts a segment's dictionary in doubt. Throws [IllegalArgumentException] when the
     * batch does not start at the next ID.
     */
    fun add(batch: DecodedTerms, values: Map<ValueReference, WireBytes?>? = null, inDoubt: Boolean = false): TermResolution {
        require(batch.idBase.toBig() == next) { "decoded term batch does not start at the next ID" }
        val sources = values ?: emptyMap()
        val findings = LinkedHashSet<TermFinding>()
        val missing = LinkedHashSet<ValueReference>()
        var lastKey = previousKey
        var lastInFrame: OrderKey? = null
        var holds = true
        val kinds = HashMap<Int, Int>()
        val typedValues = ArrayList<Pair<Int, TypedValue>>()

        for (wire in batch.terms) {
            val termId = next.toLong().toULong()
            val (key, depth) = orderKey(wire)
            val outcome = resolve(wire, termId, sources)
            if (outcome.missing != null) missing.add(outcome.missing) else if (outcome.finding != null) findings.add(outcome.finding)
            val term = outcome.term
            val resolved = if (term != null && !inDoubt) pool.intern(term) else null
            if (wire is TypedValueTerm && resolved != null && term !is ByReference) {
                val value = wire.value
                val typed = if (value is ValueReference) TypedValue(5, ByteKey(requireNotNull(sources[value]))) else value as TypedValue
                typedValues.add(resolved to typed)
            }
            if (key != null) {
                if (lastKey != null && compareOrderKeys(key, lastKey) <= 0) holds = false
                lastKey = key
                lastInFrame = key
            }
            if (batch.canonical && resolved != null && (term is TypedLiteral || term is LanguageLiteral)) {
                val kind = termKind(wire)
                if (kinds.getOrPut(resolved) { kind } != kind) holds = false
            }
            var firstSource = termId
            if (wire is TripleTerm && resolved != null) {
                firstSource = listOf(wire.subject, wire.predicate, wire.obj).minOf { entries.getValue(it.toLong()).firstSource }
            }
            entries[termId.toLong()] = DictionaryEntry(wire, resolved, writtenKey(wire), depth, firstSource)
            next = next.add(BigInteger.ONE)
        }

        previousKey = if (batch.canonical) lastInFrame else null
        return TermResolution(findings, missing.toList(), if (batch.canonical) holds else null, typedValues)
    }

    private fun slotsOf(row: Row): List<Pair<Int, List<Int>>> {
        val named: List<Pair<Int, List<Int>>> =
            when (row) {
                is QuadRow -> listOfNotNull(row.graph?.let { it to NAMED })
                is ReifierBindingRow -> listOfNotNull(row.graph?.let { it to NAMED })
                is AnnotationRow -> listOfNotNull(row.graph?.let { it to NAMED })
                is EmptyGraphRow -> listOf(row.graph to NAMED)
            }
        return when (row) {
            is QuadRow -> listOf(row.subject to NODE, row.predicate to PREDICATE, row.obj to ANY) + named
            is ReifierBindingRow -> listOf(row.reifier to NODE, row.triple to TRIPLE) + named
            is AnnotationRow -> listOf(row.reifier to NODE, row.predicate to PREDICATE, row.obj to ANY) + named
            is EmptyGraphRow -> named
        }
    }

    private fun resolveRow(row: Row, hiddenBefore: ULong, inDoubt: Boolean): Pair<Row?, RowFinding?> {
        val slots = slotsOf(row)
        if (slots.any { beyondNext(it.first) }) return null to RowFinding.FORWARD_REFERENCE
        val ids = ArrayList<Int>()
        for ((source, _) in slots) {
            ids.add(valueAt(source, hiddenBefore, inDoubt) ?: return null to RowFinding.OPAQUE_TERM)
        }
        if (slots.any { (source, valid) -> valid.isNotEmpty() && invalidPosition(source, valid) }) {
            return null to RowFinding.POSITION_CONSTRAINT
        }
        val resolvedRow: Row =
            when (row) {
                is QuadRow -> QuadRow(ids[0], ids[1], ids[2], if (row.graph != null) ids[3] else null)
                is ReifierBindingRow -> ReifierBindingRow(ids[0], ids[1], if (row.graph != null) ids[2] else null)
                is AnnotationRow -> AnnotationRow(row.count, ids[0], ids[1], ids[2], if (row.graph != null) ids[3] else null)
                is EmptyGraphRow -> EmptyGraphRow(ids[0])
            }
        return resolvedRow to null
    }

    /**
     * Resolves rows after payload validation using the dictionary at their frame. Rows after a
     * broken ordinary link can hide the earlier ID prefix; the caller applies the exception for
     * frames before a valid commit.
     */
    fun resolveRows(batch: DecodedRows, hiddenBefore: ULong = 0uL, inDoubt: Boolean = false): RowResolution {
        val rows = ArrayList<Row>()
        val accepted = ArrayList<Row>()
        val findings = LinkedHashSet<RowFinding>()
        for (source in batch.rows) {
            val (row, problem) = resolveRow(source, hiddenBefore, inDoubt)
            if (row != null) {
                rows.add(row)
                accepted.add(source)
            }
            if (problem != null) findings.add(problem)
        }
        return RowResolution(rows, findings, accepted)
    }

    private companion object {
        val NAMED = listOf(1, 3)
        val NODE = listOf(1, 3)
        val PREDICATE = listOf(1)
        val TRIPLE = listOf(4)
        val ANY = emptyList<Int>()
    }
}
