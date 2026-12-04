// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import java.io.ByteArrayOutputStream
import java.math.BigInteger
import org.bouncycastle.crypto.digests.Blake3Digest
import org.bouncycastle.crypto.params.Blake3Parameters

/** Typed L1 input, line encoding, and the digest of a positioned sequence. */

private val MAX_UINT_BIG: BigInteger = BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE)
private val CAP_BIG: BigInteger = BigInteger.ONE.shiftLeft(64)
private val BIG_EIGHT: BigInteger = BigInteger.valueOf(8)
private const val LINE_CONTEXT = "nested-refinement-labelling 1 lines"

/**
 * The largest all-free length or occurrence count that the hot paths hold as a `Long`. A validated
 * line may name a shared term whose tree has up to 2^64 - 1 bytes; no labelling of such a line can run
 * (its encoding cannot be written), so the shapes of the later passes are clamped here and the exact
 * values are used only by the validation of [LabellingInput].
 */
const val SHAPE_CLAMP: Long = Long.MAX_VALUE / 16

/** A byte string with structural equality and the unsigned lexicographic order of Python `bytes`. */
class ByteKey(val bytes: ByteArray) : Comparable<ByteKey> {
    override fun equals(other: Any?): Boolean = other is ByteKey && bytes.contentEquals(other.bytes)

    override fun hashCode(): Int = bytes.contentHashCode()

    override fun compareTo(other: ByteKey): Int = compareByteArrays(bytes, other.bytes)

    override fun toString(): String = bytes.joinToString("") { "%02x".format(it.toInt() and 0xFF) }
}

/** Compares two byte strings as Python does: unsigned, lexicographic, a prefix is smaller. */
fun compareByteArrays(left: ByteArray, right: ByteArray): Int = java.util.Arrays.compareUnsigned(left, right).coerceIn(-1, 1)

/** An L1 input refusal with its typed reason and optional blank witness. */
open class LabellingRefused(val kind: String, val reason: String, val blank: ByteKey? = null) :
    RuntimeException("labelling refused: $kind ($reason)")

/** The direction of a literal. */
enum class LiteralDirection(val text: String) {
    LTR("ltr"),
    RTL("rtl"),
}

data class LabellingIri(val value: ByteKey) {
    constructor(value: ByteArray) : this(ByteKey(value))
}

data class LabellingLiteral(
    val lexical: ByteKey,
    val datatype: ByteKey,
    val language: ByteKey? = null,
    val direction: LiteralDirection? = null,
)

data class LabellingBlank(val source: ByteKey) {
    constructor(source: ByteArray) : this(ByteKey(source))
}

/**
 * The size of a term for the L1 limits: the all-free encoding length and the number of blank
 * occurrences, held exactly (both are at most 2^64) and the blank flag for the walks.
 */
class TermSize(val length: BigInteger, val occurrences: BigInteger) {
    val blank: Boolean = occurrences.signum() != 0
}

fun uint(value: Long): ByteArray = ByteArray(8) { (value ushr (56 - 8 * it)).toByte() }

fun uint(value: ULong): ByteArray = uint(value.toLong())

fun octets(value: ByteArray): ByteArray = uint(value.size.toLong()) + value

/** Interns typed values. The components of a triple name previously interned terms. */
class LabellingTerms {
    /** The terms in order of identity: [LabellingIri], [LabellingLiteral], [LabellingBlank] or a [Triple]. */
    val terms: MutableList<Any> = ArrayList()
    private val ids: MutableMap<Any, Int> = HashMap()
    val sizes: MutableList<TermSize> = ArrayList()

    /** Returns a shared ID for a valid typed term. */
    fun add(term: Any): Int {
        val size =
            when (term) {
                is LabellingIri -> TermSize(big(9L + term.value.bytes.size), BigInteger.ZERO)
                is LabellingLiteral -> literalSize(term)
                is LabellingBlank -> TermSize(BigInteger.ONE, BigInteger.ONE)
                is Triple -> tripleSize(term)
                else -> throw LabellingRefused("input", "slot")
            }
        val found = ids[term]
        if (found != null) return found
        val identity = terms.size
        terms.add(term)
        sizes.add(size)
        ids[term] = identity
        return identity
    }

    private fun literalSize(term: LabellingLiteral): TermSize {
        val languageLength = if (term.language == null) 0L else 8L + term.language.bytes.size
        val direction = if (term.direction != null) 1L else 0L
        val length = 19L + term.lexical.bytes.size + term.datatype.bytes.size + languageLength + direction
        return TermSize(big(length), BigInteger.ZERO)
    }

    private fun tripleSize(term: Triple): TermSize {
        val refs = listOf(term.subject, term.predicate, term.obj)
        if (!refs.all { has(it) }) throw LabellingRefused("input", "slot")
        var length = BigInteger.ONE
        var occurrences = BigInteger.ZERO
        for (ref in refs) {
            length = length.add(sizes[ref].length)
            occurrences = occurrences.add(sizes[ref].occurrences)
        }
        return TermSize(length.min(CAP_BIG), occurrences.min(CAP_BIG))
    }

    fun has(ref: Int): Boolean = ref >= 0 && ref < terms.size
}

private fun big(value: Long): BigInteger = BigInteger.valueOf(value)

/** A line of free-form content: an opaque payload and the terms it names. */
class RecordLine(val payload: ByteKey, val terms: List<Int>) {
    constructor(payload: ByteArray, terms: List<Int>) : this(ByteKey(payload), terms)
}

/** The slots of one line of L1: its kind byte, term slots, optional graph slot, count and payload. */
class Slots(
    val kind: Int,
    val terms: List<Int>,
    val graph: Int? = null,
    val count: ULong? = null,
    val payload: ByteKey? = null,
) {
    fun orderedTerms(): List<Int> = if (graph == null) terms else terms + graph

    fun headerLength(): Long {
        if (payload != null) return 17L + payload.bytes.size
        val graphKind = if (kind == 0x40 || kind == 0x41 || kind == 0x42) 1L else 0L
        return 1L + (if (count != null) 8L else 0L) + graphKind
    }

    /** Returns the all-free encoding length and number of blank occurrences, exactly. */
    fun exactShape(sizes: List<TermSize>): Pair<BigInteger, BigInteger> {
        var length = big(headerLength())
        var occurrences = BigInteger.ZERO
        for (ref in orderedTerms()) {
            length = length.add(sizes[ref].length)
            occurrences = occurrences.add(sizes[ref].occurrences)
        }
        return length to occurrences
    }
}

/** Returns the slots of a line, or `null` when the value is not a line of L1. */
fun slots(line: Any): Slots? =
    when (line) {
        is QuadRow -> Slots(0x40, listOf(line.subject, line.predicate, line.obj), line.graph)
        is ReifierBindingRow -> Slots(0x41, listOf(line.reifier, line.triple), line.graph)
        is AnnotationRow -> Slots(0x42, listOf(line.reifier, line.predicate, line.obj), line.graph, count = line.count)
        is EmptyGraphRow -> Slots(0x43, listOf(line.graph))
        is RecordLine -> Slots(0x44, line.terms, payload = line.payload)
        else -> null
    }

class PositionedSequence(val encodings: List<ByteArray>, val digest: ByteArray)

/** The position of a blank node that a pass has fixed, or `null` when the node is free. */
fun interface Positions {
    fun of(source: ByteKey): Int?
}

private data class LineIdentity(val kind: Int, val terms: List<Int>, val graph: Int?, val payload: ByteKey?)

/** Validates a sequence of L1 lines without repairing it or choosing positions. */
class LabellingInput(source: LabellingTerms, lines: Iterable<Any>) {
    val terms: List<Any>
    val sizes: List<TermSize>
    val lines: List<Slots>

    /** The clamped all-free shape (length, occurrences) of every line, see [SHAPE_CLAMP]. */
    private val shapes: List<Pair<Long, Long>>

    init {
        val accepted = ArrayList<Slots>()
        val shapeList = ArrayList<Pair<Long, Long>>()
        val seen = HashSet<LineIdentity>()
        val empty = HashSet<Int>()
        val named = HashSet<Int>()
        val faults = HashSet<String>()
        val widths = HashSet<String>()
        var totalLength = BigInteger.ZERO
        var totalOccurrences = BigInteger.ZERO
        for (line in lines) {
            val shape = slots(line)
            if (shape == null) {
                faults.add("kind")
                continue
            }
            if (!validSlots(source, shape)) {
                faults.add("slot")
                continue
            }
            accepted.add(shape)
            if (shape.count != null && shape.count < 1uL) faults.add("count")
            // A count is an unsigned 64-bit value here, so the width refusal "count" cannot arise.
            if (!seen.add(LineIdentity(shape.kind, shape.terms, shape.graph, shape.payload))) faults.add("repeated")
            if (shape.kind == 0x43) {
                empty.add(shape.terms[0])
            } else if (shape.graph != null) {
                named.add(shape.graph)
            }
            val (freeLength, occurrences) = shape.exactShape(source.sizes)
            if (freeLength.add(occurrences.multiply(BIG_EIGHT)) > MAX_UINT_BIG) widths.add("length")
            if (occurrences.signum() != 0) totalLength = totalLength.add(freeLength)
            totalOccurrences = totalOccurrences.add(occurrences)
            shapeList.add(freeLength.min(big(SHAPE_CLAMP)).toLong() to occurrences.min(big(SHAPE_CLAMP)).toLong())
        }
        terms = ArrayList(source.terms)
        sizes = ArrayList(source.sizes)
        for (fault in listOf("slot", "count", "repeated", "kind")) {
            if (fault in faults) throw LabellingRefused("input", fault)
        }
        refuseGraphConflicts(empty.intersect(named))
        if (totalOccurrences > MAX_UINT_BIG) widths.add("occurrences")
        if (totalLength > MAX_UINT_BIG) widths.add("length")
        for (width in listOf("occurrences", "length", "count")) {
            if (width in widths) throw LabellingRefused("width", width)
        }
        this.lines = accepted
        shapes = shapeList
    }

    private fun refuseGraphConflicts(conflicts: Set<Int>) {
        val variants: List<Pair<String, (Any) -> Boolean>> =
            listOf(
                "iri" to { term: Any -> term is LabellingIri },
                "literal" to { term: Any -> term is LabellingLiteral },
                "blank" to { term: Any -> term is LabellingBlank },
                "triple" to { term: Any -> term is Triple },
            )
        for ((name, matches) in variants) {
            val members = conflicts.map { terms[it] }.filter(matches)
            if (members.isNotEmpty()) {
                val blank = members.filterIsInstance<LabellingBlank>().minOfOrNull { it.source }
                throw LabellingRefused("graph", name, blank)
            }
        }
    }

    val size: Int get() = lines.size

    /** Discover identifiers on the compact term graph before the source-rank debit. */
    val blankRefs: Map<ByteKey, Int> by lazy {
        val found = HashMap<ByteKey, Int>()
        val seen = HashSet<Int>()
        val pending = ArrayDeque<Int>()
        for (line in this.lines) {
            pending.addAll(line.orderedTerms())
            while (pending.isNotEmpty()) {
                val ref = pending.removeLast()
                if (!sizes[ref].blank || !seen.add(ref)) continue
                when (val term = terms[ref]) {
                    is LabellingBlank -> found[term.source] = ref
                    is Triple -> pending.addAll(listOf(term.subject, term.predicate, term.obj))
                }
            }
        }
        found
    }

    val ranks: Map<ByteKey, Int> by lazy {
        blankRefs.keys.sorted().mapIndexed { rank, name -> name to rank }.toMap()
    }

    /** Returns the all-free encoding length and number of blank occurrences of a line. */
    fun freeShape(index: Int): Pair<Long, Long> = shapes[index]

    private fun validSlots(source: LabellingTerms, shape: Slots): Boolean {
        if (!shape.orderedTerms().all { source.has(it) }) return false
        if (shape.kind == 0x41) return source.terms[shape.terms[1]] is Triple
        if (shape.kind == 0x44) return true
        return shape.kind == 0x43 || source.terms[shape.terms[1]] is LabellingIri
    }

    /** Visits the terms of `refs` in slot and term order, a triple before its components. */
    private inline fun walkTerms(refs: List<Int>, blanksOnly: Boolean, visit: (Any) -> Unit) {
        var pending = IntArray(maxOf(refs.size, 8))
        var top = 0
        for (index in refs.indices.reversed()) pending[top++] = refs[index]
        while (top > 0) {
            val ref = pending[--top]
            if (blanksOnly && !sizes[ref].blank) continue
            val term = terms[ref]
            visit(term)
            if (term is Triple) {
                if (top + 3 > pending.size) pending = pending.copyOf(pending.size * 2)
                pending[top++] = term.obj
                pending[top++] = term.predicate
                pending[top++] = term.subject
            }
        }
    }

    /** Numbers the free occurrences of a line in slot and term order. */
    fun incidences(index: Int, fixed: Positions): Map<ByteKey, List<Int>> {
        val labels = LinkedHashMap<ByteKey, MutableList<Int>>()
        var number = 0
        walkTerms(lines[index].orderedTerms(), true) { term ->
            if (term is LabellingBlank && fixed.of(term.source) == null) {
                labels.getOrPut(term.source) { ArrayList() }.add(number)
                number += 1
            }
        }
        return labels
    }

    fun incidences(index: Int, fixed: Map<ByteKey, Int>): Map<ByteKey, List<Int>> = incidences(index) { fixed[it] }

    /** Encodes one line, using free or fixed leaves for its blank nodes. */
    fun mask(index: Int, fixed: Positions): ByteArray {
        val line = lines[index]
        val out = ByteArrayOutputStream()
        out.write(line.kind)
        if (line.count != null) out.write(uint(line.count))
        if (line.payload != null) {
            out.write(octets(line.payload.bytes))
            out.write(uint(line.terms.size.toLong()))
        }
        encodeTerms(out, line.terms, fixed)
        if (line.kind == 0x40 || line.kind == 0x41 || line.kind == 0x42) {
            if (line.graph == null) {
                out.write(0x20)
            } else {
                out.write(0x21)
                encodeTerms(out, listOf(line.graph), fixed)
            }
        }
        return out.toByteArray()
    }

    fun mask(index: Int, fixed: Map<ByteKey, Int>): ByteArray = mask(index) { fixed[it] }

    private fun encodeTerms(out: ByteArrayOutputStream, refs: List<Int>, fixed: Positions) {
        walkTerms(refs, false) { term ->
            when (term) {
                is LabellingIri -> {
                    out.write(1)
                    out.write(octets(term.value.bytes))
                }
                is LabellingLiteral -> encodeLiteral(out, term)
                is Triple -> out.write(3)
                is LabellingBlank -> {
                    val position = fixed.of(term.source)
                    if (position != null) {
                        out.write(5)
                        out.write(uint(position.toLong()))
                    } else {
                        out.write(4)
                    }
                }
            }
        }
    }

    private fun encodeLiteral(out: ByteArrayOutputStream, term: LabellingLiteral) {
        out.write(2)
        out.write(octets(term.lexical.bytes))
        out.write(octets(term.datatype.bytes))
        if (term.language == null) {
            out.write(0x20)
        } else {
            out.write(0x21)
            out.write(octets(term.language.bytes))
        }
        if (term.direction == null) {
            out.write(0x20)
        } else {
            out.write(0x21)
            out.write(if (term.direction == LiteralDirection.LTR) 0x30 else 0x31)
        }
    }

    /** Encodes and hashes the sequence using an externally supplied bijection. */
    fun positionedSequence(positions: Map<ByteKey, Int>): PositionedSequence {
        val sources = blankRefs.keys
        val values = positions.values.sorted()
        require(positions.keys == sources && values == (0 until sources.size).toList()) {
            "positions must bijectively cover the input's blank nodes"
        }
        val encodings = lines.indices.map { mask(it, positions) }.sortedWith(::compareByteArrays)
        val digest = Blake3Digest(256)
        digest.init(Blake3Parameters.context(LINE_CONTEXT.encodeToByteArray()))
        digest.update(uint(encodings.size.toLong()), 0, 8)
        for (encoding in encodings) digest.update(encoding, 0, encoding.size)
        val out = ByteArray(digest.digestSize)
        digest.doFinal(out, 0)
        return PositionedSequence(encodings, out)
    }
}
