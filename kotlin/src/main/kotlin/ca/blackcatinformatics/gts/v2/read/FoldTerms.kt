// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import java.math.BigInteger

/** Measure and lower the interned terms handed to L1 by a P3 fold. */

private const val RDF = "http://www.w3.org/1999/02/22-rdf-syntax-ns#"
private val NESTED_PAYLOAD = byteArrayOf(0x82.toByte(), 0x05, 0x84.toByte(), 0x81.toByte(), 0x01, 0x81.toByte(), 0x01, 0x81.toByte(), 0x01, 0x81.toByte(), 0x01)
private const val NESTED_CONTEXT = "gts2 nested term"

/** Distinct nested terms would receive the same L1 source identifier. */
class TermNodeCollision : RuntimeException("distinct nested terms share an L1 source identifier")

private fun datatypeOf(term: LanguageLiteral): String = RDF + (if (term.direction == null) "langString" else "dirLangString")

private fun textLength(text: String): Long = text.toByteArray(Charsets.UTF_8).size.toLong()

private fun TermPool.labelTerm(ref: Int): LabelTerm {
    val term = term(ref)
    require(term is LabelTerm) { "a term by reference is not labelled" }
    return term
}

private fun leafWeight(term: LabelTerm): Long =
    when (term) {
        is Blank -> 9L
        is Iri -> 9L + textLength(term.text)
        is TypedLiteral -> 19L + textLength(term.lexical) + textLength(term.datatype)
        is LanguageLiteral ->
            27L + textLength(term.lexical) + textLength(term.language) + datatypeOf(term).length + (if (term.direction != null) 1 else 0)
        is Triple -> throw AssertionError("triple weights depend on their components")
    }

private fun directionOf(direction: Direction?): LiteralDirection? =
    when (direction) {
        null -> null
        Direction.LTR -> LiteralDirection.LTR
        Direction.RTL -> LiteralDirection.RTL
    }

/** Tracks only terms reached from the RDF lines and named record slots. */
class FoldTerms(private val pool: TermPool) {
    private val weights = LinkedHashMap<Int, BigInteger>()
    private val nested = LinkedHashSet<Int>()
    private val sources = HashMap<Int, ByteArray>()
    private val lowered = HashMap<Int, Int>()
    private val components = LinkedHashMap<Int, List<Int>>()
    private val termNodes = HashMap<Int, Int>()
    val blankSources = HashMap<Int, ByteArray>()
    val nodeSources = HashMap<Int, ByteArray>()

    /** Weighs one term and discovers its nested terms without encoding them. */
    fun weight(ref: Int): BigInteger {
        val pending = arrayListOf(ref)
        while (pending.isNotEmpty()) {
            val current = pending.last()
            if (current in weights) {
                pending.removeAt(pending.lastIndex)
                continue
            }
            val term = pool.labelTerm(current)
            if (term !is Triple) {
                weights[current] = leafWeight(term).toBigInteger()
                pending.removeAt(pending.lastIndex)
                continue
            }
            val children = listOf(term.subject, term.predicate, term.obj)
            val unmeasured = children.filter { it !in weights }
            if (unmeasured.isNotEmpty()) {
                pending.addAll(unmeasured)
                continue
            }
            var weight = BigInteger.ONE
            for (child in children) {
                if (pool.term(child) is Triple) {
                    nested.add(child)
                    weight += BigInteger.valueOf(9)
                } else {
                    weight += weights.getValue(child)
                }
            }
            weights[current] = weight
            pending.removeAt(pending.lastIndex)
        }
        return weights.getValue(ref)
    }

    /** The fixed term node and record framing replace the triple tag. */
    val nestedWeight: BigInteger get() = nested.sumOf { BigInteger.valueOf(36) + weights.getValue(it) }

    /** Constructs the lowered terms after admitting the fold's weight. Throws [TermNodeCollision]. */
    fun lower(): LabellingTerms {
        val terms = LabellingTerms()
        val seen = HashSet<ByteKey>()
        // A term gets a weight after each of its components.
        for (ref in weights.keys) {
            val term = pool.labelTerm(ref)
            val lowerTerm: Any =
                when (term) {
                    is Blank -> {
                        val source = CborOut.encode(listOf(term.segment, term.label))
                        blankSources[ref] = source
                        LabellingBlank(source)
                    }
                    is Iri -> LabellingIri(term.text.toByteArray())
                    is TypedLiteral -> LabellingLiteral(ByteKey(term.lexical.toByteArray()), ByteKey(term.datatype.toByteArray()))
                    is LanguageLiteral ->
                        LabellingLiteral(
                            ByteKey(term.lexical.toByteArray()),
                            ByteKey(datatypeOf(term).toByteArray()),
                            ByteKey(term.language.toByteArray()),
                            directionOf(term.direction),
                        )
                    is Triple -> {
                        val parts = listOf(term.subject, term.predicate, term.obj)
                        val children = parts.map { component(it) }
                        val tripleTerm = Triple(children[0], children[1], children[2])
                        if (ref in nested) {
                            val digest = ByteKey(contextDigest(NESTED_CONTEXT, CborOut.encode(parts.map { source(it) })))
                            if (!seen.add(digest)) throw TermNodeCollision()
                            val source = CborOut.encode(listOf(digest.bytes))
                            nodeSources[ref] = source
                            termNodes[ref] = terms.add(LabellingBlank(source))
                            components[ref] = children
                        }
                        tripleTerm
                    }
                }
            this.lowered[ref] = terms.add(lowerTerm)
        }
        return terms
    }

    fun lowered(ref: Int): Int = lowered.getValue(ref)

    private fun component(ref: Int): Int = if (pool.term(ref) is Triple) termNodes.getValue(ref) else lowered.getValue(ref)

    private fun source(ref: Int): ByteArray {
        val cached = sources[ref]
        if (cached != null) return cached
        val source =
            when (val term = pool.labelTerm(ref)) {
                is Triple -> nodeSources.getValue(ref)
                is Blank -> CborOut.encode(listOf(0, contextDigest(NESTED_CONTEXT, blankSources.getValue(ref))))
                is Iri -> CborOut.encode(CborOut.encode(listOf(1, term.text)))
                is TypedLiteral -> CborOut.encode(CborOut.encode(listOf(2, term.lexical, 1, term.datatype)))
                is LanguageLiteral -> {
                    val form = when (term.direction) {
                        null -> 2
                        Direction.LTR -> 3
                        Direction.RTL -> 4
                    }
                    CborOut.encode(CborOut.encode(listOf(2, term.lexical, form, term.language)))
                }
            }
        sources[ref] = source
        return source
    }

    /** The records that bind each nested term node to its components. */
    fun records(): Sequence<RecordLine> =
        components.asSequence().map { (ref, parts) -> RecordLine(NESTED_PAYLOAD, listOf(termNodes.getValue(ref)) + parts) }
}
