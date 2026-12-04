// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.WireBytes

import ca.blackcatinformatics.gts.ByteString

/** Wire records for GTS v2 bindings and suppression (P3 sections 6.3, 7.1 and 9.1). */

private const val DIGEST_SIZE = 32

/** A node of a leaf in preorder: a term identifier, a blank pair or a triple followed by its three children. */
sealed interface LeafNode

data class TermId(val id: ULong) : LeafNode

data class BlankPair(val frame: ByteString, val label: ByteString) : LeafNode

/** A triple node; `offset` locates it for diagnostics and does not take part in equality. */
class TripleLeaf(val offset: Long) : LeafNode {
    override fun equals(other: Any?): Boolean = other is TripleLeaf

    override fun hashCode(): Int = 1

    override fun toString(): String = "TripleLeaf"
}

typealias Leaf = List<LeafNode>

/** A referent of a binding; also the target of a `blob` suppression entry when a [BlobReference]. */
sealed interface Referent

/** The target of a suppression entry. */
sealed interface SuppressionTarget

data class BlobReference(val algorithm: ULong, val digest: ByteString) : Referent, SuppressionTarget

data class FrameReference(val identifier: ByteString) : Referent

data class StateReference(val identifier: ByteString) : Referent

data class Binding(val term: Leaf, val referent: Referent) : SuppressionTarget

enum class SuppressionKind(val code: Int) {
    TERM(1),
    QUAD(2),
    REIFIER(3),
    GRAPH(4),
    BLOB(5),
    REIFIER_BINDING(6),
    ANNOTATION(7),
    BINDING(8),
}

/** A suppression target that is a single leaf. */
data class LeafTarget(val leaf: Leaf) : SuppressionTarget

data class LineTarget(val terms: List<Leaf>, val graph: Leaf?) : SuppressionTarget

data class SuppressionEntry(val kind: SuppressionKind, val target: SuppressionTarget)

private class RecordsDecoder(data: WireBytes, private val registry: ULong) {
    val decoder = Decoder(data, 0, ::ContentError)
    private val triples = ArrayList<Leaf>()

    fun tag(last: ULong): ULong {
        val offset = decoder.offset
        val size = decoder.array()
        if (size == 0uL) throw ContentError(WireReason.WRONG_LENGTH, offset)
        val kind = contentCode(decoder, last, registry)
        if (size != 2uL) throw ContentError(WireReason.WRONG_LENGTH, offset)
        return kind
    }

    /** Returns the leaf's preorder nodes without using recursion. */
    fun leaf(): Leaf {
        val nodes = ArrayList<LeafNode>()
        var pending = 1
        var hasTriple = false
        while (pending != 0) {
            pending -= 1
            val offset = decoder.offset
            when (tag(3uL)) {
                1uL -> nodes.add(TermId(decoder.uint()))
                2uL -> {
                    decoder.record(2)
                    nodes.add(BlankPair(ByteString(decoder.bytes(DIGEST_SIZE)), ByteString(decoder.byteView())))
                }
                else -> {
                    decoder.record(3)
                    nodes.add(TripleLeaf(offset))
                    pending += 3
                    hasTriple = true
                }
            }
        }
        if (hasTriple) triples.add(nodes)
        return nodes
    }

    fun blob(): BlobReference {
        decoder.record(2)
        val algorithm = contentCode(decoder, 1uL, registry)
        return BlobReference(algorithm, ByteString(decoder.bytes(DIGEST_SIZE)))
    }

    fun referent(): Referent =
        when (tag(3uL)) {
            1uL -> blob()
            2uL -> FrameReference(ByteString(decoder.bytes(DIGEST_SIZE)))
            else -> StateReference(ByteString(decoder.bytes(DIGEST_SIZE)))
        }

    fun binding(): Binding {
        decoder.record(2)
        val term = leaf()
        return Binding(term, referent())
    }

    fun suppression(): SuppressionEntry {
        val code = tag(8uL)
        val kind = SuppressionKind.entries.first { it.code.toULong() == code }
        val target: SuppressionTarget =
            when (kind) {
                SuppressionKind.TERM, SuppressionKind.REIFIER, SuppressionKind.GRAPH -> LeafTarget(leaf())
                SuppressionKind.BLOB -> blob()
                SuppressionKind.BINDING -> binding()
                else -> {
                    val width = if (kind == SuppressionKind.REIFIER_BINDING) 2 else 3
                    decoder.record(width + 1)
                    val terms = List(width) { leaf() }
                    val graph = decoder.option { leaf() }
                    LineTarget(terms, graph)
                }
            }
        return SuppressionEntry(kind, target)
    }

    fun <T> records(expected: ULong, decode: () -> T): List<T> {
        val count = decoder.array()
        val records = ArrayList<T>()
        var remaining = count
        while (remaining > 0uL) {
            remaining -= 1uL
            records.add(decode())
        }
        if (decoder.offset != decoder.data.size) throw ContentError(WireReason.WRONG_LENGTH, decoder.offset)
        if (count != expected) throw ContentError(WireReason.INCONSISTENT_COUNTS, 0)
        for (leaf in triples) {
            val bad = tripleWithoutPair(leaf)
            if (bad != null) throw ContentError(WireReason.FORBIDDEN_COMBINATION, bad)
        }
        return records
    }
}

private fun tripleWithoutPair(leaf: Leaf): Long? {
    val flags = ArrayList<Boolean>()
    var invalid: Long? = null
    for (part in leaf.asReversed()) {
        if (part is TripleLeaf) {
            val subject = flags.removeAt(flags.lastIndex)
            val predicate = flags.removeAt(flags.lastIndex)
            val objectId = flags.removeAt(flags.lastIndex)
            val hasPair = subject || predicate || objectId
            if (!hasPair) invalid = part.offset
            flags.add(hasPair)
        } else {
            flags.add(part is BlankPair)
        }
    }
    return invalid
}

private fun entryCount(content: WireBytes): ULong {
    val header = Decoder(content, 0, ::ContentError)
    header.record(1)
    val count = header.uint()
    if (header.offset != header.data.size) throw ContentError(WireReason.WRONG_LENGTH, header.offset)
    return count
}

/** Checks binding records before term and referent resolution. */
fun decodeBindings(content: WireBytes, payload: WireBytes, registryVersion: ULong = 1uL): List<Binding> {
    val count = entryCount(content)
    val records = RecordsDecoder(payload, registryVersion)
    return records.records(count) { records.binding() }
}

/** Checks suppression records before term resolution and visibility checks. */
fun decodeSuppression(content: WireBytes, payload: WireBytes, registryVersion: ULong = 1uL): List<SuppressionEntry> {
    val count = entryCount(content)
    val records = RecordsDecoder(payload, registryVersion)
    return records.records(count) { records.suppression() }
}
