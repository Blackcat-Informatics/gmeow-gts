// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.EncodedBytes
import java.io.OutputStream
import java.math.BigInteger

/** P3 record payloads and term slots, including unresolved pairs. */

/** A term slot of a record body. */
data class RecordSlot(val term: ResolvedLeaf)

/** The head of an array of `length` elements. */
data class ArrayHead(val length: Int)

/**
 * A record body. Its fields are numbers ([Int], [ULong] or [Long]), [String], [ByteArray],
 * [RecordSlot] or a nested `List` of fields.
 */
typealias RecordBody = List<Any>

private fun referent(value: Referent): RecordBody =
    when (value) {
        is BlobReference -> listOf(1, listOf(value.algorithm, value.digest.bytes))
        is FrameReference -> listOf(2, value.identifier.bytes)
        is StateReference -> listOf(3, value.identifier.bytes)
    }

private fun bindingBody(term: ResolvedLeaf, referent: Referent): RecordBody = listOf(RecordSlot(term), referent(referent))

/** The kind of a suppression record and its target: a field, or a list of fields for the slot kinds. */
private fun suppressionBody(suppression: ResolvedSuppression): Pair<SuppressionKind, Any> {
    val kind = suppression.kind
    val slots = suppression.terms.map { RecordSlot(it) }
    if (kind == SuppressionKind.BLOB) {
        val blob = suppression.referent as BlobReference
        return kind to listOf(blob.algorithm, blob.digest.bytes)
    }
    if (kind == SuppressionKind.BINDING) {
        val referent = requireNotNull(suppression.referent)
        check(slots.size == 1)
        return kind to bindingBody(slots[0].term, referent)
    }
    if (kind == SuppressionKind.QUAD || kind == SuppressionKind.REIFIER_BINDING || kind == SuppressionKind.ANNOTATION) {
        val graph: List<Any> = if (suppression.graph == null) listOf(1) else listOf(2, RecordSlot(suppression.graph))
        return kind to (slots + listOf(graph))
    }
    check(slots.size == 1)
    return kind to slots[0]
}

private fun graphBodies(records: RecordFold): Sequence<RecordBody> =
    sequence {
        for (binding in records.bindings) yield(listOf(1, bindingBody(binding.term, binding.referent)))
        for (suppression in records.suppression) {
            val (kind, target) = suppressionBody(suppression)
            if (target is List<*> && kind != SuppressionKind.BLOB) {
                yield(listOf(2, listOf<Any>(kind.code) + target.filterNotNull()))
            } else {
                yield(listOf(2, listOf(kind.code, target)))
            }
        }
    }

/** The bodies of the records of a fold, in the order of bindings, suppression, blobs and values. */
fun recordBodies(records: RecordFold, blobs: BlobSet, values: Iterable<Pair<Int, TypedValue>>): Sequence<RecordBody> =
    sequence {
        yieldAll(graphBodies(records))
        for (blob in blobs.entries) {
            yield(
                listOf(
                    3,
                    listOf(
                        if (blob.present) 1 else 2,
                        listOf(blob.name.algorithm, blob.name.digest.bytes),
                        blob.length,
                        blob.mediaTypes,
                    ),
                ),
            )
        }
        for ((ref, value) in values) yield(listOf(4, listOf(value.kind, RecordSlot(TermRef(ref)))))
    }

/** Expands a body into array heads, slots and scalars; an unresolved pair or triple becomes its tagged form. */
fun recordParts(body: RecordBody, ground: List<GroundTerm>, wire: Boolean = false): Sequence<Any> =
    wideRecordParts(body, ground, wire).map {
        when (it) {
            is ByteString -> it.bytes
            is Utf8Field -> it.octets.bytes.decodeToString()
            else -> it
        }
    }

internal fun wideRecordParts(body: RecordBody, ground: List<GroundTerm>, wire: Boolean = false): Sequence<Any> =
    sequence {
        val pending = arrayListOf<Any>(body)
        while (pending.isNotEmpty()) {
            val field = pending.removeAt(pending.lastIndex)
            if (field is BlobMediaList) {
                yield(ArrayHead(field.keys.size))
                for (key in field.keys) yield(Utf8Field(key))
            } else if (field is List<*>) {
                yield(ArrayHead(field.size))
                for (element in field.asReversed()) pending.add(requireNotNull(element))
            } else if (field is RecordSlot && field.term is GroundRef) {
                when (val term = ground[field.term.index]) {
                    is GroundBlank -> {
                        val pair = listOf(term.pair.frame.bytes, term.pair.label)
                        pending.add(if (wire) listOf(2, pair) else listOf<Any>(2) + pair)
                    }
                    is GroundTriple -> {
                        val children = listOf(RecordSlot(term.subject), RecordSlot(TermRef(term.predicate)), RecordSlot(term.obj))
                        pending.add(if (wire) listOf(3, children) else listOf<Any>(3) + children)
                    }
                }
            } else {
                yield(field)
            }
        }
    }

/** Yields the named term slots of the graph records without assigning terms to unresolved pairs. */
fun namedRecordTerms(records: RecordFold): Sequence<Int> =
    sequence {
        for (body in graphBodies(records)) {
            for (part in wideRecordParts(body, records.groundTerms)) {
                if (part is RecordSlot && part.term is TermRef) yield(part.term.id)
            }
        }
    }

private fun headSize(value: ULong): Long =
    when {
        value < 24uL -> 1L
        value < 256uL -> 2L
        value < 65536uL -> 3L
        value < 4294967296uL -> 5L
        else -> 9L
    }

private fun numberOf(part: Any): ULong? =
    when (part) {
        is Int -> part.toULong()
        is ULong -> part
        is Long -> part.toULong()
        else -> null
    }

/** The weight of a record line: its tag, byte count and term list count, then each part. */
fun recordWeight(body: RecordBody, ground: List<GroundTerm>, terms: FoldTerms): BigInteger {
    // Line tag, payload byte count, and term list count.
    var weight = BigInteger.valueOf(17)
    for (part in wideRecordParts(body, ground)) {
        val number = numberOf(part)
        if (part is RecordSlot && part.term is TermRef) {
            weight += BigInteger.TWO + terms.weight(part.term.id)
        } else if (part is ArrayHead) {
            weight += headSize(part.length.toULong()).toBigInteger()
        } else if (number != null) {
            weight += headSize(number).toBigInteger()
        } else {
            val length = when (part) {
                is ByteString -> part.view.size
                is Utf8Field -> part.octets.size
                is String -> part.toByteArray(Charsets.UTF_8).size.toLong()
                is ByteArray -> part.size.toLong()
                else -> throw AssertionError("unresolved record slot")
            }
            weight += headSize(length.toULong()).toBigInteger() + length.toBigInteger()
        }
    }
    return weight
}

/** Lowers a record body to an L1 record line, taking each slot from the lowered terms. */
fun recordLine(body: RecordBody, ground: List<GroundTerm>, terms: FoldTerms): RecordLine {
    val payload = EncodedBytes()
    val refs = ArrayList<Int>()
    for (part in wideRecordParts(body, ground)) {
        if (part is RecordSlot) {
            if (part.term !is TermRef) throw AssertionError("unresolved record slot")
            payload.write(byteArrayOf(0x81.toByte(), 0x01))
            refs.add(terms.lowered(part.term.id))
        } else {
            writeRecordPart(payload, part)
        }
    }
    return RecordLine(ByteKey(payload.finish()), refs)
}

internal fun arrayHead(length: Int): ByteArray {
    val argument = CborOut.encode(length)
    argument[0] = (0x80 or argument[0].toInt()).toByte()
    return argument
}

internal fun writeRecordPart(out: OutputStream, part: Any) {
    if (part is ArrayHead) out.write(arrayHead(part.length)) else CborOut.write(out, if (part is ByteString) part.view else part)
}
