// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
import java.io.ByteArrayOutputStream

/** Canonical GTS v2 binding and suppression frames (P3 sections 11.3 and 11.4). */

private fun referentBody(value: Referent): RecordBody =
    when (value) {
        is BlobReference -> listOf(1, listOf(value.algorithm, value.digest.bytes))
        is FrameReference -> listOf(2, value.identifier.bytes)
        is StateReference -> listOf(3, value.identifier.bytes)
    }

private fun bindingRecord(term: ResolvedLeaf, referent: Referent): RecordBody = listOf(RecordSlot(term), referentBody(referent))

/** The body of a suppression frame entry: its kind and its target field. */
private fun suppressionRecord(suppression: ResolvedSuppression): RecordBody {
    val kind = suppression.kind
    val slots = suppression.terms.map { RecordSlot(it) }
    val target: Any =
        when (kind) {
            SuppressionKind.BLOB -> {
                val blob = suppression.referent as BlobReference
                listOf(blob.algorithm, blob.digest.bytes)
            }
            SuppressionKind.BINDING -> {
                check(suppression.referent != null && slots.size == 1)
                bindingRecord(slots[0].term, requireNotNull(suppression.referent))
            }
            SuppressionKind.QUAD, SuppressionKind.REIFIER_BINDING, SuppressionKind.ANNOTATION -> {
                val graph: List<Any> = if (suppression.graph == null) listOf(1) else listOf(2, RecordSlot(suppression.graph))
                slots + listOf(graph)
            }
            else -> {
                check(slots.size == 1)
                slots[0]
            }
        }
    return listOf(kind.code, target)
}

private fun arrayHeadOf(length: Int): ByteArray {
    val argument = CborOut.encode(length)
    argument[0] = (0x80 or argument[0].toInt()).toByte()
    return argument
}

private fun encodePartOf(part: Any): ByteArray = if (part is ArrayHead) arrayHeadOf(part.length) else CborOut.encode(part)

private fun encodeRecord(body: RecordBody, ground: List<GroundTerm>, termIds: Map<Int, Int>): ByteArray {
    val payload = ByteArrayOutputStream()
    for (part in recordParts(body, ground, wire = true)) {
        if (part is RecordSlot) {
            val term = part.term
            if (term !is TermRef) throw AssertionError("unresolved record slot")
            payload.write(CborOut.encode(listOf(1, termIds.getValue(term.id))))
        } else {
            payload.write(encodePartOf(part))
        }
    }
    return payload.toByteArray()
}

/** Yields sorted canonical bindings followed by the suppression frames. */
fun canonicalRecordFrames(records: RecordFold, termIds: Map<Int, Int>): Sequence<EncodedFrame> =
    sequence {
        val bindings = records.bindings.asSequence().map { bindingRecord(it.term, it.referent) }
        val suppression = records.suppression.asSequence().map { suppressionRecord(it) }
        for ((kind, bodies) in listOf(6uL to bindings, 7uL to suppression)) {
            val entries = LinkedHashSet<ByteString>()
            for (body in bodies) entries.add(ByteString(encodeRecord(body, records.groundTerms, termIds)))
            val sorted = entries.sortedWith { left, right -> compareByteArrays(left.bytes, right.bytes) }
            for (batch in sorted.chunked(ROWS_PER_FRAME)) {
                val count = batch.size
                val joined = ByteArrayOutputStream()
                joined.write(arrayHeadOf(count))
                for (entry in batch) joined.write(entry.bytes)
                yield(EncodedFrame(kind, listOf(count), joined.toByteArray()))
            }
        }
    }
