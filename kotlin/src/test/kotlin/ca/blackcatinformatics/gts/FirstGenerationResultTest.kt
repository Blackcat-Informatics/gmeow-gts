// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts

import ca.blackcatinformatics.gts.v2.read.ContentCapacity
import ca.blackcatinformatics.gts.v2.read.ReadInputs
import ca.blackcatinformatics.gts.v2.read.ReadOutcome
import ca.blackcatinformatics.gts.v2.read.readFile
import java.nio.ByteBuffer
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class FirstGenerationResultTest {
    @Test
    fun firstGenerationReadReturnsTheWholeReportAcrossTheSignedIntBoundary() {
        val lexical = "a".repeat(32767) + "😺" + "b".repeat((1 shl 18) - 32767)
        val terms = mutableListOf(Term(TermKind.IRI, "urn:s"), Term(TermKind.IRI, "urn:p"), Term(TermKind.LITERAL, lexical))
        terms.add(Term(TermKind.TRIPLE, "", triple = Triple(0, 1, 2)))
        val writer = Writer()
        fun utf8(value: String) = WireBytes.of(value.encodeToByteArray())
        var quoted = utf8("<<( <urn:s> <urn:p> \\\"$lexical\\\" )>>")
        repeat(13) {
            val previous = terms.lastIndex
            terms.add(Term(TermKind.TRIPLE, "", triple = Triple(previous, 1, previous)))
            quoted = WireBytes.join(listOf(utf8("<<( "), quoted, utf8(" <urn:p> "), quoted, utf8(" )>>")))
        }
        writer.addTerms(terms)
        writer.addAnnot(listOf(AnnotationEntry(0, 1, terms.lastIndex), AnnotationEntry(0, 1, 0)))
        val encoded = readFile(writer.toBytes(), ContentCapacity(), ReadInputs()) as ReadOutcome.Read

        val summary = WireBytes.join(listOf(
            utf8("""{"blobs":{},"diagnostics":[],"mode":"default","nquads":["<urn:s> <urn:p> """),
            quoted,
            utf8(""" .","<urn:s> <urn:p> <urn:s> ."],"opaque_reasons":[],"profiles":["dist"],"quads":0,"segment_heads":["${hex(writer.head())}"],""" +
                """"segments":1,"streamable":[{"claimed":false,"covered":0,"tail":0}],"suppressions":0,"terms":${terms.size}}"""),
        ))
        assertTrue(summary.size in (1L shl 31) until (1L shl 32))
        val header = ByteBuffer.allocate(7).put(0x82.toByte()).put(1).put(0x5a).putInt(summary.size.toInt()).array()
        assertEquals(0, encoded.fileView.compareTo(WireBytes.join(listOf(WireBytes.of(header), summary))))
    }
}
