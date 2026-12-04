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
    fun firstGenerationTermsRetainWideCborTextThroughTheFoldAndReport() {
        val unit = ByteArray(1 shl 18) { 'a'.code.toByte() }
        val lexical = WireBytes.of(List(8192) { unit } + listOf("😺".encodeToByteArray()))
        val writer = Writer()
        var previous = writer.head()
        fun frame(kind: String, data: CborValue): WireBytes {
            val fields = cborMap(text("t") to text(kind), text("prev") to bytes(previous), text("d") to data)
            previous = contentId(fields)
            val encoded = EncodedBytes()
            encodeInto(encoded, CborMap(fields.value + (text("id") to bytes(previous))))
            return encoded.finish()
        }
        val terms = frame("terms", cborArray(
            cborMap(text("k") to uint(0), text("v") to text("urn:s")),
            cborMap(text("k") to uint(1), text("v") to decodeText(lexical)),
        ))
        val quads = frame("quads", cborArray(cborArray(uint(0), uint(0), uint(1))))
        val file = WireBytes.join(listOf(WireBytes.of(writer.toBytes()), terms, quads))
        val result = readFile(file, ContentCapacity(), ReadInputs()) as ReadOutcome.Read
        val prefix = """{"blobs":{},"diagnostics":[],"mode":"default","nquads":["<urn:s> <urn:s> """ + "\\\""
        val suffix = """\" ."],"opaque_reasons":[],"profiles":["dist"],"quads":1,"segment_heads":["${hex(previous)}"],""" +
            """"segments":1,"streamable":[{"claimed":false,"covered":0,"tail":0}],"suppressions":0,"terms":2}"""
        val expected = WireBytes.join(listOf(WireBytes.of(prefix.encodeToByteArray()), lexical, WireBytes.of(suffix.encodeToByteArray())))
        assertReport(expected, result.fileView)
    }

    @Test
    fun firstGenerationTextKeepsUtf8DecoderStateAcrossByteSpans() {
        val prefix = ByteArray(32767) { 65 }
        val suffix = byteArrayOf(0x98.toByte(), 0xba.toByte(), 0xe2.toByte(), 0x82.toByte(), 33, 0xf0.toByte())
        val parts = listOf(prefix, byteArrayOf(0xf0.toByte()), byteArrayOf(0x9f.toByte()), suffix)
        val decoded = decodeText(WireBytes.of(parts))
        val expected = (prefix + byteArrayOf(0xf0.toByte(), 0x9f.toByte()) + suffix).decodeToString()
        assertEquals(expected, decoded.value)
        assertEquals(CborText(expected), decoded)
        assertEquals(expected.hashCode(), decoded.hashCode())
    }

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
        assertReport(summary, encoded.fileView)
    }

    private fun assertReport(summary: WireBytes, file: WireBytes) {
        assertTrue(summary.size in (1L shl 31) until (1L shl 32))
        val header = ByteBuffer.allocate(7).put(0x82.toByte()).put(1).put(0x5a).putInt(summary.size.toInt()).array()
        assertEquals(0, file.compareTo(WireBytes.join(listOf(WireBytes.of(header), summary))))
    }
}
