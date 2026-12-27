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
import org.junit.jupiter.api.Tag

class FirstGenerationResultTest {
    @Test
    @Tag("heavy")
    fun malformedHeaderAndMetadataKeepTheKotlinSpellingAcrossWideBinaryAndTextFields() {
        val count = 8192
        val block = 1 shl 18
        fun repeated(unit: ByteArray, tail: ByteArray) = WireBytes.of(List(count) { unit } + listOf(tail))
        fun utf8(text: String) = WireBytes.of(text.encodeToByteArray())
        val octets = CborBytes(ByteString(repeated(ByteArray(block) { 0xfe.toByte() }, byteArrayOf(0xfe.toByte()))))
        val letters = repeated(ByteArray(block) { 'z'.code.toByte() }, byteArrayOf(122))
        val wrongMagic = CborTag(42, cborArray(cborMap(text("k") to octets), decodeText(letters)))
        val header = cborMap(text("v") to uint(1), text("gts") to wrongMagic)
        // Independent deterministic CBOR and BLAKE3, including the full binary metadata key.
        val last = "87553854af5cc4291a9d70ba5c053178bf8f0116b3c51c4517178bb399770ac3"
        val frame = cborMap(
            text("t") to text("meta"), text("prev") to bytes(byteArrayOf()), text("id") to bytes(parseHex(last)),
            text("d") to cborMap(uint(23) to CborBool(false), octets to uint(7)),
        )
        val wire = EncodedBytes().apply {
            encodeInto(this, CborTag(SELF_DESCRIBE_TAG, header))
            encodeInto(this, frame)
        }.finish()
        val graph = read(wire)
        assertEquals(listOf("DamagedFrame", "DamagedFrame"), graph.diagnostics.map { it.code })
        assertEquals(Diagnostic("DamagedFrame", "header self-hash mismatch", 0), graph.diagnostics.first())
        val hex = repeated("fe".repeat(block).encodeToByteArray(), "fe".encodeToByteArray())
        val key = WireBytes.join(listOf(utf8("CborBytes(value=h'"), hex, utf8("')")))
        val diagnostic = WireBytes.join(listOf(
            utf8("unsupported header magic/version CborTag(tag=42, value=CborArray(value=[CborMap(value=[(CborText(value=k), "),
            key, utf8(")]), CborText(value="), letters, utf8(")]))/CborUInt(value=1)"),
        ))
        assertEquals(0, graph.diagnostics.last().detailText.utf8.compareTo(diagnostic))
        val stored = graph.storedMeta.single { it.value == uint(7) }
        assertEquals(0, stored.key.utf8.compareTo(key))
        assertEquals(MetaEntry("CborUInt(value=23)", CborBool(false)), graph.segmentMeta.single().first())
        val result = readFile(wire, ContentCapacity(), ReadInputs()) as ReadOutcome.Read
        val summary = """{"blobs":{},"diagnostics":["DamagedFrame","DamagedFrame"],"mode":"default","nquads":[],"opaque_reasons":[],""" +
            """"profiles":["generic"],"quads":0,"segment_heads":["$last"],"segments":1,"streamable":[{"claimed":false,"covered":0,"tail":0}],"suppressions":0,"terms":0}"""
        kotlin.test.assertContentEquals(byteArrayOf(0x82.toByte(), 1) + encode(bytes(summary.encodeToByteArray())), result.fileEncoding)
    }

    @Test
    fun damagedOpaqueAndSegmentHeadHaveIndependentMutableArrays() {
        val header = Writer()
        val frame = cborMap(text("t") to text("quads"), text("d") to cborArray(), text("prev") to bytes(header.head()), text("id") to bytes(byteArrayOf(42)))
        val wire = header.toBytes() + encode(frame)
        val headFirst = read(wire)
        headFirst.segmentHeads.single()[0] = 9
        assertEquals(42, headFirst.opaque.single().id.single().toInt())
        val opaqueFirst = read(wire)
        opaqueFirst.opaque.single().id[0] = 8
        assertEquals(42, opaqueFirst.segmentHeads.single().single().toInt())
    }

    @Test
    @Tag("heavy")
    fun damagedIdentitiesRetainTheirBytesInLinksLayoutAndTheWholeResult() {
        val unit = ByteArray(1 shl 18) { it.toByte() }
        val repeats = 8192
        val identity = CborBytes(ByteString(WireBytes.of(List(repeats) { unit } + listOf(byteArrayOf(0)))))
        val ordinary = Writer()
        val streamable = Writer(layout = "streamable")
        val indexId = "61ac6098f4ffc8471f5b7f71b01d8bb35199e606d13cd5447fc959b644cc9983"
        fun damaged(previous: ByteArray, id: CborBytes = identity) =
            cborMap(text("t") to text("quads"), text("d") to cborArray(), text("prev") to bytes(previous), text("id") to id)
        val index = cborMap(
            text("t") to text("index"), text("prev") to identity, text("id") to bytes(parseHex(indexId)),
            text("d") to cborMap(text("count") to uint(1), text("head") to identity),
        )
        val damagedHeader = cborMap(text("gts") to text(MAGIC), text("v") to uint(1), text("id") to identity)
        val wire = EncodedBytes().apply {
            write(ordinary.toBytes())
            encodeInto(this, damaged(ordinary.head()))
            write(streamable.toBytes())
            encodeInto(this, damaged(streamable.head()))
            encodeInto(this, index)
            encodeInto(this, CborTag(SELF_DESCRIBE_TAG, damagedHeader))
        }.finish()

        val graph = read(wire)
        assertEquals(listOf(
            Diagnostic("DamagedFrame", "frame self-hash mismatch", 1),
            Diagnostic("DamagedFrame", "frame self-hash mismatch", 3),
            Diagnostic("DamagedFrame", "header self-hash mismatch", 5),
        ), graph.diagnostics)
        assertEquals(listOf(identity.value, identity.value), graph.storedOpaque.map { it.id })
        assertEquals(listOf(identity.value, ByteString(parseHex(indexId)), identity.value), graph.storedHeads)
        val layout = graph.segmentStreamable[1]
        assertEquals(identity.value, layout.copy(tail = 2).headBytes)
        assertEquals(1, layout.covered)
        assertEquals(0, layout.tail)

        // The independent Python GTS1 index hashes this byte string twice. Its report spelling is lowercase.
        val hexUnit = java.util.HexFormat.of().formatHex(unit).encodeToByteArray()
        val hexHead = WireBytes.of(List(repeats) { hexUnit } + listOf("00".encodeToByteArray()))
        fun utf8(text: String) = WireBytes.of(text.encodeToByteArray())
        val plainLayout = """{"claimed":false,"covered":0,"tail":0}"""
        val summary = WireBytes.join(listOf(
            utf8("""{"blobs":{},"diagnostics":["DamagedFrame","DamagedFrame","DamagedFrame"],"mode":"default","nquads":[],"opaque_reasons":["damaged","damaged"],""" +
                """"profiles":["dist","dist","generic"],"quads":0,"segment_heads":[""""),
            hexHead, utf8("""","$indexId",""""), hexHead,
            utf8(""""],"segments":3,"streamable":[$plainLayout,{"claimed":true,"covered":1,"tail":0,"head":""""), hexHead,
            utf8(""""},$plainLayout],"suppressions":0,"terms":0}"""),
        ))
        val result = readFile(wire, ContentCapacity(), ReadInputs()) as ReadOutcome.Read
        assertReport(summary, result.fileView)

        // The final octet alone invalidates both the next prev and the index head.
        val revised = identity.value.view.patched(listOf((identity.value.view.size - 1) to byteArrayOf(1)))
        val mismatched = EncodedBytes().apply {
            write(streamable.toBytes())
            encodeInto(this, damaged(streamable.head(), CborBytes(ByteString(revised))))
            encodeInto(this, index)
        }
        val changed = read(mismatched.finish())
        assertEquals(listOf("DamagedFrame", "BrokenChain", "StreamableLayoutError"), changed.diagnostics.map { it.code })
        assertEquals(identity.value, changed.segmentStreamable.single().headBytes)
    }

    @Test
    @Tag("heavy")
    fun unrecognizedFrameAndCodecNamesRetainWideDiagnostics() {
        val unit = ByteArray(1 shl 18) { 'x'.code.toByte() }
        val spelling = decodeText(WireBytes.of(List(8192) { unit }))
        val headerId = parseHex("171e0534d8cded0c42ed03071f8179ac76c29b33df0d7cccd24b38737134411f")
        val unknownId = parseHex("66f74a6d77ed9104d8c6c61f2fff9950ad1e9c8fe3625b8c123f77ac32dec632")
        val lastId = "350f7158bf42584c36cbe6ff25d9dfcf648d93bb7af69eeed02a831bb2a69f10"
        val header = cborMap(
            text("gts") to text(MAGIC), text("v") to uint(1), text("prof") to text("dist"),
            text("cat") to cborMap(uint(0) to cborMap(text("name") to spelling, text("cls") to spelling)),
            text("id") to bytes(headerId),
        )
        val frame = cborMap(text("t") to spelling, text("prev") to bytes(headerId), text("d") to cborArray(), text("id") to bytes(unknownId))
        val coded = cborMap(text("t") to text("blob"), text("prev") to bytes(unknownId), text("d") to bytes(byteArrayOf()), text("x") to cborArray(uint(0)), text("id") to bytes(parseHex(lastId)))
        val wire = EncodedBytes()
        listOf(CborTag(SELF_DESCRIBE_TAG, header), frame, coded).forEach { encodeInto(wire, it) }
        val graph = read(wire.finish())
        assertEquals(listOf("UnknownFrameType", "UnknownCodec"), graph.diagnostics.map { it.code })
        assertEquals(spelling.surroundedBy("unsupported frame type '", "'"), graph.diagnostics.first().detailText)
        assertEquals(spelling.surroundedBy("unsupported codec "), graph.diagnostics.last().copy(frameIndex = 2).detailText)
        val expected = """{"blobs":{},"diagnostics":["UnknownFrameType","UnknownCodec"],"mode":"default","nquads":[],"opaque_reasons":["unknown-codec","unknown-frame-type"],""" +
            """"profiles":["dist"],"quads":0,"segment_heads":["$lastId"],"segments":1,"streamable":[{"claimed":false,"covered":0,"tail":0}],"suppressions":0,"terms":0}"""
        assertEquals(expected, foldSummaryBytes(graph).toByteArray().decodeToString())
    }

    @Test
    @Tag("heavy")
    fun firstGenerationReportKeepsWideTermsReasonsAndSnapshotFieldsAcrossSegments() {
        val unit = ByteArray(1 shl 18) { 'a'.code.toByte() }
        val lexical = WireBytes.of(List(8192) { unit } + listOf("😺".encodeToByteArray()))
        val spelling = decodeText(lexical)
        val writer = Writer()
        var previous = writer.head()
        // Independently computed CBOR frame IDs avoid hashing the large fields twice in this test.
        fun frame(kind: String, id: String, data: CborValue): WireBytes {
            val fields = cborMap(text("t") to text(kind), text("prev") to bytes(previous), text("d") to data)
            previous = java.util.HexFormat.of().parseHex(id)
            val encoded = EncodedBytes()
            encodeInto(encoded, CborMap(fields.value + (text("id") to bytes(previous))))
            return encoded.finish()
        }
        val terms = frame("terms", "f3efb0982b2e1e1c71aa3ed13c95323393cf30dc61db263a1e00510c66dbabbe", cborArray(
            cborMap(text("k") to uint(0), text("v") to text("urn:s")),
            cborMap(text("k") to uint(1), text("v") to spelling),
        ))
        val quads = frame("quads", "0f35791a30a284781586a869aadce45e630463858d2f8864e020d8140f31a291", cborArray(cborArray(uint(0), uint(0), uint(1))))
        val suppression = frame("suppress", "bf0a65ae5da9db12041402b96c5e596eee5015b749107e52a3edd5df14d1fab4", cborMap(text("reason") to spelling, text("targets") to cborArray()))
        val digest = "blake3:f20032be2f233e4a50e104b74c364d4182046481175e3496ca880f9c3eeb045e"
        val snapshot = frame("snapshot", "bf84fa24b2f207c7d7ebd2f284f82d6f870077b6705e2419f575d7a1949d2dac", cborMap(
            text("meta") to cborMap(spelling to uint(1)),
            text("blobs") to cborMap(text(digest) to CborBytes(ByteString(lexical))),
        ))
        val opaque = frame("opaque", "208063779d46e93649609d96bf0e0212a2e0b93d5762d5b6dfcfcc820c690eb1", cborMap(text("reason") to spelling))
        val header = WireBytes.of(writer.toBytes())
        val file = WireBytes.join(listOf(header, terms, quads, suppression, snapshot, opaque, header))
        val result = readFile(file, ContentCapacity(), ReadInputs()) as ReadOutcome.Read
        val blob = """{"mt":"application/octet-stream","size":${lexical.size}}"""
        val prefix = """{"blobs":{"$digest":$blob},"diagnostics":[],"mode":"default","nquads":["<urn:s> <urn:s> """ + "\\\""
        val middle = """\" ."],"opaque_reasons":[""""
        val streamable = """{"claimed":false,"covered":0,"tail":0}"""
        val suffix = """"],"profiles":["dist","dist"],"quads":1,"segment_heads":["${hex(previous)}","${hex(writer.head())}"],""" +
            """"segments":2,"streamable":[$streamable,$streamable],"suppressions":1,"terms":2}"""
        val expected = WireBytes.join(listOf(
            WireBytes.of(prefix.encodeToByteArray()), lexical, WireBytes.of(middle.encodeToByteArray()), lexical, WireBytes.of(suffix.encodeToByteArray()),
        ))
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

    @Test
    fun repeatedShortTripleTermsShareTheirExpandedJson() {
        val depth = 32
        val terms = mutableListOf<Term>()
        val length = LongArray(depth + 1)
        val open = "<<( "
        val middle = " <urn:p> "
        val close = " )>>"
        val subject = "<urn:s>"
        length[0] = subject.length.toLong()
        fun chain(): Int {
            var last = terms.size
            terms.add(Term(TermKind.IRI, "urn:s"))
            val predicate = terms.size
            terms.add(Term(TermKind.IRI, "urn:p"))
            for (level in 1..depth) {
                terms.add(Term(TermKind.TRIPLE, "", triple = Triple(last, predicate, last)))
                last = terms.lastIndex
                length[level] = length[level - 1] * 2 + open.length + middle.length + close.length
            }
            return last
        }
        val first = chain()
        val second = chain()
        val larger = terms.size
        terms.add(Term(TermKind.IRI, "urn:q"))
        val writer = Writer()
        writer.addTerms(terms)
        writer.addQuads(listOf(Quad(second, larger, 0), Quad(first, 1, 0)))
        val wire = (readFile(writer.toBytes(), ContentCapacity(), ReadInputs()) as ReadOutcome.Read).fileView
        val prefix = """{"blobs":{},"diagnostics":[],"mode":"default","nquads":[""""
        val between = """ <urn:p> <urn:s> .",""""
        val suffix = """ <urn:q> <urn:s> ."],"opaque_reasons":[],"profiles":["dist"],"quads":2,"segment_heads":["${hex(writer.head())}"],""" +
            """"segments":1,"streamable":[{"claimed":false,"covered":0,"tail":0}],"suppressions":0,"terms":${terms.size}}"""
        val summarySize = prefix.length + 2 * length[depth] + between.length + suffix.length
        val head = byteArrayOf(0x82.toByte(), 1, 0x5b) + ByteBuffer.allocate(8).putLong(summarySize).array()
        val at = head.size.toLong() + prefix.length
        assertTrue(length[depth] > (1L shl 36))
        assertEquals(head.size + summarySize, wire.size)
        kotlin.test.assertContentEquals(head + prefix.encodeToByteArray(), wire.copyOfRange(0, at))
        val splitAt = at + length[depth]
        assertEquals(between, wire.copyOfRange(splitAt, splitAt + between.length).decodeToString())
        assertEquals(suffix, wire.copyOfRange(wire.size - suffix.length, wire.size).decodeToString())
        // Descend alternating sides of the shared triple and check both boundaries of every child.
        var offset = at
        for (level in depth downTo 1) {
            val left = offset + open.length
            val split = left + length[level - 1]
            val right = split + middle.length
            val end = right + length[level - 1]
            assertEquals(open, wire.copyOfRange(offset, left).decodeToString())
            assertEquals(middle, wire.copyOfRange(split, right).decodeToString())
            assertEquals(close, wire.copyOfRange(end, end + close.length).decodeToString())
            offset = if (level % 2 == 0) right else left
        }
        assertEquals(subject, wire.copyOfRange(offset, offset + subject.length).decodeToString())
    }

    @Test
    fun lineBreaksInsideRepeatedBlankLabelsSplitJsonAtNonemptyPhysicalLines() {
        val writer = Writer()
        writer.addTerms(listOf(
            Term(TermKind.BNODE, "a\r\nb\n\nc"), Term(TermKind.IRI, "urn:p"),
            Term(TermKind.TRIPLE, "", triple = Triple(0, 1, 0)),
        ))
        writer.addQuads(listOf(Quad(0, 1, 2)))
        val graph = read(writer.toBytes())
        val report = foldSummaryBytes(graph).toByteArray().decodeToString()
        assertEquals(foldSummaryJson(graph), report)
        assertTrue(report.contains("""["_:a","b","c <urn:p> <<( _:a","b","c <urn:p> _:a","b","c )>> ."]"""))
    }

    @Test
    fun orderedRepairsOfASlicedSharedViewOnlyChangeTheNamedOccurrence() {
        val unit = WireBytes.of("abcdefgh".encodeToByteArray())
        val body = WireBytes.join(listOf(unit, unit)).slice(3, 14)
        val revised = body.patched(listOf(4L to "XYZ".encodeToByteArray(), 3L to "12".encodeToByteArray()))
        assertEquals("def12YZcdef", revised.toByteArray().decodeToString())
        assertEquals("defghabcdef", body.toByteArray().decodeToString())
        assertEquals(3L, revised.commonPrefix(body))
    }

    private fun assertReport(summary: WireBytes, file: WireBytes) {
        assertTrue(summary.size >= (1L shl 31))
        val payloadHead = if (summary.size < (1L shl 32)) {
            ByteBuffer.allocate(5).put(0x5a).putInt(summary.size.toInt())
        } else {
            ByteBuffer.allocate(9).put(0x5b).putLong(summary.size)
        }
        val header = byteArrayOf(0x82.toByte(), 1) + payloadHead.array()
        assertEquals(0, file.compareTo(WireBytes.join(listOf(WireBytes.of(header), summary))))
    }
}
