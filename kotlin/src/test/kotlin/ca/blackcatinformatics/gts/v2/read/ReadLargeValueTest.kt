// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.WireBytes
import ca.blackcatinformatics.gts.v2.V2SegmentWriter
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import org.junit.jupiter.api.Tag

/** Large rebuilt values and long result arrays, read without a recorded corpus case. */
class ReadLargeValueTest {
    private fun hexBytes(text: String): ByteArray = java.util.HexFormat.of().parseHex(text)

    @Test
    @Tag("heavy")
    fun rebuiltOctetsRemainAvailableToProfilesAndLabelTheEntireHexadecimalLiteral() {
        val unit = ByteArray(1 shl 18) { 0xab.toByte() }
        val length = 1uL shl 31
        val copies = 8192
        val entry = listOf(unitDigest(unit), unit.size)
        // Independently computed BLAKE3 derive-key digests of the repeated octets and the L1 record line.
        val digest = hexBytes("6ad0ea22a00650ad49aedb38a1bfaf4d81f307a519ff2e4c6e377bfdf9b016cd")
        val writer = V2SegmentWriter()
        writer.append(8, CborOut.encode(listOf(entry[0])), unit)
        writer.append(11, CborOut.encode(listOf(digest, length, copies)), CborOut.encode(List(copies) { entry }))
        val terms = encodeTerms(listOf(TypedValueTerm(ValueReference(digest, length))))
        writer.append(1, CborOut.encode(terms.content), terms.payload)
        val bytes = WireBytes.of(writer.toBytes())
        fun read(capacity: ContentCapacity): ContentRead {
            val budget = WorkBudget(capacity.labellingUnits, capacity.cryptographicUnits)
            return readContent(bytes, capacity, ReadInputs(), ReadSetup(budget, SignatureVerifier(budget = budget), ValidatedSealing()))
        }
        val admitted = read(ContentCapacity())
        val fold = requireNotNull(admitted.fold)
        val (ref, _) = fold.values.single()
        assertEquals(length.toLong(), ProfileDataset(fold).octets(ref)?.size)
        assertContentEquals(hexBytes("4ec51546fbb977b6989e04d413408977413992ddcdd33ecfb13f8d4dbe24043f"), fold.contentDigest?.bytes)
        assertEquals(length, admitted.usage.rebuilt)
        val weight = 4294967380uL
        assertEquals(2uL * weight, admitted.usage.labelled)
        val refused = read(ContentCapacity(labelledBytesPerRead = weight - 1uL))
        assertEquals(0uL, refused.usage.labelled)
        assertEquals(length, refused.usage.rebuilt)
        assertEquals(listOf("refusal_weight", "refusal_weight"), refused.findings.filter { it.code == "labelling_refused" }.map { it.reason })
    }

    @Test
    fun integerOnlyResultArraysFlushTheirEncodedHeadBytes() {
        val entries = List(150000) { 1 }
        val encoded = CborOut.encodeView(entries)
        val spans = ArrayList<Int>()
        encoded.forEachChunk(0, encoded.size) { _, _, count -> spans.add(count) }
        kotlin.test.assertTrue(spans.size > 1 && spans.all { it <= 65536 })
        assertContentEquals(CborOut.encode(entries), encoded.toByteArray())
    }
}
