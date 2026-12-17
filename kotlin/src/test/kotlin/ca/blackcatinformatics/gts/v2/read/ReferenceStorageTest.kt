// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.WireBytes
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.util.HexFormat
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import org.junit.jupiter.api.condition.EnabledIfSystemProperty

@EnabledIfSystemProperty(named = "os.arch", matches = "(?i)amd64|x86_64")
class ReferenceStorageTest {
    // The P3 inline binary literal contains 2^31 octets of 0xab. Its deterministic CBOR adds 13 bytes.
    private val decodedLength = (1L shl 31) + 13
    private val hex = HexFormat.of()

    /** The one-shot libzstd 1.5.7 result. A split RLE block decodes identically but differs on the wire. */
    private fun storedTerms(splitBlock: Boolean): ByteArray = ByteArrayOutputStream().apply {
        write(hex.parseHex("28b52ffd80800d000080ac000068828182068182055a80000000ab0100f0ff39f802"))
        val fullBlock = hex.parseHex("020010ab")
        if (splitBlock) {
            repeat(2) { write(hex.parseHex("020008ab")) }
        } else {
            write(fullBlock)
        }
        repeat(16382) { write(fullBlock) }
        write(hex.parseHex("690000abababababababababababab80"))
    }.toByteArray()

    private fun segment(splitBlock: Boolean): ByteArray {
        // The independent storage fixture below binds this historical registry 1 opener.
        val header = hex.parseHex("870102010181018202018101")
        val opener = requireNotNull(decodeHeader(header).identifier).bytes
        val content = listOf(0, listOf(listOf(6, 1)), 2, 64)
        val digest = hex.parseHex("cd22ec7d6345710a953bf352872c97c09b863117a63788629a4249126d441575")
        val fields = listOf(1, true, false, content, decodedLength, digest)
        val id = frameIdentifier(opener, WireBytes.join(fields.map(CborOut::encodeView)))
        val stored = storedTerms(splitBlock)
        val storage = listOf(2, ZSTD_CODEC, storedCheck(ZSTD_CODEC, stored))
        val terms = CborOut.encode(listOf(2) + fields + listOf(storage, stored, id, emptyList<Any>()))
        val root = RangeAccumulator(opener).apply { append(id) }.root()
        val claims = listOf(listOf(listOf(1, 1)), emptyList<Any>(), listOf(0, 0, 0, emptyList<Any>()), root.digest, listOf(1), emptyList<Any>())
        val index = encodePlainFrame(id, 15uL, listOf(1, id), CborOut.encode(claims))
        val placed = placeParity(listOf(header, terms, index), opener, 2)
        val offsets = encodeOffsets(placed.items.map { it.size.toULong() })
        val distance = placed.items.drop(requireNotNull(placed.indexPosition)).sumOf { it.size } + offsets.size
        return WireBytes.of(placed.items + listOf(offsets, encodeLocator(distance.toULong()))).toByteArray()
    }

    private fun storageVerdict(input: ByteArray): CheckState {
        val capacity = ContentCapacity(decodedBytesPerFrame = decodedLength.toULong(), labelledBytesPerRead = 1uL)
        val read = readTyped(WireBytes.of(input), capacity, ReadInputs(holdsReferenceEncoder = true))
        val result = assertIs<TypedRead.Completed>(read).file.segments.single()
        assertEquals(VerifiedPayload, result.frames.first().result.payload)
        return result.result.canonical.storage
    }

    @Test
    fun verifiesReferenceStorageBeyondTheJvmArrayLimit() {
        val canonical = segment(splitBlock = false)
        // Complete file from Python's independent parity writer and the x86-64 reference C API.
        assertEquals("28c5b515c2f07d7092dfbbcafe544be027dbc1fe4e04773fee9dc82b5255941c",
            hex.formatHex(MessageDigest.getInstance("SHA-256").digest(canonical)))
        assertEquals(CheckState(CheckStatus.VERIFIED), storageVerdict(canonical))
    }

    @Test
    fun distinguishesAnotherValidEncodingOfTheSameWidePayload() {
        assertEquals(CheckState(CheckStatus.FAILED), storageVerdict(segment(splitBlock = true)))
    }
}
