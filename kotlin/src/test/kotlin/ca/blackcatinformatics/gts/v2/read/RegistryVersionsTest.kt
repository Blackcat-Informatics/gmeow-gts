// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.WireBytes
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs

/** The registry version by which a version 3 reader judges a value (P2-57 to P2-64). */
class RegistryVersionsTest : ProfileReadCorpus() {
    private val blob = "815820" + hex(blake3Derive("gts2 unit") { it.update("a".encodeToByteArray(), 0, 1) })
    private val codec2 = "83020250" + hex(blake3Derive("gts2 stored") { it.update(hex("810261"), 0, 3) }).take(32)
    private val geometry2 = "850200015820" + "00".repeat(32) + "5820" + "00".repeat(32)

    private fun header(version: Int, algorithm: String = "01", canonical: String = "8101", lineage: String = "8101"): ByteArray =
        hex("8701020$version${algorithm}8101$canonical$lineage")

    private fun headerIdentifier(header: ByteArray): ByteArray = blake3Derive("gts2 header") { it.update(header, 0, header.size) }

    /** A frame linked to `predecessor`. `type` is the frame type with its two flags. */
    private fun frame(
        predecessor: ByteArray,
        type: String = "08f5f4",
        content: String = blob,
        storage: String = "8101",
        payload: ByteArray = "a".encodeToByteArray(),
    ): ByteArray {
        val fields = hex(type + content) + CborOut.encode(payload.size) + CborOut.encode(payloadDigest(payload))
        return hex("8b02") + fields + hex(storage) + CborOut.encode(payload) + CborOut.encode(frameIdentifier(predecessor, fields)) + hex("80")
    }

    /** A header and one linked frame. */
    private fun file(
        version: Int,
        type: String = "08f5f4",
        content: String = blob,
        storage: String = "8101",
        payload: ByteArray = "a".encodeToByteArray(),
    ): ByteArray {
        val header = header(version)
        return header + frame(headerIdentifier(header), type, content, storage, payload)
    }

    /** The input that `build` makes around a resync item that states its own offset in the input, and that offset. */
    private fun holdingResync(version: Int, build: (ByteArray) -> ByteArray): Pair<ByteArray, Int> {
        var offset = 0
        while (true) {
            val fields = RESYNC_PATTERN.drop(1).toByteArray() + hex("0${version}0181018101") + CborOut.encode(offset) + hex("810180")
            val data = build(hex("8b") + fields + CborOut.encode(headerIdentifier(hex("8a") + fields)))
            val place = indexOfPattern(WireBytes.of(data), RESYNC_PATTERN, 0, data.size.toLong()).toInt()
            if (place == offset) return data to place
            offset = place
        }
    }

    private fun segments(data: ByteArray, access: Access): List<List<*>> {
        val outcome = readResult(data, ContentCapacity(access = access), ReadDeclaration(registryVersion = 3))
        val record = Cbor(assertIs<ResultOutcome.Record>(outcome).encoding).value() as List<*>
        return ((record[6] as List<*>)[1] as List<*>).map { it as List<*> }
    }

    /** The offset, the length and the first finding code, if any, of each segment. */
    private fun extents(data: ByteArray, access: Access): List<List<Int?>> =
        segments(data, access).map { segment ->
            val finding = (segment[17] as List<*>).firstOrNull() as List<*>?
            listOf(segment[1], segment[2], finding?.get(0)).map { (it as ULong?)?.toInt() }
        }

    /** The code and reason of each finding of the first segment, those of the version and the tail aside. */
    private fun findings(data: ByteArray, access: Access): List<Pair<Int, Int?>> {
        val segment = segments(data, access).first()
        val frames = (segment[16] as List<*>).flatMap { (it as List<*>)[10] as List<*> }
        return ((segment[17] as List<*>) + frames).map { found ->
            val fields = found as List<*>
            (fields[0] as ULong).toInt() to ((fields[1] as List<*>).getOrNull(1) as ULong?)?.toInt()
        }.filter { it.first !in setOf(4, 17, 44) }
    }

    @Test
    fun aValueIsUnknownOnlyAboveTheVersionOfTheReader() {
        val unregistered = 7 to 7
        val forbidden = 7 to 10
        val wrongLength = 7 to 5
        val unknownCodec = 5 to 1
        val unknownType = 5 to 2
        val critical = 6 to null
        val damaged = 30 to null
        val snapshot = hex("820283030180")
        // The input at a segment version, then the finding at versions 2, 3 and 4.
        val cases: Map<String, Pair<(Int) -> ByteArray, List<Pair<Int, Int?>?>>> =
            mapOf(
                "storage tag" to ({ v: Int -> file(v, storage = "820400") } to listOf(unregistered, unregistered, unknownCodec)),
                "malformed stored reference" to ({ v: Int -> file(v, storage = "83030000") } to listOf(forbidden, wrongLength, wrongLength)),
                "codec" to ({ v: Int -> file(v, storage = codec2) } to listOf(unregistered, unregistered, unknownCodec)),
                "frame type" to ({ v: Int -> file(v, "1863f4f4") } to listOf(unregistered, unregistered, unknownType)),
                "critical frame type" to ({ v: Int -> file(v, "1863f5f4") } to listOf(unregistered, unregistered, critical)),
                "snapshot frame with a storage tag" to
                    ({ v: Int -> file(v, "13f4f4", "80", "820400", snapshot) } to listOf(forbidden, unregistered, unknownCodec)),
                "critical source index frame" to
                    ({ v: Int -> file(v, "181af5f4", "850101010001") } to listOf(forbidden, forbidden, forbidden)),
                "hash algorithm" to ({ v: Int -> header(v, algorithm = "07") } to listOf(unregistered, unregistered, null)),
                "canonical form" to ({ v: Int -> header(v, canonical = "820207") } to listOf(unregistered, unregistered, null)),
                "term order" to
                    ({ v: Int -> file(v, "01f5f4", "8400818201010901", payload = ByteArray(0)) } to listOf(unregistered, unregistered, critical)),
                "item kind" to ({ v: Int -> file(v) + hex("820900") } to listOf(unregistered, unregistered, 5 to 84)),
                "parity geometry" to ({ v: Int -> file(v, "10f4f5", geometry2) } to listOf(damaged, damaged, unknownType)),
            )
        for ((name, case) in cases) {
            val (build, expected) = case
            for (access in listOf(Access.WHOLE, Access.FORWARD)) {
                expected.forEachIndexed { index, finding ->
                    assertEquals(listOfNotNull(finding), findings(build(index + 2), access), "$name, version ${index + 2}, $access")
                }
            }
        }
    }

    /** P1 6.7 judges framing as a reader of version 1 does, also at and after an opener that only this reader finds malformed. */
    @Test
    fun framingIsJudgedByVersionOneAtAnOpenerThatOnlyThisReaderFindsMalformed() {
        val malformed = 7
        val hash7 = { v: Int, item: ByteArray -> header(v, algorithm = "07", lineage = hex(CborOut.encode(listOf(2, listOf(item, 1))))) }
        val xy = { item: ByteArray -> "xx".encodeToByteArray() + item + "yy".encodeToByteArray() }
        for (access in listOf(Access.WHOLE, Access.FORWARD)) {
            // Version 1 cannot read the header of version 1, so the scan runs.
            val (torn, found) = holdingResync(1) { hash7(1, it) }
            assertEquals(found, extents(torn, access).last()[0], "header of version 1, $access")
            for (version in 2..3) {
                val (first, _) = holdingResync(version) { hash7(version, it) }
                assertEquals(listOf(listOf<Int?>(0, first.size, malformed)), extents(first, access), "first header, version $version, $access")

                val (whole, _) = holdingResync(version) { file(version, payload = it) + header(version, algorithm = "07") }
                val second = whole.size - header(version).size
                assertEquals(
                    listOf(listOf(0, second, null), listOf<Int?>(second, whole.size - second, malformed)),
                    extents(whole, access).map { if (it[0] == 0) it.take(2) + null else it },
                    "later header, version $version, $access",
                )

                // The header with an unknown canonical form keeps its chain: a linked frame holds framing and a broken one loses it.
                val opener = header(version, canonical = "820207")
                val (linked, _) = holdingResync(version) { opener + frame(headerIdentifier(opener), payload = xy(it)) }
                assertEquals(listOf(listOf<Int?>(0, linked.size, malformed)), extents(linked, access), "linked frame, version $version, $access")
                val (broken, at) = holdingResync(version) { opener + frame(ByteArray(32), payload = xy(it)) }
                assertEquals(listOf(0, at), extents(broken, access).map { it[0] }, "broken frame, version $version, $access")
                assertEquals(malformed, extents(broken, access).first()[2])

                // The content record of a type outside version 1 is malformed for this reader alone, and loses no framing.
                val (summary, _) = holdingResync(version) { file(version, "16f4f4", "80", payload = xy(it)) }
                assertEquals(listOf(0), extents(summary, access).map { it[0] }, "summary frame, version $version, $access")
            }
        }
    }
}
