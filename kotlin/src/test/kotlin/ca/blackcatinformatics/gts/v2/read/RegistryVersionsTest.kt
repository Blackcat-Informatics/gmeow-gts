// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs

/** The registry version by which a version 3 reader judges a value (P2-57 to P2-64). */
class RegistryVersionsTest : ProfileReadCorpus() {
    private val blob = "815820" + hex(blake3Derive("gts2 unit") { it.update("a".encodeToByteArray(), 0, 1) })
    private val codec2 = "83020250" + hex(blake3Derive("gts2 stored") { it.update(hex("810261"), 0, 3) }).take(32)
    private val geometry2 = "850200015820" + "00".repeat(32) + "5820" + "00".repeat(32)

    private fun header(version: Int, algorithm: String = "01", canonical: String = "8101"): ByteArray =
        hex("8701020$version${algorithm}8101${canonical}8101")

    /** A header and one linked frame. */
    private fun file(
        version: Int,
        kind: String = "08",
        flags: String = "f5f4",
        content: String = blob,
        storage: String = "8101",
        payload: ByteArray = "a".encodeToByteArray(),
    ): ByteArray {
        val header = header(version)
        val fields = hex(kind + flags + content) + CborOut.encode(payload.size) + CborOut.encode(payloadDigest(payload))
        val opener = blake3Derive("gts2 header") { it.update(header, 0, header.size) }
        return header + hex("8b02") + fields + hex(storage) + CborOut.encode(payload) +
            CborOut.encode(frameIdentifier(opener, fields)) + hex("80")
    }

    /** The code and reason of each finding of the first segment, those of the version and the tail aside. */
    private fun findings(data: ByteArray, access: Access): List<Pair<Int, Int?>> {
        val outcome = readResult(data, ContentCapacity(access = access), ReadDeclaration(registryVersion = 3))
        val record = Cbor(assertIs<ResultOutcome.Record>(outcome).encoding).value() as List<*>
        val segment = ((record[6] as List<*>)[1] as List<*>)[0] as List<*>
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
        val unknownCodec = 5 to 1
        val unknownType = 5 to 2
        val critical = 6 to null
        val damaged = 30 to null
        val snapshot = hex("820283030180")
        // The input at a segment version, then the finding at versions 2, 3 and 4.
        val cases: Map<String, Pair<(Int) -> ByteArray, List<Pair<Int, Int?>?>>> =
            mapOf(
                "storage tag" to ({ v: Int -> file(v, storage = "820400") } to listOf(unregistered, unregistered, unknownCodec)),
                "codec" to ({ v: Int -> file(v, storage = codec2) } to listOf(unregistered, unregistered, unknownCodec)),
                "frame type" to ({ v: Int -> file(v, "1863", "f4f4") } to listOf(unregistered, unregistered, unknownType)),
                "critical frame type" to ({ v: Int -> file(v, "1863") } to listOf(unregistered, unregistered, critical)),
                "snapshot frame with a storage tag" to
                    ({ v: Int -> file(v, "13", "f4f4", "80", "820400", snapshot) } to listOf(forbidden, unregistered, unknownCodec)),
                "critical source index frame" to
                    ({ v: Int -> file(v, "181a", "f5f4", "850101010001") } to listOf(forbidden, forbidden, forbidden)),
                "hash algorithm" to ({ v: Int -> header(v, algorithm = "07") } to listOf(unregistered, unregistered, null)),
                "canonical form" to ({ v: Int -> header(v, canonical = "820207") } to listOf(unregistered, unregistered, null)),
                "term order" to
                    ({ v: Int -> file(v, "01", "f5f4", "8400818201010901", payload = ByteArray(0)) } to listOf(unregistered, unregistered, critical)),
                "item kind" to ({ v: Int -> file(v) + hex("820900") } to listOf(unregistered, unregistered, 5 to 84)),
                "parity geometry" to ({ v: Int -> file(v, "10", "f4f5", geometry2) } to listOf(damaged, damaged, unknownType)),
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
}
