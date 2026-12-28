// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.WireBytes
import kotlin.io.path.Path
import kotlin.io.path.readBytes
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** The P10 section 4.1 boundary judgment of a `snapshot` frame (P7 R11). */
class SnapshotFrameTest {
    private fun payload(role: ULong, body: ULong = 1uL): ByteArray = CborOut.encode(listOf(role, listOf(body)))

    @Test
    fun registeredRolesPassTheBoundary() {
        for (role in 1uL..3uL) checkSnapshotPayload(WireBytes.of(payload(role)))
    }

    @Test
    fun roleOutsideTheRegistryIsUnregisteredValue() {
        for (role in listOf(0uL, 4uL)) {
            val error = assertFailsWith<WireError> { checkSnapshotPayload(WireBytes.of(payload(role))) }
            assertEquals(WireReason.UNREGISTERED_VALUE, error.reason)
        }
    }

    @Test
    fun trailingBytesAfterTheRecordAreWrongLength() {
        val error = assertFailsWith<WireError> { checkSnapshotPayload(WireBytes.of(payload(1uL) + byteArrayOf(0))) }
        assertEquals(WireReason.WRONG_LENGTH, error.reason)
    }

    @Test
    fun corpusSnapshotFrameIsJudgedWithoutAFinding() {
        val data = Path("../vectors/v2/P10/snapshot-native-layout/tiny-inline.bin").readBytes()
        assertEquals(SNAPSHOT_FRAME, decodeFrame(data, 11, 3uL).frameType)
        val read = readContent(WireBytes.of(data), ContentCapacity(), ReadInputs(), admitKeys(ContentCapacity(), ReadInputs()))
        assertTrue(read.findings.none { it.code == "malformed_value" })
        assertTrue(read.opaqueReasons.values.none { it == OpaqueReason.MALFORMED })
    }
}
