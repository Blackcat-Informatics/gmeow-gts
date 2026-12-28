// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.WireBytes
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/**
 * P1 section 3.1a same-segment payload references against the shared cases. The `parity` and `repair` cases are run by
 * [parityAndRepairCasesMatchTheRecordedRead], not by the per-access loop.
 */
class PayloadReferenceCorpusTest : ProfileReadCorpus() {
    private val file = "P1/payload-reference.json"

    private fun stateOf(payload: PayloadCheck): JsonElement =
        when (val state = payloadState(payload)) {
            VerifiedPayload -> JsonPrimitive("verified")
            DamagedPayload -> JsonPrimitive("damaged")
            is UncheckedPayload -> JsonArray(listOf(JsonPrimitive("unchecked"), JsonPrimitive(state.reason)))
        }

    private fun readBytes(data: ByteArray, case: JsonObject): ContentRead {
        val inputs = ReadInputs(registryVersion = case.getValue("read").jsonObject.getValue("registry_version").jsonPrimitive.content.toInt())
        val capacity = capacity(JsonObject(mapOf("capacity" to case.getValue("capacity"))), null)
        return readContent(WireBytes.of(data), capacity, inputs, admitKeys(capacity, inputs))
    }

    /** The `parity` case verifies a referring frame; the `repair` case replaces the damaged target with a copy that the vector hashes. */
    @Test
    fun parityAndRepairCasesMatchTheRecordedRead() {
        val byLabel = cases(file).associate { item ->
            val case = item.jsonObject
            case.getValue("label").jsonPrimitive.content to case
        }

        val parity = byLabel.getValue("parity")
        val parityRead = readBytes(inputBytes(file, parity.getValue("input_file").jsonPrimitive.content), parity)
        val referring = parityRead.wire.segments[0].frames.first { it.position == 2 }
        assertEquals(JsonPrimitive("verified"), stateOf(referring.payload), "parity")
        assertEquals(
            parity.getValue("result").jsonObject.getValue("decoded_hex").jsonPrimitive.content,
            hex(checkNotNull(referring.payload.decoded).bytes),
            "parity: decoded bytes",
        )

        val repair = byLabel.getValue("repair")
        val repairRead = readBytes(inputBytes(file, repair.getValue("input_file").jsonPrimitive.content), repair)
        val target = repairRead.wire.segments[0].frames.first { it.position == 1 }
        assertEquals(JsonPrimitive("damaged"), stateOf(target.payload), "repair: target")
        val repaired = checkNotNull(repairRead.wire.repairedCopy) { "repair: a repaired copy" }.bytes
        assertEquals(
            repair.getValue("result").jsonObject.getValue("repaired_sha256").jsonPrimitive.content,
            hex(java.security.MessageDigest.getInstance("SHA-256").digest(repaired)),
            "repair: the copy hashes to the vector",
        )
        val fresh = readBytes(repaired, repair)
        assertEquals(JsonPrimitive("verified"), stateOf(fresh.wire.segments[0].frames.first { it.position == 2 }.payload), "repair: fresh reference")
    }

    /** Each case states the payload state of its frame, its decoded bytes and the finding that the frame gives. */
    @Test
    fun everyAccessMatchesTheRecordedPayloadReferenceRead() {
        for (item in cases(file)) {
            val case = item.jsonObject
            val label = case.getValue("label").jsonPrimitive.content
            if (label == "parity" || label == "repair") continue
            val data = WireBytes.of(inputBytes(file, case.getValue("input_file").jsonPrimitive.content))
            val expected = case.getValue("result").jsonObject
            val inputs = ReadInputs(registryVersion = case.getValue("read").jsonObject.getValue("registry_version").jsonPrimitive.content.toInt())
            val limits = case["capacities_read"]?.jsonArray ?: JsonArray(listOf(case.getValue("capacity")))
            for (limit in limits) {
                val capacity = capacity(JsonObject(mapOf("capacity" to limit)), null)
                val read = readContent(data, capacity, inputs, admitKeys(capacity, inputs))
                val at = "$label/${capacity.access}"
                val segment = expected["segment"]?.jsonPrimitive?.content?.toInt() ?: 0
                val position = expected["item"]?.jsonPrimitive?.content?.toInt() ?: 2
                val frame = read.wire.segments[segment].frames.first { it.position == position }
                assertEquals(expected.getValue("payload"), stateOf(frame.payload), at)
                expected["decoded_hex"]?.let { assertEquals(it.jsonPrimitive.content, hex(checkNotNull(frame.payload.decoded).bytes), at) }
                val finding = expected["finding"]?.jsonArray ?: continue
                val wanted = FINDING_CODES.getValue(finding[0].jsonPrimitive.content) to REASON_CODES.getValue(finding[1].jsonPrimitive.content)
                assertTrue(frameFindings(read, segment, frame).any { it.code to it.reason == wanted }, "$at: no finding $finding")
            }
        }
    }
}
