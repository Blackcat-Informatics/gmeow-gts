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
 * P1 section 3.1a same-segment payload references against the shared cases. The `parity` and `repair` cases need the
 * parity stream of a reference and are not run here.
 */
class PayloadReferenceCorpusTest : ProfileReadCorpus() {
    private val file = "P1/payload-reference.json"

    private fun stateOf(payload: PayloadCheck): JsonElement =
        when (val state = payloadState(payload)) {
            VerifiedPayload -> JsonPrimitive("verified")
            DamagedPayload -> JsonPrimitive("damaged")
            is UncheckedPayload -> JsonArray(listOf(JsonPrimitive("unchecked"), JsonPrimitive(state.reason)))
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
