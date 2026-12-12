// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/**
 * The converter of P9 debits its labelling runs at the work budget (P7 2.2): the run of the
 * conversion fold at stage tag 7 and the run of the compaction at stage tag 8. Each corpus case
 * stops at the recorded stage with the recorded `read_stopped`.
 */
class ConversionBudgetTest {
    private val corpus = File("../vectors/v2/P9")

    private fun hex(bytes: ByteArray): String = java.util.HexFormat.of().formatHex(bytes)

    @Test
    fun conversionSpendsTheSameCreditThroughTheIndependentRead() {
        val document = Json.parseToJsonElement(File(corpus, "convert__example-9-1.json").readText()).jsonObject
        val example = document.getValue("cases").jsonArray.first().jsonObject.getValue("result").jsonObject
            .getValue("conversions").jsonArray.first().jsonObject
        val raw = java.util.HexFormat.of().parseHex(example.getValue("source").jsonObject.getValue("hex").jsonPrimitive.content)
        // Example 9.1 spends 24,731 units twice, then 74,178 on the independent read.
        for ((credit, stage) in listOf(24_730uL to 7, 24_731uL to 8, 49_461uL to 8, 49_462uL to 7, 123_639uL to 7)) {
            val stopped = convert({ raw }, ConversionCapacity(labellingUnits = credit))
            assertEquals(stage, assertIs<ConversionRefused>(stopped, "credit $credit").refusal.stage)
        }
        val converted = assertIs<Converted>(convert({ raw }, ConversionCapacity(labellingUnits = 123_640uL, cryptographicUnits = 0uL)))
        assertEquals(example.getValue("proof").jsonPrimitive.content, hex(converted.proof.encode()))
        assertEquals(example.getValue("result").jsonObject.getValue("hex").jsonPrimitive.content, hex(converted.file))
    }

    @Test
    fun aReusedSourceBufferCannotHideAChangeBetweenReads() {
        val source = byteArrayOf(0)
        var reads = 0
        val result = convert({
            source[0] = (++reads).toByte()
            source
        }, ConversionCapacity(itemsPerRead = 0uL))
        assertEquals(ConversionStop(ConversionReason.SOURCE_NOT_DETERMINISTIC, 0), result)
    }

    @Test
    fun cancellationBeforeTheFirstReadProducesNoProof() {
        val result = convert({ error("source opened after cancellation") }, cancelled = { true })
        assertIs<ConversionCancelled>(result)
    }

    @Test
    fun aConversionStopsAtTheStageOfItsDebit() {
        val stages = HashSet<Int>()
        for (name in listOf("convert__capacity", "convert__compaction-stop-labelling")) {
            val document = Json.parseToJsonElement(File(corpus, "$name.json").readText()).jsonObject
            for (case in document.getValue("cases").jsonArray.map { it.jsonObject }) {
                val raw = File(corpus, case.getValue("input_file").jsonPrimitive.content).readBytes()
                val credit = case.getValue("capacity").jsonObject.getValue("labelling_units").jsonPrimitive.content.toULong()
                val outcome = convert({ raw }, ConversionCapacity(labellingUnits = credit))
                val entry = case.getValue("result").jsonObject.getValue("conversions").jsonArray[0].jsonObject
                assertIs<ConversionRefused>(outcome, "$name credit $credit")
                assertEquals(entry.getValue("read_stopped").jsonPrimitive.content, hex(outcome.refusal.encode()), "$name credit $credit")
                stages.add(outcome.refusal.stage)
            }
        }
        assertEquals(setOf(CONVERTER_LABELLING, CONVERTER_COMPACTION), stages)
    }
}
