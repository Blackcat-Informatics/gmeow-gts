// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.WireBytes
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/** P5 section 4.6 string index grammar, the P5-23f comparison and the P7 section 3.9b substring probes, against the shared cases. */
class StringIndexCorpusTest : ProfileReadCorpus() {
    private val file = "P5/string-index.json"

    private fun inputsOf(case: JsonObject): ReadInputs {
        val declared = case.getValue("read").jsonObject
        return ReadInputs(
            registryVersion = declared.getValue("registry_version").jsonPrimitive.content.toInt(),
            trustedKeys = declared["trusted_keys"]?.jsonArray.orEmpty().map { hex(it.jsonPrimitive.content) },
            heldKeys = heldKeys(declared),
        )
    }

    private fun read(data: ByteArray, capacity: ContentCapacity, inputs: ReadInputs): ContentRead =
        readContent(WireBytes.of(data), capacity, inputs, admitKeys(capacity, inputs))

    private fun targetOf(plan: JsonArray): StringIndexTarget {
        val target = plan[1].jsonArray
        val member = target[1].jsonArray
        val name = target[2].jsonArray
        return StringIndexTarget(
            ulong(target[0]),
            if (member.size == 2) ulong(member[1]) else null,
            ulong(name[0]),
            ByteString(hex(name[1].jsonPrimitive.content)),
            ulong(target[3]),
        )
    }

    private fun option(value: ByteString?): JsonElement =
        if (value == null) JsonArray(listOf(JsonPrimitive(1))) else JsonArray(listOf(JsonPrimitive(2), JsonPrimitive(hex(value.bytes))))

    private fun planOf(plan: StringIndexPlan): JsonElement {
        val target = plan.target
        val member = target.member
        return JsonArray(
            listOf(
                JsonPrimitive(plan.decision.text),
                JsonArray(
                    listOf(
                        JsonPrimitive(target.position.toLong()),
                        if (member == null) JsonArray(listOf(JsonPrimitive(1))) else JsonArray(listOf(JsonPrimitive(2), JsonPrimitive(member.toLong()))),
                        JsonArray(listOf(JsonPrimitive(target.algorithm.toLong()), JsonPrimitive(hex(target.digest.bytes)))),
                        JsonPrimitive(target.length.toLong()),
                    ),
                ),
                option(plan.indexId),
                option(plan.signer),
            ),
        )
    }

    /** The exact decoded bytes of a target occurrence, for the scans. */
    private fun unitOf(read: ContentRead, target: StringIndexTarget): ByteArray {
        val frame = read.wire.segments[0].frames.filter { !it.transparent }[target.position.toInt()]
        val content = decodeBlobContent(frame.envelope as Frame, checkNotNull(frame.payload.decoded).view, 3uL)
        val member = if (content is PackContent) content.members[checkNotNull(target.member).toInt()] else (content as MemberContent).member
        return member.body.toByteArray()
    }

    private fun scan(data: ByteArray, literal: ByteArray): List<Int> =
        data.indices.filter { at -> at + literal.size <= data.size && literal.indices.all { data[at + it] == literal[it] } }

    private fun claims(read: ContentRead): List<kotlin.Triple<Int, String, String>> {
        val rows = LinkedHashSet<kotlin.Triple<Int, String, String>>()
        for (finding in read.findings) {
            if (finding.code == "index_claim_failed" || finding.code == "malformed_value") {
                rows.add(kotlin.Triple(checkNotNull(finding.position), finding.code, checkNotNull(finding.reason)))
            }
        }
        val malformed = FINDING_CODES.getValue("malformed_value")
        val reasons = REASON_CODES.entries.associate { it.value to it.key }
        for (frame in read.wire.segments[0].frames) {
            for (record in frameFindings(read, 0, frame)) {
                if (record.code == malformed) rows.add(kotlin.Triple(checkNotNull(record.position), "malformed_value", reasons.getValue(checkNotNull(record.reason))))
            }
        }
        return rows.sortedWith(compareBy<kotlin.Triple<Int, String, String>> { it.first }.thenBy { it.second }.thenBy { it.third })
    }

    private fun checkItem(label: String, read: ContentRead, expected: JsonObject) {
        val item = expected.getValue("item").jsonPrimitive.content.toInt()
        val frame = read.wire.segments[0].frames.first { it.position == item }
        val index = read.stringIndexes.firstOrNull { it.position == item }
        expected["claim"]?.let { assertEquals(it.jsonPrimitive.content, index?.status?.text, label) }
        expected["fold"]?.let { fold ->
            val state = foldState(read, 0, frame)
            val actual: JsonElement =
                when (state) {
                    is OpaqueFold -> JsonArray(listOf(JsonPrimitive("opaque"), JsonPrimitive(state.reason.text)))
                    NotContentFrame -> JsonPrimitive("not_content")
                    FoldedFrame -> JsonPrimitive("folded")
                }
            assertEquals(fold, actual, label)
        }
        expected["signature"]?.let { status ->
            val results = read.authentication[0].signatures.single { it.first == item }.second
            assertEquals(status.jsonPrimitive.content, results[0].outcome.status.text, label)
        }
        val findings = read.findings.filter { it.position == item && it.code != "uncommitted_tail" }
        val wanted = expected["finding"]?.jsonArray
        if (wanted == null) {
            assertTrue(findings.isEmpty(), "$label: unexpected findings $findings")
            return
        }
        val code = wanted[0].jsonPrimitive.content
        val reason = wanted[1].jsonPrimitive.content
        if (findings.isEmpty()) {
            // A size refusal is a wire check of the frame (P1 5.4).
            val record = frameFindings(read, 0, frame).single()
            assertEquals(FINDING_CODES.getValue(code) to REASON_CODES.getValue(reason), record.code to record.reason, label)
            return
        }
        assertEquals(listOf(code to reason), findings.map { it.code to it.reason }, label)
        if (wanted.size > 2) {
            val subject = findingRecord(findings[0], read).subject
            assertEquals(wanted[2].jsonArray.map { ulong(it) }, listOfNotNull(subject?.first, subject?.second), label)
        }
        if (code == "index_claim_failed") assertEquals(REASON_CODES.getValue("string_index"), findingRecord(findings[0], read).reason, label)
    }

    @Suppress("LongParameterList")
    private fun checkPlans(label: String, data: ByteArray, read: ContentRead, expected: JsonObject, capacity: ContentCapacity, inputs: ReadInputs) {
        val scans = ArrayList<List<Int>>()
        for ((number, row) in expected["plans"]?.jsonArray.orEmpty().withIndex()) {
            val plan = row.jsonObject.getValue("plan").jsonArray
            val target = targetOf(plan)
            val literal = hex(row.jsonObject.getValue("literal_hex").jsonPrimitive.content)
            val actual = selectStringIndex(data, read, 0, target, literal, ulong(row.jsonObject.getValue("probe_limit")), capacity, inputs)
            assertEquals(plan, planOf(actual), "$label plan $number")
            if ("scan_offsets" in expected) scans.add(scan(unitOf(read, target), literal))
        }
        val wantedScans = expected["scan_offsets"]?.jsonArray.orEmpty().map { offsets -> offsets.jsonArray.map { it.jsonPrimitive.content.toInt() } }
        assertEquals(wantedScans, scans, label)
        val order = expected["stream_order"]?.jsonArray ?: return
        val plans = expected.getValue("plans").jsonArray
        val literal = hex(plans[0].jsonObject.getValue("literal_hex").jsonPrimitive.content)
        val joined = order.map { unitOf(read, targetOf(plans[it.jsonPrimitive.content.toInt()].jsonObject.getValue("plan").jsonArray)) }.reduce { a, b -> a + b }
        assertEquals(expected.getValue("stream_match_offsets").jsonArray.map { it.jsonPrimitive.content.toInt() }, scan(joined, literal), label)
    }

    /** Every access of a case reads the same string indexes, verdicts, findings and plans. */
    @Test
    fun everyAccessMatchesTheRecordedStringIndexRead() {
        for (item in cases(file)) {
            val case = item.jsonObject
            if ("read" !in case) continue
            val data = inputBytes(file, case.getValue("input_file").jsonPrimitive.content)
            val evidenceData = inputBytes(file, (case["evidence_file"] ?: case.getValue("input_file")).jsonPrimitive.content)
            val inputs = inputsOf(case)
            val expected = case.getValue("result").jsonObject
            for (limits in case.getValue("capacities_read").jsonArray) {
                val capacity = capacity(JsonObject(mapOf("capacity" to limits)), null)
                val label = "${case.getValue("label").jsonPrimitive.content}/${capacity.access}"
                val read = read(data, capacity, inputs)
                val evidence = read(evidenceData, capacity, inputs)
                if ("item" in expected) checkItem(label, read, expected)
                if (expected["continue_fold"]?.jsonPrimitive?.content == "true") {
                    assertNotNull(read.fold, label)
                    assertTrue(read.findings.none { it.code == "unsupported_critical" }, label)
                }
                expected["verified_items"]?.let { items ->
                    val verified = read.stringIndexes.filter { it.status == StringIndexStatus.VERIFIED }.map { it.position }
                    assertEquals(items.jsonArray.map { it.jsonPrimitive.content.toInt() }, verified, label)
                }
                expected["findings_by_item"]?.let { rows ->
                    val wanted = rows.jsonArray.map { row -> kotlin.Triple(row.jsonArray[0].jsonPrimitive.content.toInt(), row.jsonArray[1].jsonPrimitive.content, row.jsonArray[2].jsonPrimitive.content) }
                    assertEquals(wanted, claims(read), label)
                }
                checkPlans(label, data, evidence, expected, capacity, inputs)
            }
        }
    }

    /** The distinct unit keys of a byte string are its three-byte grams and the least six-byte gram of each 16-byte window. */
    @Test
    fun unitKeysMatchTheRecordedKeyCases() {
        for (item in cases(file)) {
            val case = item.jsonObject
            val input = case["input"]?.jsonObject ?: continue
            val keys = unitKeys(hex(input.getValue("bytes_hex").jsonPrimitive.content)).map { "%016x".format(it.toLong()) }
            assertEquals(case.getValue("result").jsonObject.getValue("keys").jsonArray.map { it.jsonPrimitive.content }, keys, case.getValue("label").jsonPrimitive.content)
        }
    }

    /** A probe answers only from the evidence read of the exact bytes, capacity and inputs, for a target that the index names. */
    @Test
    fun probeNeedsTheExactEvidenceInputsAndTheNamedTarget() {
        val case = cases(file).map { it.jsonObject }.first { it["label"]?.jsonPrimitive?.content == "plain" }
        val data = inputBytes(file, case.getValue("input_file").jsonPrimitive.content)
        val inputs = inputsOf(case)
        val capacity = ContentCapacity()
        val read = read(data, capacity, inputs)
        val row = case.getValue("result").jsonObject.getValue("plans").jsonArray[0].jsonObject
        val target = targetOf(row.getValue("plan").jsonArray)
        val literal = hex(row.getValue("literal_hex").jsonPrimitive.content)
        fun decision(bytes: ByteArray, evidence: ContentRead? = read, named: StringIndexTarget = target, offered: ReadInputs = inputs) =
            selectStringIndex(bytes, evidence, 0, named, literal, 1uL, capacity, offered).decision
        assertEquals(StringIndexDecision.EXCLUDE, decision(data))
        assertEquals(StringIndexDecision.UNKNOWN, decision(data + byteArrayOf(0x20)))
        assertEquals(StringIndexDecision.UNKNOWN, decision(data, named = target.copy(length = target.length + 1uL)))
        assertEquals(StringIndexDecision.UNKNOWN, decision(data, evidence = null))
        assertEquals(StringIndexDecision.UNKNOWN, decision(data, offered = inputs.copy(trustedKeys = inputs.trustedKeys + inputs.trustedKeys)))
        assertEquals(StringIndexDecision.UNKNOWN, decision(data, offered = inputs.copy(heldKeys = inputs.heldKeys + inputs.heldKeys)))
    }

    /** The valid exclusion whose exhaustive scan finds no occurrence: plan 0 of the plain case. */
    @Test
    fun zeroBodyExclusionNamesThePlainRow() {
        val case = cases(file).map { it.jsonObject }.first { it["label"]?.jsonPrimitive?.content == "plain" }
        val data = inputBytes(file, case.getValue("input_file").jsonPrimitive.content)
        val inputs = inputsOf(case)
        val capacity = ContentCapacity()
        val read = read(data, capacity, inputs)
        val row = case.getValue("result").jsonObject.getValue("plans").jsonArray[0].jsonObject
        assertEquals("exclude", row.getValue("plan").jsonArray[0].jsonPrimitive.content)
        val target = targetOf(row.getValue("plan").jsonArray)
        val literal = hex(row.getValue("literal_hex").jsonPrimitive.content)
        val plan = selectStringIndex(data, read, 0, target, literal, ulong(row.getValue("probe_limit")), capacity, inputs)
        assertEquals(StringIndexDecision.EXCLUDE, plan.decision)
        assertNotNull(plan.signer, "the exclusion names its signer")
        assertTrue(scan(unitOf(read, target), literal).isEmpty(), "the exhaustive scan finds no occurrence")
    }
}
