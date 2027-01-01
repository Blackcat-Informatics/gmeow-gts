// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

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

/**
 * The whole-read judgement of the registry version 3 frame types `certification`, `summary`, `state_page` and `executable`
 * (P7 R11 and R19), against the corpus of P5 section 4.5, P11 section 1.1 and P12.
 */
class VersionThreeFramesTest : ProfileReadCorpus() {
    private val summaries = "P5/segment-summary.json"
    private val sourceIndexes = "P5/source-index.json"
    private val admission = "P11/admission.json"

    private fun read(data: ByteArray, capacity: ContentCapacity = ContentCapacity(), inputs: ReadInputs = ReadInputs(registryVersion = 3)): ContentRead =
        readContent(WireBytes.of(data), capacity, inputs, admitKeys(capacity, inputs))

    /** The code and reason of each finding at a position, wire-level malformed values included. */
    private fun findingsAt(read: ContentRead, segment: Int, frame: WireFrame): List<Pair<String, String?>> {
        val reasons = REASON_CODES.entries.associate { it.value to it.key }
        val wire =
            frameFindings(read, segment, frame).filter { it.code == FINDING_CODES.getValue("malformed_value") }
                .map { "malformed_value" to reasons.getValue(checkNotNull(it.reason)) }
        val content = read.findings.filter { it.segment == segment && it.position == frame.position }.map { it.code to it.reason }
        return (wire + content).distinct()
    }

    private fun foldText(read: ContentRead, segment: Int, frame: WireFrame): JsonElement =
        when (val state = foldState(read, segment, frame)) {
            is OpaqueFold -> JsonArray(listOf(JsonPrimitive("opaque"), JsonPrimitive(state.reason.text)))
            NotContentFrame -> JsonPrimitive("not_content")
            FoldedFrame -> JsonPrimitive("folded")
        }

    /** Each recorded read of a summary matches under the whole and the forward access (P5 4.5, P7 R19). */
    @Test
    fun everySummaryCaseMatchesItsRecordedRead() {
        var judged = 0
        for (item in cases(summaries)) {
            val case = item.jsonObject
            if ("selection" in case) continue
            val declared = case.getValue("read").jsonObject
            val inputs = ReadInputs(registryVersion = declared.getValue("registry_version").jsonPrimitive.content.toInt())
            val data = inputBytes(summaries, case.getValue("input_file").jsonPrimitive.content)
            val expected = case.getValue("result").jsonObject
            val limits = case["capacities_read"]?.jsonArray ?: JsonArray(listOf(case.getValue("capacity")))
            for (limit in limits) {
                val capacity = capacity(JsonObject(mapOf("capacity" to limit)), null)
                val label = "${case.getValue("label").jsonPrimitive.content}/${capacity.access}"
                val read = read(data, capacity, inputs)
                val frame = read.wire.segments[0].frames[2]
                expected["fold"]?.let { assertEquals(it, foldText(read, 0, frame), label) }
                expected["quad_ids"]?.let { ids ->
                    val wanted = ids.jsonArray.map { row -> row.jsonArray.map { it.jsonPrimitive.content.toInt() }.let { QuadRow(it[0], it[1], it[2]) } }.toSet()
                    assertEquals(wanted, assertNotNull(read.fold, label).lines.lines, label)
                }
                expected["range"]?.let { assertEquals(it.jsonPrimitive.content, read.summaries.single().rangeStatus?.text, label) }
                expected["membership"]?.let { assertEquals(it.jsonPrimitive.content, read.summaries.single().membershipStatus?.text, label) }
                val found = read.findings.filter { it.position == frame.position }.map { it.code to it.reason } +
                    findingsAt(read, 0, frame).filter { it.first == "malformed_value" }
                val wanted = expected["finding"]?.jsonArray?.let { listOf(it[0].jsonPrimitive.content to it[1].jsonPrimitive.content) }.orEmpty()
                assertEquals(wanted, found.distinct(), label)
                if (wanted.firstOrNull()?.first == "index_claim_failed") {
                    val reason = if (wanted.single().second == "summary_range") "summary_range" else "summary_membership"
                    assertEquals(REASON_CODES.getValue(reason), findingRecord(read.findings.single { it.position == frame.position }, read).reason, label)
                }
                judged += 1
            }
        }
        assertTrue(judged > 0)
    }

    private fun carrierPrefix(read: ContentRead, data: ByteArray): Pair<ByteArray, ByteArray> {
        val segment = read.wire.segments.last()
        val offset = segment.items[0].offset.toInt()
        return data.copyOf(offset) to checkNotNull(segment.opener.identifier).bytes
    }

    /** The statement and the outer fields of a certification payload, as decoded values. */
    private fun evidence(data: ByteArray): MutableList<Any?> {
        val read = read(data)
        val frame = read.wire.segments.last().frames[0]
        return Cbor(checkNotNull(frame.payload.decoded).bytes).value().let { (it as List<*>).toMutableList() }
    }

    private fun certificationFile(base: ByteArray, edit: (MutableList<Any?>, MutableList<Any?>) -> ByteArray?, signatures: List<Any?> = emptyList(), tail: Boolean = false, commitCount: Int = 1): ByteArray {
        val (prefix, opener) = carrierPrefix(read(base), base)
        val outer = evidence(base)
        val statement = (Cbor(outer[0] as ByteArray).value() as List<*>).toMutableList()
        val payload = edit(statement, outer) ?: CborOut.encode(listOf(CborOut.encode(statement)) + outer.drop(1))
        val fields = CborOut.encode(20) + CborOut.encode(false) + CborOut.encode(false) + CborOut.encode(emptyList<Any?>()) +
            CborOut.encode(payload.size) + CborOut.encode(payloadDigest(payload))
        val identifier = frameIdentifier(opener, fields)
        val frame = byteArrayOf(0x8b.toByte(), 0x02) + fields + CborOut.encode(listOf(1)) + CborOut.encode(payload) + CborOut.encode(identifier) + CborOut.encode(signatures)
        val range = RangeAccumulator(opener)
        range.append(identifier)
        val (commit, commitId) = encodeFrame(identifier, COMMIT, listOf(commitCount, range.root().digest), ByteArray(0))
        val after =
            if (tail) {
                encodeFrame(commitId, 15uL, listOf(1, ByteArray(32)), CborOut.encode(emptyList<Any?>())).first
            } else {
                ByteArray(0)
            }
        return prefix + byteArrayOf(0x87.toByte(), 1, 2, 3, 1, 0x81.toByte(), 1, 0x81.toByte(), 1, 0x81.toByte(), 1) + frame + commit + after
    }

    /** The first generic finding of the carrier after an isolated edit of `archival-1.gts` (P11 1.1). */
    private fun carrierFinding(file: ByteArray): Pair<String, String?>? {
        val read = read(file)
        val segment = read.wire.segments.size - 1
        val frame = read.wire.segments[segment].frames[0]
        assertEquals(20uL, frame.frameType)
        val found = findingsAt(read, segment, frame)
        return found.firstOrNull().also { first ->
            if (first == null) assertEquals(NotContentFrame, foldState(read, segment, frame)) else assertEquals(OpaqueFold(OpaqueReason.MALFORMED), foldState(read, segment, frame))
        }
    }

    private fun statementEdit(change: (MutableList<Any?>) -> Unit): (MutableList<Any?>, MutableList<Any?>) -> ByteArray? = { statement, outer ->
        change(statement)
        CborOut.encode(listOf(CborOut.encode(statement)) + outer.drop(1))
    }

    private fun outerEdit(change: (MutableList<Any?>) -> Unit): (MutableList<Any?>, MutableList<Any?>) -> ByteArray? = { _, outer ->
        change(outer)
        CborOut.encode(outer)
    }

    @Test
    fun theCorpusCarriersAreJudgedWithoutAFinding() {
        for (name in listOf("archival-1.gts", "archival-2.gts", "archival-3-rotation.gts", "aligned.gts")) {
            val read = read(inputBytes(admission, name))
            var carriers = 0
            for ((index, segment) in read.wire.segments.withIndex()) {
                for (frame in segment.frames.filter { it.frameType == 20uL }) {
                    carriers += 1
                    assertEquals(emptyList(), findingsAt(read, index, frame), name)
                    assertEquals(NotContentFrame, foldState(read, index, frame), name)
                }
            }
            assertTrue(carriers > 0, name)
        }
    }

    /** Every edit of `admission.json` that a generic read judges gives its named reason (P11 1.1 steps 2 to 4). */
    @Test
    fun everyAdmissionEditGivesItsNamedReason() {
        val base = inputBytes(admission, "archival-1.gts")
        assertEquals(null, carrierFinding(certificationFile(base, { _, _ -> null })))
        fun malformed(reason: String) = "malformed_value" to reason
        val domain = statementEdit { it[0] = "gts2 certificatiom"; it[1] = 0uL }
        val cases: List<Pair<String, ByteArray>> =
            listOf(
                "forbidden_combination" to certificationFile(base, domain),
                "out_of_range" to certificationFile(base, statementEdit { it[1] = 0uL }),
                "wrong_length" to certificationFile(base, statementEdit { it[3] = ByteArray(31) }),
                "inconsistent_counts" to certificationFile(base, outerEdit { it[1] = (it[1] as List<*>).dropLast(1) }),
                "unordered_or_repeated" to certificationFile(base, statementEdit { it[9] = (it[9] as List<*>).reversed() }),
                "unregistered_value" to certificationFile(base, statementEdit { it[2] = 3uL }),
                "forbidden_combination" to certificationFile(base, outerEdit { it[2] = listOf(1uL) }),
                "out_of_range" to certificationFile(base, outerEdit { it[3] = List(17) { ByteArray(1) } }),
                "out_of_range" to certificationFile(base, { _, outer -> CborOut.encode(outer).let { it + ByteArray(1048577 - it.size) } }),
                "wrong_length" to certificationFile(base, { statement, outer -> CborOut.encode(listOf(CborOut.encode(statement) + byteArrayOf(0)) + outer.drop(1)) }),
            )
        for ((reason, file) in cases) assertEquals(malformed(reason), carrierFinding(file), reason)
        assertEquals(malformed("forbidden_combination"), carrierFinding(certificationFile(base, { _, _ -> null }, tail = true)))
    }

    @Test
    fun aSignatureOnTheCarrierIsAForbiddenCombinationOfTheEnvelope() {
        val base = inputBytes(admission, "archival-1.gts")
        val file = certificationFile(base, { _, _ -> null }, signatures = listOf(listOf(2, ByteArray(32), ByteArray(4))))
        assertEquals("malformed_value" to "forbidden_combination", carrierFinding(file))
    }

    @Test
    fun aCommitCountOfZeroIsAPlacementViolationBesideTheIndependentCountFinding() {
        val base = inputBytes(admission, "archival-1.gts")
        val file = certificationFile(base, { _, _ -> null }, commitCount = 0)
        assertEquals("malformed_value" to "forbidden_combination", carrierFinding(file))
        val read = read(file)
        val segment = read.wire.segments.size - 1
        assertTrue(read.findings.any { it.segment == segment && it.position == 2 && it.code == "commit_count_mismatch" })
    }

    @Test
    fun aCertificationOutsideItsDedicatedSegmentIsAForbiddenCombination() {
        val base = inputBytes(admission, "archival-1.gts")
        val read = read(base)
        val segment = read.wire.segments.last()
        val offset = segment.items[0].offset.toInt()
        // The same carrier at the start of the file has no observed boundary.
        val alone = base.copyOfRange(offset, base.size)
        val single = read(alone)
        val frame = single.wire.segments.single().frames[0]
        assertEquals(listOf("malformed_value" to "forbidden_combination"), findingsAt(single, 0, frame))
    }

    /** The verdict and findings of each recorded read of a source index match under both accesses (P5 4.7, P7 R19). */
    @Test
    fun everySourceIndexCaseMatchesItsRecordedRead() {
        var judged = 0
        for (item in cases(sourceIndexes)) {
            val case = item.jsonObject
            val declared = case.getValue("read").jsonObject
            val inputs = ReadInputs(registryVersion = declared.getValue("registry_version").jsonPrimitive.content.toInt())
            val expected = case.getValue("result").jsonObject
            val verified = expected["verified_items"]?.jsonArray?.map { it.jsonPrimitive.content.toInt() }
            val found = expected["findings_by_item"]?.jsonArray?.map { row -> row.jsonArray.map { it.jsonPrimitive.content } }
            val claim = expected["claim"]?.jsonPrimitive?.content
            if (verified == null && found == null && claim == null) continue
            val data = inputBytes(sourceIndexes, case.getValue("input_file").jsonPrimitive.content)
            for (limit in case.getValue("capacities_read").jsonArray) {
                val capacity = capacity(JsonObject(mapOf("capacity" to limit)), null)
                val label = "${case.getValue("label").jsonPrimitive.content}/${capacity.access}"
                val read = read(data, capacity, inputs)
                if (verified != null) {
                    assertEquals(verified, read.sourceIndexes.filter { it.status == SummaryVerdict.VERIFIED }.map { it.position }, label)
                }
                if (claim != null) {
                    val position = expected.getValue("item").jsonPrimitive.content.toInt()
                    assertEquals(claim, read.sourceIndexes.single { it.position == position }.status.text, label)
                }
                if (found != null) {
                    val frames = read.wire.segments[0].frames.associateBy { it.position }
                    val actual = found.map { it[0].toInt() }.distinct().flatMap { position ->
                        findingsAt(read, 0, frames.getValue(position)).map { listOf("$position", it.first, it.second.orEmpty()) }
                    }
                    assertEquals(found, actual, label)
                }
                judged += 1
            }
        }
        assertTrue(judged > 0)
    }

    /** A generic read admits each `state_page` and `executable` of the P12 files and selects, opens and runs nothing (P12-4). */
    @Test
    fun theP12FilesAreJudgedWithoutAFinding() {
        var judged = 0
        for (name in listOf("clear-0.gts", "clear-1.gts", "private-0.gts", "private-1.gts", "wasm.gts", "lua.gts", "missing-code.gts", "other-runtime.gts")) {
            val read = read(inputBytes("P12/executables.json", name))
            for ((index, segment) in read.wire.segments.withIndex()) {
                for (frame in segment.frames.filter { it.frameType == 23uL || it.frameType == 24uL }) {
                    assertEquals(emptyList(), findingsAt(read, index, frame), name)
                    assertEquals(NotContentFrame, foldState(read, index, frame), name)
                    judged += 1
                }
            }
        }
        assertTrue(judged > 0)
    }
}
