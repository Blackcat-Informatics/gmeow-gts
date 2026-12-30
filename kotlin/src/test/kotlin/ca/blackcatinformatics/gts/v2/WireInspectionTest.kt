// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2

import com.github.luben.zstd.ZstdInputStream
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.ByteArrayInputStream
import kotlin.io.path.Path
import kotlin.io.path.readBytes
import kotlin.io.path.readText
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class WireInspectionTest {
    private fun vector(name: String): ByteArray = Path("../vectors/v2/P1/$name.bin").readBytes()

/**
 * The registry version that the first case of a P1 record states for its reader: element 1 of its read_result (P7 1.1),
 * or the registry_version of its result when the record is a first-generation read with no read_result.
 */
private fun statedRegistry(name: String): ULong {
    val first = Json.parseToJsonElement(Path("../vectors/v2/P1/$name.json").readText())
        .jsonObject["cases"]!!.jsonArray[0].jsonObject
    val readResult = first["read_result"]
    if (readResult == null) {
        return first["result"]!!.jsonObject["registry_version"]!!.jsonPrimitive.content.toULong()
    }
    val encoded = readResult.jsonPrimitive.content.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
    val fields = CborField(encoded, 0, encoded.size).fields(7)
    fields.next()
    return fields.next().uint()
}

    @Test
    fun dispatchesOnTheCompleteFirstItemAndKeepsUnsignedGeneration() {
        assertEquals(WireInspection.Legacy, inspectWire(vector("gen-first-generation-tagged")))
        assertEquals(WireInspection.Unknown, inspectWire(vector("gen-first-generation-v-twice")))
        assertEquals(WireInspection.Unknown, inspectWire(vector("gen-record-one")))
        assertEquals(WireInspection.Unsupported(2uL), inspectWire(vector("gen-first-generation-two")))
        val unsigned = byteArrayOf(0x82.toByte(), 1, 0x1b) + ByteArray(8) { 0xff.toByte() }
        assertEquals(WireInspection.Unsupported(ULong.MAX_VALUE), inspectWire(unsigned))
        val indefiniteLegacy = byteArrayOf(0xbf.toByte(), 0x7f, 0x60, 0x61, 0x76, 0xff.toByte(), 1, 0xff.toByte())
        assertEquals(WireInspection.Legacy, inspectWire(indefiniteLegacy))

        val nonShortest = assertIs<WireInspection.VersionTwo>(inspectWire(vector("header-long-form-first-item")))
        assertEquals("not_deterministic", assertIs<WireEvent.Item>(nonShortest.events.first()).problem)
    }

    @Test
    fun leavesItemsUncheckedBetweenAnUnreadableOpenerAndTheNextHeader() {
        val damaged = byteArrayOf(0x82.toByte(), 1, 2, 0)
        val next = vector("gen-record-two")
        val result = assertIs<WireInspection.VersionTwo>(inspectWire(damaged + next + byteArrayOf(0)))
        val events = result.events.toList()
        assertEquals(WireEvent.Item(0, 3, ItemKind.HEADER, "wrong_length"), events[0])
        assertEquals(WireEvent.Item(3, 4, ItemKind.UNCHECKED), events[1])
        val header = assertIs<WireEvent.Item>(events[2])
        assertNotNull(header.effectiveId)
        assertEquals(WireEvent.Item(4, 4 + next.size, ItemKind.HEADER, opener = OpenerEnvelope(1uL, 1uL)), header.copy(effectiveId = null))
        assertEquals(WireEvent.Item(4 + next.size, 5 + next.size, ItemKind.OPAQUE, "wrong_type"), events[3])
    }

    @Test
    fun retainsBoundariesAndDistinguishesTornAndUndelimitableItems() {
        val torn = assertIs<WireInspection.VersionTwo>(inspectWire(vector("torn-after-frames")))
        val events = torn.events.toList()
        assertEquals(WireEvent.Stop(353, StopReason.TORN_TAIL), events.last())
        val lastFrame = assertIs<WireEvent.Item>(events[events.lastIndex - 1])
        assertEquals(
            WireEvent.Item(
                239,
                353,
                ItemKind.FRAME,
                frameType = 14uL,
                link = FrameLink.LINKED,
                payload = PayloadObservation(PayloadState.VERIFIED),
            ),
            lastFrame.copy(effectiveId = null, commitClaim = null),
        )
        assertNotNull(lastFrame.effectiveId)
        assertNotNull(lastFrame.commitClaim)

        val header = vector("gen-record-two")
        val cases =
            listOf(
                byteArrayOf(0xbf.toByte(), 1, 0xff.toByte()) to StopReason.UNDELIMITABLE_INPUT,
                byteArrayOf(0x5f, 0x7a) to StopReason.UNDELIMITABLE_INPUT,
                byteArrayOf(0xf8.toByte(), 0) to StopReason.UNDELIMITABLE_INPUT,
                byteArrayOf(0xf8.toByte()) to StopReason.TORN_TAIL,
                byteArrayOf(0x5b) + ByteArray(8) { 0xff.toByte() } to StopReason.TORN_TAIL,
            )
        for ((suffix, reason) in cases) {
            val wire = assertIs<WireInspection.VersionTwo>(inspectWire(header + suffix))
            assertEquals(WireEvent.Stop(header.size, reason), wire.events.last())
        }
        val chunked = byteArrayOf(0x5f, 0x41, 1, 0xff.toByte())
        val complete = assertIs<WireInspection.VersionTwo>(inspectWire(header + chunked + header))
        val last = assertIs<WireEvent.Item>(complete.events.last())
        assertEquals(ItemKind.HEADER, last.kind)
        assertEquals(header.size + chunked.size, last.offset)
    }

    @Test
    fun validatesOpenersAndKeepsInvalidSegmentsUnchecked() {
        val newer = assertIs<WireInspection.VersionTwo>(inspectWire(vector("header-hash-newer"), registryVersion = statedRegistry("header-hash-newer")))
        val events = newer.events.toList()
        assertEquals(OpenerEnvelope(2uL, 9uL), assertIs<WireEvent.Item>(events.first()).opener)
        assertEquals(ItemKind.UNCHECKED, assertIs<WireEvent.Item>(events.last()).kind)

        val wrongMarker =
            "8b050250".hexToByteArray() + ByteArray(16) +
                "010181018101008101805820".hexToByteArray() + ByteArray(32)
        val badResync = assertIs<WireInspection.VersionTwo>(inspectWire(wrongMarker))
        assertEquals("out_of_range", assertIs<WireEvent.Item>(badResync.events.single()).problem)

        val cases =
            listOf(
                Triple("header-hash-unregistered", ItemKind.HEADER, "unregistered_value"),
                Triple("marks-order-at-one-byte.head-before-order", ItemKind.RESYNC, "not_deterministic"),
                Triple("marks-order-at-one-byte.65th-and-below", ItemKind.RESYNC, "out_of_range"),
                Triple("marks-order-at-one-byte.order-before-deeper-head", ItemKind.RESYNC, "unordered_or_repeated"),
                Triple("marks-order-at-one-byte.text-first-below", ItemKind.RESYNC, "wrong_type"),
                Triple("resync-too-long.walked", ItemKind.RESYNC, "out_of_range"),
                Triple("resync-too-long.exactly-4096", ItemKind.RESYNC, null),
            )
        for ((name, kind, problem) in cases) {
            val wire = assertIs<WireInspection.VersionTwo>(inspectWire(vector(name)), name)
            val item = wire.events.filterIsInstance<WireEvent.Item>().last { it.kind == kind }
            assertEquals(problem, item.problem, name)
        }
    }

    @Test
    fun resyncLimitAppliesToTheNestedFieldStart() {
        val prefix = "8b050250fcf3eb32a2f0267dd16a53f09bff879202098101820282".hexToByteArray()
        for ((size, problem) in listOf(4061 to "wrong_type", 4062 to "out_of_range")) {
            val lineageDigest = byteArrayOf(0x59, (size shr 8).toByte(), size.toByte()) + ByteArray(size)
            val suffix = byteArrayOf(1, 0, 0x82.toByte(), 2, 0, 0x80.toByte(), 0x40)
            val wire = assertIs<WireInspection.VersionTwo>(inspectWire(prefix + lineageDigest + suffix))
            // The invalid past digest starts one byte before or at the cap.
            assertEquals(problem, assertIs<WireEvent.Item>(wire.events.single()).problem)
        }
    }

    @Test
    fun signatureOrderIncludesOnlyTheFirst3373ValueOctets() {
        for ((octet, problem) in listOf(3373 to null, 3374 to "unordered_or_repeated")) {
            val data = Path("../vectors/v2/P6/sig-order-prefix.byte-$octet.bin").readBytes()
            val frame = wireItems(data).single { it.kind == ItemKind.FRAME }
            assertEquals(problem, frame.problem)
        }
    }

    @Test
    fun validatesFrameFieldsInWireOrder() {
        val cases =
            listOf(
                "frame-flags-order" to "forbidden_combination",
                "envelope-field-before-content-value" to "wrong_type",
                "frame-compressed-empty" to "forbidden_combination",
                "stored-check-short" to "wrong_length",
                "frame-unknown-content-map" to "wrong_type",
                "frame-unknown-content-bad-utf8" to "wrong_type",
                "frame-signatures-unordered" to "unordered_or_repeated",
                "frame-storage-tag-newer" to null,
            )
        for ((name, problem) in cases) {
            val wire = assertIs<WireInspection.VersionTwo>(inspectWire(vector(name)), name)
            val frame = assertIs<WireEvent.Item>(wire.events.last())
            assertEquals(ItemKind.FRAME, frame.kind, name)
            assertEquals(problem, frame.problem, name)
        }
        val path = Path("../vectors/v2/P5/commit-payload-nonempty.bin")
        val wire = assertIs<WireInspection.VersionTwo>(inspectWire(path.readBytes()))
        val commit = wire.events.filterIsInstance<WireEvent.Item>().single { it.frameType == 14uL }
        assertEquals("out_of_range", commit.problem)
    }

    @Test
    fun usesOnlyTheImmediateFrameAsAHealingWitness() {
        val witnessed = frames("link-healed-before-transparent")
        assertEquals(listOf(FrameLink.HEALED, FrameLink.LINKED), witnessed.map { it.link })
        assertEquals(16uL, witnessed[1].frameType)
        val interrupted = frames("link-heal-opaque-between")
        assertEquals(listOf(FrameLink.LINKED, FrameLink.BROKEN, FrameLink.BROKEN, FrameLink.LINKED), interrupted.map { it.link })

        val resync = frames("resync-identifier-field-differs")
        assertEquals(List(4) { FrameLink.LINKED }, resync.map { it.link })
    }

    @Test
    fun observesStoredAndDecodedChecksIndependently() {
        val mismatch = frames("stored-mismatch").single()
        assertEquals(FrameLink.LINKED, mismatch.link)
        assertEquals(false, mismatch.storedMatches)
        assertEquals(PayloadObservation(PayloadState.DAMAGED, "decode_failed"), mismatch.payload)

        val malformed = frames("payload-fields-ill-typed").first()
        assertEquals(PayloadState.DAMAGED, malformed.payload?.state)

        val cases =
            listOf(
                "zstd-ok" to PayloadObservation(PayloadState.VERIFIED),
                "zstd-header-short" to PayloadObservation(PayloadState.DAMAGED, "codec_constraint"),
                "zstd-trailing-byte" to PayloadObservation(PayloadState.DAMAGED, "decode_failed"),
                "zstd-two-frames" to PayloadObservation(PayloadState.DAMAGED, "decode_failed"),
                "zstd-output-short" to PayloadObservation(PayloadState.DAMAGED, "decode_failed"),
            )
        for ((name, expected) in cases) {
            val frame = frames(name).single()
            assertEquals(true, frame.storedMatches, name)
            assertEquals(expected, frame.payload, name)
        }
    }

    @Test
    fun latchesTheTotalDecodedRefusalAcrossLaterFrames() {
        val data = vector("zstd-ok")
        val start = itemEnd(data, 0)
        val frame = readFrame(CborField(data, start, itemEnd(data, start)), 1uL)
        val budget = PayloadBudget(readCapacity = 599uL)
        assertEquals(PayloadObservation(PayloadState.VERIFIED), budget.check(frame.payload))
        val refused = PayloadObservation(PayloadState.UNCHECKED, "total_decoded", 600uL)
        assertEquals(refused, budget.check(frame.payload))
        val empty = frame.payload.copy(length = 0uL)
        assertEquals(refused.copy(count = 300uL), budget.check(empty))
    }

    @Test
    fun checksClosingClaimsAgainstTheObservedItemBoundaries() {
        val cases =
            listOf(
                Triple("offsets-counts-opaque", null, null),
                Triple("offsets-count-short", null, ClosingClaimFailure.INDEX_OFFSETS),
                Triple("offsets-count-long", null, ClosingClaimFailure.INDEX_OFFSETS),
                Triple("offsets-length-differs", null, ClosingClaimFailure.INDEX_OFFSETS),
                Triple("locator-last-index.first", null, ClosingClaimFailure.INDEX_LOCATOR),
                Triple("locator-last-index.second", null, null),
                Triple("locator-index-type-long-form", null, ClosingClaimFailure.INDEX_LOCATOR),
                Triple("locator-short-form", "not_deterministic", null),
            )
        for ((name, problem, failure) in cases) {
            val wire = assertIs<WireInspection.VersionTwo>(inspectWire(vector(name)), name)
            val closing = assertIs<WireEvent.Item>(wire.events.last(), name)
            assertEquals(problem, closing.problem, name)
            assertEquals(failure, closing.closingClaimFailure, name)
        }
    }

    @Test
    fun checksPlacementBeforeClaimsAndResetsAtTheNextOpener() {
        val opener = vector("gen-record-two")
        val offsets = "8204810b".hexToByteArray()
        val locator = "820300".hexToByteArray()
        val torn = "82".hexToByteArray()
        val data = opener + offsets + locator + locator + opener + offsets + torn
        val wire = assertIs<WireInspection.VersionTwo>(inspectWire(data))
        val events = wire.events.toList()
        val closing = events.filterIsInstance<WireEvent.Item>().filter { it.kind in setOf(ItemKind.OFFSETS, ItemKind.LOCATOR) }
        assertEquals(List(3) { "unordered_or_repeated" } + listOf(null), closing.map { it.problem })
        assertEquals(List(4) { null }, closing.map { it.closingClaimFailure })
        assertEquals(WireEvent.Stop(data.size - torn.size, StopReason.TORN_TAIL), events.last())
    }

    private fun resumedVector(): ByteArray = Path("../vectors/v2/P6/sig-detached-frame.bin").readBytes()

    private fun wireItems(data: ByteArray): List<WireEvent.Item> =
        assertIs<WireInspection.VersionTwo>(inspectWire(data)).events.toList().map { assertIs<WireEvent.Item>(it) }

    private fun uint(value: Int): ByteArray =
        when {
            value < 24 -> byteArrayOf(value.toByte())
            value < 256 -> byteArrayOf(0x18, value.toByte())
            else -> byteArrayOf(0x19, (value shr 8).toByte(), value.toByte())
        }

    @Test
    fun aDamagedRegionKeepsItsUndelimitableInputFindingWhenReadingResumes() {
        // P5 7.2A: the `undelimitable_input` finding stands, its length running to the resumption point.
        val damaged = wireItems(resumedVector()).single { it.kind == ItemKind.DAMAGED }
        assertEquals("undelimitable_input", damaged.problem)
        assertEquals(173, damaged.offset)
        assertEquals(1, damaged.end - damaged.offset)
    }

    @Test
    fun aTornItemBeforeAResumptionPointIsStillUndelimitableInput() {
        // P5 7.2A: the item at 173 announces a byte string that runs past the end of the input; with a parity frame
        // after it the finding is `undelimitable_input`, not `torn_tail`.
        val data = resumedVector().also { check(it[173] == 0xff.toByte()); it[173] = 0x5a }
        val damaged = wireItems(data).single { it.kind == ItemKind.DAMAGED }
        assertEquals("undelimitable_input", damaged.problem)
        assertEquals(173, damaged.offset)
        assertEquals(1, damaged.end - damaged.offset)
    }

    @Test
    fun anOffsetsItemBeforeADamagedRegionIsMisplacedWhenReadingResumes() {
        // P1-17: an offsets item is misplaced when an item follows it, and the damaged region is an item (P5 7.2A).
        val data = resumedVector()
        val offsets = "8204810b".hexToByteArray()
        val at = 173
        val items = wireItems(data.copyOfRange(0, at) + offsets + data.copyOfRange(at, data.size))
        assertEquals("unordered_or_repeated", items.single { it.kind == ItemKind.OFFSETS }.problem)
        assertEquals(ItemKind.DAMAGED, items[items.indexOfFirst { it.kind == ItemKind.OFFSETS } + 1].kind)
        assertEquals(1, items.count { it.frameType == 16uL })
    }

    @Test
    fun anOffsetsItemAfterADamagedRegionCountsTheRegionAsOneItem() {
        // P5 7.2A: for the check of an `offsets` item the damaged region is one item of its number of bytes.
        val data = resumedVector()
        val lengths = wireItems(data).map { it.end - it.offset }
        val offsets = byteArrayOf(0x82.toByte(), 0x04) + (uint(lengths.size).also { it[0] = (it[0] + 0x80).toByte() }) + lengths.flatMap { uint(it).toList() }
        val last = wireItems(data + offsets).last()
        assertEquals(ItemKind.OFFSETS, last.kind)
        assertNull(last.problem)
        assertNull(last.closingClaimFailure)
        val wrong = byteArrayOf(0x82.toByte(), 0x04, 0x81.toByte(), 0x00)
        assertEquals(ClosingClaimFailure.INDEX_OFFSETS, wireItems(data + wrong).last().closingClaimFailure)
    }

    @Test
    fun aDamagedRegionOfRepeatedParityPrefixesResumesAtTheSameParityFrame() {
        // P5 7.2 step 6 and P5-38: a region of thousands of rejected parity prefixes is passed and reading resumes at
        // the parity frame after it. The test proves the resumption point and the region length, not the scan's cost.
        val data = resumedVector()
        val original = wireItems(data)
        val damaged = original.single { it.kind == ItemKind.DAMAGED }
        val prefix = "8b0210f4f5".hexToByteArray()
        val region = byteArrayOf(0xff.toByte()) + ByteArray(2000 * prefix.size) { prefix[it % prefix.size] }
        val widened = data.copyOfRange(0, damaged.offset) + region + data.copyOfRange(damaged.end, data.size)
        val resumed = wireItems(widened)
        assertEquals(original.map { it.kind }, resumed.map { it.kind })
        val parity = original.single { it.frameType == 16uL }
        assertEquals(parity.offset + region.size - 1, resumed.single { it.frameType == 16uL }.offset)
        assertEquals(region.size, resumed.single { it.kind == ItemKind.DAMAGED }.let { it.end - it.offset })
    }

    @Test
    fun aShallowTypedFailureStandsBeforeTheNestingRefusal() {
        // The payload of a bindings, suppression, rows, terms or index frame holds an empty first item before an item at
        // depth 1025: both registry versions keep the payload verified and read to a valid commit, with no depth
        // refusal. The failure stands at payload byte 1 for the first two, at payload byte 2 for the next three, and at
        // payload byte 4 for the last, a graph tag that no registry version registers in a segment of version 1.
        val failures =
            mapOf(
                "nesting-precedence-shallow-typed-failure" to TypedFailure("wrong_length", 1),
                "nesting-precedence-shallow-suppression-typed-failure" to TypedFailure("wrong_length", 1),
                "nesting-precedence-shallow-rows-typed-failure" to TypedFailure("wrong_length", 2),
                "nesting-precedence-shallow-terms-typed-failure" to TypedFailure("wrong_length", 2),
                "nesting-precedence-shallow-index-typed-failure" to TypedFailure("wrong_length", 2),
                "nesting-precedence-shallow-unregistered-typed-failure" to TypedFailure("unregistered_value", 4),
                "nesting-precedence-shallow-v2-graph-tag-typed-failure" to TypedFailure("unregistered_value", 4),
                "nesting-precedence-shallow-v3-graph-tag-typed-failure" to TypedFailure("unregistered_value", 4),
                "nesting-precedence-shallow-v2-term-kind-typed-failure" to TypedFailure("unregistered_value", 3),
                // A failure of the content record is decided before any payload byte and is reported at offset 0.
                "nesting-precedence-shallow-v2-content-order-typed-failure" to TypedFailure("unregistered_value", 0),
            )
        for ((name, failure) in failures) {
            val data = vector(name)
            // The vector of a version 3 graph tag is read by the reader of version 3 alone (its case names `second_only`).
            val readers = if (name == "nesting-precedence-shallow-v3-graph-tag-typed-failure") listOf(3uL) else listOf(2uL, 3uL)
            for (registry in readers) {
                val events = events(data, registry)
                assertTrue(events.none { it is WireEvent.Stop }, "$name registry $registry")
                val frame = events.filterIsInstance<WireEvent.Item>().first { it.kind == ItemKind.FRAME }
                assertEquals(PayloadState.VERIFIED, frame.payload?.state, "$name registry $registry")
                // The frame is malformed with the typed failure at its payload offset, and no depth reason on the payload.
                assertEquals(failure.reason, frame.problem, "$name registry $registry")
                assertEquals(failure, frame.payload?.finding, "$name registry $registry")
                assertNull(frame.payload?.reason, "$name registry $registry")
            }
        }
    }

    @Test
    fun aFrameTypeOfALaterVersionIsJudgedAgainstTheReadersVersion() {
        val names =
            listOf(
                "nesting-precedence-shallow-v2-later-frame-type-typed-failure",
                "nesting-precedence-shallow-v2-frame-type-typed-failure",
            )
        val expected = mapOf(2uL to "unregistered_value", 3uL to "forbidden_combination")
        for (name in names) {
            for ((registry, reason) in expected) {
                val frame = events(vector(name), registry).filterIsInstance<WireEvent.Item>().first { it.kind == ItemKind.FRAME }
                assertEquals(PayloadState.VERIFIED, frame.payload?.state, "$name registry $registry")
                assertEquals(TypedFailure(reason, 3), frame.payload?.finding, "$name registry $registry")
                assertNull(frame.payload?.reason, "$name registry $registry")
            }
        }
    }

    @Test
    fun anUnknownCodeOfASegmentAboveTheReadersVersionIsNoTypedFailure() {
        // The segment declares version 4 and the reader version 3: nothing is malformed for being unknown, so the
        // depth refusal stands (P1 section 2.7, case b).
        val name = "nesting-precedence-shallow-unsupported-version-depth-refusal"
        val frame = events(vector(name), 3uL).filterIsInstance<WireEvent.Item>().first { it.kind == ItemKind.FRAME }
        assertEquals(PayloadState.UNCHECKED, frame.payload?.state)
        assertEquals("nesting_depth", frame.payload?.reason)
        assertNull(frame.payload?.finding)
    }

    private fun events(data: ByteArray, registry: ULong): List<WireEvent> =
        assertIs<WireInspection.VersionTwo>(inspectWire(data, registryVersion = registry)).events.toList()

    private fun assertRefusedAt(offset: Int, data: ByteArray, name: String) {
        val events = events(data, 3uL)
        assertEquals(WireEvent.Stop(offset, StopReason.NESTING_DEPTH), events.last(), name)
        assertEquals(1, events.count { it is WireEvent.Stop }, name)
    }

    private fun assertReadsToAValidCommit(data: ByteArray, registry: ULong, name: String) {
        val events = events(data, registry)
        assertTrue(events.none { it is WireEvent.Stop }, name)
        assertEquals(14uL, assertIs<WireEvent.Item>(events.last(), name).frameType, name)
    }

    @Test
    fun aReaderOfRegistryThreeRefusesTheFirstItemAtDepth1025AtItsFirstByte() {
        val refused =
            mapOf(
                "array-1025-refused-with-tail" to 1035,
                "array-1025-fragment-with" to 1035,
                "tag-1025-refused-with-tail" to 1035,
                "tag-1025-fragment-with" to 1035,
                "map-1025-refused-with-tail" to 2058,
                "map-1025-fragment-with" to 2058,
                "mixed-1025-refused" to 1376,
                "indefinite-1025-refused" to 1035,
                "malformed-at-1025-reserved-byte" to 1035,
                "malformed-at-1025-empty-map" to 1035,
                "commit-before-refusal" to 1149,
            )
        for ((label, offset) in refused) assertRefusedAt(offset, vector("nesting-wire.$label"), label)
        // A refused first item ends the read before any item is read: the inspection is the stop itself.
        assertEquals(
            WireEvent.Stop(1024, StopReason.NESTING_DEPTH),
            inspectWire(vector("nesting-wire.first-item-refused"), registryVersion = 3uL),
        )

        for (label in listOf("array", "tag", "map", "mixed", "indefinite")) {
            assertReadsToAValidCommit(vector("nesting-wire.$label-1024-accepted"), 3uL, label)
        }
        // A fragment that ends before the refused byte is torn, and an undelimitable byte before it stays undelimitable.
        for (label in listOf("array", "tag")) {
            val data = vector("nesting-wire.$label-1025-fragment-before")
            assertEquals(WireEvent.Stop(11, StopReason.TORN_TAIL), events(data, 3uL).last(), label)
        }
        val map = vector("nesting-wire.map-1025-fragment-before")
        assertEquals(WireEvent.Stop(11, StopReason.TORN_TAIL), events(map, 3uL).last())
        val undelimitable = vector("nesting-wire.undelimitable-before-refusal")
        assertEquals(WireEvent.Stop(11, StopReason.UNDELIMITABLE_INPUT), events(undelimitable, 3uL).last())

        // A reader that declares registry version 2 applies no bound.
        assertReadsToAValidCommit(vector("nesting-wire.array-1025-reader-version-2"), 2uL, "version 2")
        assertReadsToAValidCommit(vector("nesting-wire.array-1025-reader-version-2"), 1uL, "version 1")

        for (name in listOf("ser-deep-list.array-00", "ser-deep-list.array-a0")) {
            assertRefusedAt(1040, Path("../vectors/v2/P1/$name.bin").readBytes(), name)
        }
        val zstd = Path("../vectors/v2/P1/delimited-deep.map.bin.zst").readBytes()
        val unzipped = ZstdInputStream(ByteArrayInputStream(zstd)).use { it.readBytes() }
        assertRefusedAt(2058, unzipped, "delimited-deep.map")
        assertRefusedAt(1035, vector("delimited-deep.array"), "delimited-deep.array")
        assertRefusedAt(1035, vector("delimited-deep.tag"), "delimited-deep.tag")
    }

    @Test
    fun aMillionLevelsOfNestingNeverFailTheProcess() {
        val torn = vector("torn-deep")
        val undelimitable = vector("undelimitable-deep")
        assertRefusedAt(1035, torn, "torn-deep")
        assertRefusedAt(1035, undelimitable, "undelimitable-deep")
        assertEquals(WireEvent.Stop(11, StopReason.TORN_TAIL), events(torn, 1uL).last())
        assertEquals(WireEvent.Stop(11, StopReason.UNDELIMITABLE_INPUT), events(undelimitable, 1uL).last())
        val array = vector("delimited-deep.array")
        assertTrue(events(array, 1uL).none { it is WireEvent.Stop })
    }

    @Test
    fun aFrameWhoseDecodedPayloadNestsPastDepth1024IsUncheckedWithTheNestingDepthReason() {
        val verified = PayloadObservation(PayloadState.VERIFIED)
        val refused = PayloadObservation(PayloadState.UNCHECKED, "nesting_depth", 1025uL)
        val cases =
            mapOf(
                "plain-1023-accepted" to verified,
                "plain-1024-accepted" to verified,
                "plain-1025-refused" to refused,
                "compressed-1024-accepted" to verified,
                "compressed-1025-refused" to refused,
                "binary-blob-no-walk" to verified,
            )
        for ((label, payload) in cases) {
            val events = events(vector("nesting-payload.$label"), 3uL)
            // The read continues after the refused frame and ends at a valid commit.
            assertTrue(events.none { it is WireEvent.Stop }, label)
            assertEquals(14uL, assertIs<WireEvent.Item>(events.last(), label).frameType, label)
            val frame = events.filterIsInstance<WireEvent.Item>().first { it.kind == ItemKind.FRAME }
            assertEquals(payload, frame.payload, label)
        }
        // Registry version 2 measures nothing.
        val frame = events(vector("nesting-payload.plain-1025-refused"), 2uL).filterIsInstance<WireEvent.Item>().first { it.kind == ItemKind.FRAME }
        assertEquals(verified, frame.payload)
    }

    private fun frames(name: String): List<WireEvent.Item> =
        assertIs<WireInspection.VersionTwo>(inspectWire(vector(name)), name).events
            .filterIsInstance<WireEvent.Item>()
            .filter { it.kind == ItemKind.FRAME }
            .toList()
}
