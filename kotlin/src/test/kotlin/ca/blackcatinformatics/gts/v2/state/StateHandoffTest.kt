// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.state

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.v2.read.CborOut
import ca.blackcatinformatics.gts.v2.read.ContentCapacity
import ca.blackcatinformatics.gts.v2.read.HeldKey
import ca.blackcatinformatics.gts.v2.read.SegmentKey
import java.io.File
import java.security.MessageDigest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long

/**
 * FX-113, the pair of working files and a checkpoint (P12 section 10), against the vector's recorded result.
 *
 * Every authority comes from the vector document and this harness, never from a file. The controls that edit the
 * successor release (`substituted-manifest`, `skipped-epoch`, `wrong-instance`, `changed-value`) write it again
 * with the test-side release writer and sign it with the public fixture key.
 */
class StateHandoffTest {
    private val directory = File("../vectors/v2/P12/working-state-handoff")
    private val document = Json.parseToJsonElement(File(directory, "pair.json").readText()).jsonObject
    private val rebuilt = setOf("substituted-manifest", "skipped-epoch", "wrong-instance", "changed-value")
    private val fixtureKey = FixtureCompositeKey(ByteArray(32) { 0x53 } + ByteArray(32) { 0x54 })
    private val mapping = listOf(FieldMap(1uL, 1uL, "record"), FieldMap(2uL, 2uL))

    @Test
    fun theFx113PairReproducesTheVectorResult() {
        val expected = document.getValue("result").jsonObject
        assertEquals(expected, projection(null, expected))
    }

    @Test
    fun theFailureControlsAreRefusedWithTheExpectedOutcome() {
        val controls = document.getValue("controls").jsonArray.map { it.jsonObject }
        assertEquals(20, controls.size, "every FX-113 control")
        assertTrue(rebuilt.all { name -> controls.any { nameOf(it) == name } }, "the controls that rewrite the release")
        for (control in controls) {
            val expected = control.getValue("result").jsonObject
            assertEquals(expected, projection(nameOf(control), expected), nameOf(control))
        }
    }

    @Test
    fun theReleaseWriterReproducesBothCorpusReleasePrefixesByteForByte() {
        val key = File("../vectors/v2/P12/validator.bin").readBytes()
        val held = HeldKey(ByteString(unhex(document.getValue("publisher_key_id").jsonPrimitive.content)), 2uL, ByteString(key))
        val trust = Trust(held, setOf(held.keyId))
        assertTrue(fixtureKey.publicBytes().contentEquals(key), "the fixture seed matches the publisher key")
        for (case in document.getValue("cases").jsonArray.map { it.jsonObject }) {
            val admitted = admission(case, SpentLedger(0))
            val raw = fileBytes(case)
            val release = admitRelease(raw, admitted, trust, View(), ContentCapacity(), Work(HandoffLimits()))
            val old = raw.copyOfRange(0, admitted.immutableLength)
            val written =
                writeRelease(
                    admitted.assets.keys.map { it to body(release, admitted, it) },
                    openerOf(old),
                    admitted.segmentKey,
                    keysContext(old, admitted.segmentKey),
                    held.keyId.bytes,
                    fixtureKey::sign,
                )
            assertEquals(hex(old), hex(written.prefix))
            assertEquals(admitted.release, ByteString(written.release))
        }
    }

    private fun nameOf(control: JsonObject): String = control.getValue("label").jsonPrimitive.content

    private fun unhex(text: String): ByteArray = java.util.HexFormat.of().parseHex(text)

    private fun hex(bytes: ByteArray): String = java.util.HexFormat.of().formatHex(bytes)

    private fun pin(value: JsonElement): Pin {
        val parts = value.jsonArray
        return Pin(ByteString(unhex(parts[0].jsonArray[1].jsonPrimitive.content)), parts[1].jsonPrimitive.long.toULong())
    }

    private fun admission(case: JsonObject, ledger: KeyLedger): FileAdmission {
        val pageKey = case.getValue("external_page_key").jsonArray.map { unhex(it.jsonPrimitive.content) }
        val segmentKey = case.getValue("external_segment_key").jsonArray.map { ByteString(unhex(it.jsonPrimitive.content)) }
        val predecessor = case.getValue("predecessor").jsonArray
        return FileAdmission(
            release = ByteString(unhex(case.getValue("release").jsonPrimitive.content)),
            length = case.getValue("length").jsonPrimitive.long.toInt(),
            immutableLength = case.getValue("immutable_length").jsonPrimitive.long.toInt(),
            segmentKey = SegmentKey(segmentKey[0], segmentKey[1]),
            pageKey = Protection(ByteString(pageKey[0]), pageKey[1], ledger),
            epoch = case.getValue("epoch").jsonPrimitive.long.toULong(),
            generation = case.getValue("generation").jsonPrimitive.long.toULong(),
            predecessor = pin(predecessor[0]) to pin(predecessor[1]),
            assets = case.getValue("assets").jsonObject.mapValues { pin(it.value) },
            slots =
                case.getValue("slots").jsonArray.map {
                    val slot = it.jsonObject
                    SlotListing(
                        slot.getValue("offset").jsonPrimitive.long.toInt(),
                        slot.getValue("length").jsonPrimitive.long.toInt(),
                        ByteString(unhex(slot.getValue("identifier").jsonPrimitive.content)),
                        slot.getValue("generation").jsonPrimitive.long.toULong(),
                    )
                },
            terminalCommit = ByteString(unhex(case.getValue("terminal_commit").jsonPrimitive.content)),
            selectedImage = pin(case.getValue("selected_image")),
            manifest = pin(case.getValue("manifest")),
            namespace = "urn:handoff:",
        )
    }

    private fun fileBytes(case: JsonObject): ByteArray {
        val raw = File(directory, case.getValue("input_file").jsonPrimitive.content).readBytes()
        assertEquals(case.getValue("length").jsonPrimitive.long.toInt(), raw.size)
        assertEquals(case.getValue("sha256").jsonPrimitive.content, hex(MessageDigest.getInstance("SHA-256").digest(raw)))
        return raw
    }

    /** The fixture's synthetic invocation history: invocation n of 1 through 14 sets one field element to the draft. */
    private class Requests(val actor: ByteArray, val audience: ByteArray) : History {
        override fun requests(layout: Layout, state: State): List<ByteArray> {
            val column = layout.fields.getValue(2uL)
            val value = column.decode(state.image, 0) as? ByteArray ?: throw InvalidState("draft value")
            return state.decisions.map { decision ->
                val n = decision.generation
                if (n == 0uL || n >= 256uL || !decision.invocation.contentEquals(ByteArray(32) { n.toByte() })) {
                    throw InvalidState("invocation history")
                }
                CborOut.encode(
                    listOf(
                        layout.release.bytes,
                        listOf(listOf(1, layout.definition.digest.bytes), layout.definition.size),
                        n - 1uL,
                        ByteArray(32) { n.toByte() },
                        actor,
                        audience,
                        listOf("changes", listOf(listOf(2, 0, listOf(2, value)))),
                    ),
                )
            }
        }
    }

    private class SpentLedger(spent: Long) : KeyLedger {
        var encryptions = spent
        var failures = 0L

        override fun reserveEncryptions(count: Long) {
            if (encryptions + count > 1L shl 32) throw CapacityExceeded("encryptions", encryptions + count)
            encryptions += count
        }

        override fun reserveFailedOpen() {
            if (failures >= 1024) throw CapacityExceeded("failed opens", failures + 1)
            failures += 1
        }

        override fun releaseSuccessfulOpen() {
            failures -= 1
        }
    }

    /** A ledger whose evidence is missing. Every use is refused before the key. */
    private class UnknownLedger : KeyLedger {
        override fun reserveEncryptions(count: Long) {
            throw CapacityExceeded("counter evidence", 0)
        }

        override fun reserveFailedOpen() {
            throw CapacityExceeded("counter evidence", 0)
        }

        override fun releaseSuccessfulOpen() {
            throw CapacityExceeded("counter evidence", 0)
        }
    }

    private class MemoryFile(private val data: ByteArray, private val immutable: Int, private val exclusive: Boolean, private val barrier: Boolean) : LockedFile {
        override fun snapshot(expectedSize: Int): ByteArray {
            if (data.size < expectedSize) throw IncompleteExtent("missing working file extent")
            if (data.size != expectedSize) throw StateIoFailure("working extent changed or certified")
            return data.copyOf()
        }

        override fun permitted(offset: Int, size: Int): Boolean = exclusive && offset >= immutable

        override fun write(offset: Int, data: ByteArray) {
            if (!permitted(offset, data.size) || offset + data.size > this.data.size) throw StateIoFailure("unauthorized or certified working extent")
            data.copyInto(this.data, offset)
        }

        override fun flush() {
            if (barrier) throw StateIoFailure("durability barrier failed")
        }
    }

    private class MemoryStorage(private val data: ByteArray, private val immutable: Int, private val barrier: Boolean = false) : Storage {
        override fun <T> locked(exclusive: Boolean, use: (LockedFile) -> T): T = use(MemoryFile(data, immutable, exclusive, barrier))
    }

    private class Scenario(val result: Handoff, val extra: Map<String, JsonElement>)

    private fun run(label: String?): Scenario {
        val cases = document.getValue("cases").jsonArray.map { it.jsonObject }
        val oldLedger: KeyLedger =
            if (label == "lost-ledger") UnknownLedger() else SpentLedger(cases[0].getValue("encryptions").jsonPrimitive.long)
        val old = admission(cases[0], oldLedger)
        var new = admission(cases[1], SpentLedger(cases[1].getValue("encryptions").jsonPrimitive.long))
        val key = File("../vectors/v2/P12/validator.bin").readBytes()
        val held = HeldKey(ByteString(unhex(document.getValue("publisher_key_id").jsonPrimitive.content)), 2uL, ByteString(key))
        val trust = Trust(held, setOf(held.keyId))
        val witness = document.getValue("source_witness").jsonArray
        val trusted = Head(ByteString(unhex(witness[0].jsonPrimitive.content)), witness[1].jsonPrimitive.long.toULong(), witness[2].jsonPrimitive.long.toULong(), pin(witness[3]))
        var head: Head? = trusted
        var limits = HandoffLimits()
        var view = View()
        var terms: List<FieldMap>? = mapping
        val sourceBytes = fileBytes(cases[0])
        var successorBytes = fileBytes(cases[1])
        if (label in rebuilt) {
            assertTrue(fixtureKey.publicBytes().contentEquals(key), "the fixture seed matches the publisher key")
            val (rewritten, bytes) = rebuild(label!!, new, successorBytes, trust)
            new = rewritten
            successorBytes = bytes
        }
        when (label) {
            "stale" -> head = Head(trusted.instance, trusted.epoch, 15uL, trusted.manifest)
            "behind" -> head = Head(trusted.instance, trusted.epoch, 13uL, trusted.manifest)
            "unwitnessed" -> head = null
            "hidden" -> view = View(hidden = setOf(pin(document.getValue("record")).digest))
            "missing" -> view = View(omitted = setOf(pin(document.getValue("record")).digest))
            "denied" -> view = View(denied = setOf(pin(document.getValue("record")).digest))
            "missing-map" -> terms = null
            "bad-bank", "bad-decision" -> {
                val slot = new.slots[if (label == "bad-bank") 2 else 3]
                successorBytes[slot.offset + slot.length / 2] = (successorBytes[slot.offset + slot.length / 2].toInt() xor 1).toByte()
            }
            "reuse" -> new = new.copy(pageKey = new.pageKey.withSecret(old.pageKey.secret))
            "no-credit" -> limits = HandoffLimits(cryptographicOperations = 0)
        }
        val request = Requests(ByteArray(32) { 0x61 }, ByteArray(32) { 0x62 })
        val source = HandoffFile(MemoryStorage(sourceBytes, old.immutableLength, label == "barrier"), old)
        val candidate = HandoffFile(MemoryStorage(successorBytes, new.immutableLength), new)
        val effects = if (label == "interrupted") 1L else 0L
        val result = verifyHandoff(source, candidate, HandoffTerms(trust, head, terms, request, limits = limits, view = view, effects = effects))
        return Scenario(result, extras(label, result, source, old))
    }

    private fun body(release: AdmittedRelease, admission: FileAdmission, name: String): ByteArray =
        checkNotNull(release.assets[checkNotNull(admission.assets[name])]) { "asset $name" }

    /**
     * Write the candidate's release again with one named edit, signed under the fixture key. Every dependent record,
     * pin, outer encoding and signature is rebuilt. The edit reaches the working segment nowhere: these controls fail
     * before the check that reads it, so the original working segment follows the new prefix.
     */
    private fun rebuild(label: String, next: FileAdmission, raw: ByteArray, trust: Trust): Pair<FileAdmission, ByteArray> {
        val admitted = admitRelease(raw, next, trust, View(), ContentCapacity(), Work(HandoffLimits()))
        assertEquals("verified", admitted.completeness)
        val bodies = next.assets.keys.associateWith { body(admitted, next, it) }.toMutableMap()
        val definition = record(bodies.getValue("definition")).toMutableList()
        assertTrue(encodeValue(definition).contentEquals(bodies.getValue("definition")), "the definition re-encodes")
        val migration = record(bodies.getValue("migration")).toMutableList()
        when (label) {
            "substituted-manifest" -> {
                val manifest = bodies.getValue("manifest").copyOf()
                assertTrue(manifest[0] == 0x8c.toByte() && manifest[1] == 0x71.toByte(), "manifest layout")
                assertTrue(manifest.copyOfRange(19, 22).contentEquals(byteArrayOf(1, 0x58, 0x20)), "manifest layout")
                next.release.bytes.copyInto(manifest, 22)
                bodies["manifest"] = manifest
                migration[1] = Pin.of(manifest).value()
            }
            "skipped-epoch" -> definition[3] = 9uL
            "wrong-instance" -> definition[2] = ByteString(ByteArray(32) { 0x42 })
            "changed-value" -> {
                val initial = bodies.getValue("initial").copyOf()
                "other".encodeToByteArray().copyInto(initial, initial.size - 5)
                bodies["initial"] = initial
                definition[6] = Pin.of(initial).value()
                migration[2] = Pin.of(initial).value()
            }
            else -> error("no signed rebuild for $label")
        }
        if (label == "substituted-manifest" || label == "changed-value") bodies["migration"] = encodeValue(migration)
        definition[9] = listOf(2uL, Pin.of(bodies.getValue("migration")).value())
        bodies["definition"] = encodeValue(definition)
        val old = raw.copyOfRange(0, next.immutableLength)
        val signer = trust.key.keyId.bytes
        val written =
            writeRelease(
                next.assets.keys.map { it to bodies.getValue(it) },
                openerOf(old),
                next.segmentKey,
                keysContext(old, next.segmentKey),
                signer,
                fixtureKey::sign,
            )
        val data = written.prefix + raw.copyOfRange(next.immutableLength, raw.size)
        val rewritten =
            next.copy(
                release = ByteString(written.release),
                length = data.size,
                immutableLength = written.prefix.size,
                assets = written.assets,
            )
        return rewritten to data
    }

    private fun extras(label: String?, result: Handoff, source: HandoffFile, old: FileAdmission): Map<String, JsonElement> {
        if (label != "certified" && label != "clone") return emptyMap()
        assertEquals("current", result.source, "$label: the pair was admitted")
        assertTrue(result.successorAdmitted, "$label: the pair was admitted")
        val frozen = checkNotNull(result.frozen)
        if (label == "certified") {
            val size = old.length
            val (outcome, changed) =
                source.storage.locked(true) { file ->
                    val before = file.snapshot(size)
                    val outcome =
                        if (file.permitted(0, 1)) {
                            file.write(0, byteArrayOf(0xff.toByte()))
                            "written"
                        } else {
                            "denied"
                        }
                    val after = file.snapshot(size)
                    outcome to before.indices.count { before[it] != after[it] }
                }
            return mapOf("write" to JsonPrimitive(outcome), "changed_bytes" to JsonPrimitive(changed))
        }
        val image = frozen.image
        val fresh = Protection(ByteString(ByteArray(32) { 0x77 }), ByteArray(32) { 0x78 }, SpentLedger(0))
        val definitionPin = checkNotNull(old.assets["definition"])
        val definition = record(checkNotNull(result.sourceAssets[definitionPin])).toMutableList()
        definition[2] = ByteString(ByteArray(32) { 0x42 })
        definition[3] = 0uL
        definition[6] = Pin.of(image).value()
        definition[8] = listOf("private", listOf(2uL, fresh.keyId))
        definition[9] = listOf(1uL)
        val clone =
            CloneCandidate(
                encodeValue(definition),
                ByteString(unhex(document.getValue("instance").jsonPrimitive.content)),
                definitionPin to Pin.of(frozen.manifest),
                old.pageKey,
                image,
                result.sourceAssets + (Pin.of(image) to image),
                fresh,
            )
        val (verdict, continues) = checkClone(clone, Work(HandoffLimits()))
        return mapOf("clone" to JsonPrimitive(verdict), "continuation" to JsonPrimitive(continues))
    }

    /** The dimensions of the vector's `result` that the engine decided. A dimension that was never decided is absent. */
    private fun projection(label: String?, expected: JsonObject): JsonObject {
        val scenario = run(label)
        val r = scenario.result
        val row = LinkedHashMap<String, JsonElement>()
        fun decided(name: String, value: JsonElement?) {
            if (value != null) row[name] = value
        }
        decided("source", r.source?.let { JsonPrimitive(it) })
        decided("continuation", r.continuation?.let { JsonPrimitive(it) })
        decided("mapping", r.mapping?.let { JsonPrimitive(it) })
        decided("record", r.completeness?.let { JsonPrimitive(it) })
        decided("key_rotation", r.keyRotation?.let { JsonPrimitive(it) })
        decided("initialization", r.initialization?.let { JsonPrimitive(it) })
        decided("successor_freshness", r.successorFreshness?.let { JsonPrimitive(it) })
        decided("selected_bank", r.selectedBank?.let { JsonArray(listOf(JsonPrimitive(it.first.toLong()), JsonPrimitive(it.second.toLong()))) })
        decided("working_bytes_written", JsonPrimitive(r.workingBytesWritten))
        decided("guest_invocations", JsonPrimitive(r.guestInvocations))
        decided("source_admitted", JsonPrimitive(r.sourceAdmitted))
        decided("successor_admitted", JsonPrimitive(r.successorAdmitted))
        decided("export", JsonPrimitive(r.export))
        decided("status", JsonPrimitive(r.status))
        decided("key_uses", JsonPrimitive(r.keyUses))
        decided("dependent_effects", JsonPrimitive(r.dependentEffects))
        decided("requested", r.capacity?.let { JsonPrimitive(it.second) })
        decided("image", r.frozen?.let { JsonPrimitive(hex(it.image)) } ?: if (r.status == "capacity") JsonNull else null)
        row.putAll(scenario.extra)
        val missing = expected.keys.filter { it !in row }
        assertTrue(missing.isEmpty(), "${label ?: "pair"}: checks never decided: $missing")
        return JsonObject(expected.keys.associateWith { row.getValue(it) })
    }
}
