// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.WireBytes
import ca.blackcatinformatics.gts.v2.V2SegmentWriter
import java.io.File
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertEquals
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/** Loads the profile corpus and compares complete recorded reads. */
abstract class ProfileReadCorpus {
    private val corpus = File(System.getenv("GTS_V2_CORPUS") ?: "../vectors/v2")
    private val documents = HashMap<String, JsonArray>()
    private var current = ""

    protected fun cases(file: String): JsonArray =
        documents.getOrPut(file) {
            Json.parseToJsonElement(inputBytes(file, file.substringAfter('/')).decodeToString()).jsonObject.getValue("cases").jsonArray
        }

    /** The SHA-256 of each input that `vectors/v2/PACKED.md` or `vectors/v2/ABSENT.md` lists, by path below `vectors/v2`. */
    private val listedDigests: Map<String, String> by lazy {
        listOf("PACKED.md", "ABSENT.md").flatMap { table ->
            File(corpus, table).readLines().mapNotNull { line ->
                Regex("""^\| `([^`]+)` \|[^`]*`([0-9a-f]{64})` \|""").find(line)?.let { it.groupValues[1] to it.groupValues[2] }
            }
        }.toMap()
    }

    private fun sha256(bytes: ByteArray): String =
        java.security.MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    /**
     * Returns the bytes of the input [name] of the case file [file]. A packed input is the file `<name>.zst` beside the case
     * (`PACKED.md`); an input that the repository does not hold (`ABSENT.md`) is read from the extracted archive named by
     * `GTS_V2_ABSENT_INPUTS`. Both are checked against the SHA-256 their table lists.
     */
    protected fun inputBytes(file: String, name: String): ByteArray {
        // An `input_file` is relative to the folder of the part (`P7`), also for a case file in a subfolder of it.
        val resolved = File(corpus, "${file.substringBefore('/')}/$name").toPath().normalize()
        val stored = resolved.toFile()
        val key = corpus.toPath().normalize().relativize(resolved).toString()
        if (stored.exists()) {
            val bytes = stored.readBytes()
            listedDigests[key]?.let { check(sha256(bytes) == it) { "digest mismatch for $key" } }
            return bytes
        }
        val packed = File("$resolved.zst")
        val bytes =
            if (packed.exists()) {
                packed.inputStream().buffered().use { source ->
                    com.github.luben.zstd.ZstdInputStream(source).use { it.setLongMax(27).readBytes() }
                }
            } else {
                val root = System.getenv("GTS_V2_ABSENT_INPUTS").orEmpty()
                check(root.isNotEmpty()) { "the input $key is not in the repository (vectors/v2/ABSENT.md); set GTS_V2_ABSENT_INPUTS to the root of the extracted archive" }
                File(root, "vectors/v2/$key").readBytes()
            }
        check(sha256(bytes) == listedDigests[key]) { "the input $key does not match the SHA-256 that PACKED.md or ABSENT.md lists" }
        return bytes
    }

    protected fun hex(text: String): ByteArray = java.util.HexFormat.of().parseHex(text)

    protected fun hex(bytes: ByteArray): String = java.util.HexFormat.of().formatHex(bytes)

    protected fun ulong(element: JsonElement): ULong = element.jsonPrimitive.content.toULong()

    protected fun capacity(case: JsonObject, recorded: List<Any?>?): ContentCapacity {
        val c = case["capacity"]?.jsonObject
        if (c == null) {
            // A case that states no capacity reads at the capacity its recorded `read_result` holds (element 3).
            val values = checkNotNull(recorded) { "a case states a capacity or records one" }.map { it as ULong }
            return ContentCapacity(
                storedBytesPerFrame = values[0],
                decodedBytesPerFrame = values[1],
                decodedBytesPerRead = values[5],
                itemsPerRead = values[6],
                rebuiltBytesPerRead = values[7],
                formedBytesPerRead = values[8],
                labelledLines = values[4],
                labelledBytesPerRead = values[9],
                labellingUnits = values[2],
                cryptographicUnits = values[3],
                access = accessOf(values[10]),
            )
        }
        return ContentCapacity(
            storedBytesPerFrame = ulong(c.getValue("stored_bytes_per_frame")),
            decodedBytesPerFrame = ulong(c.getValue("decoded_bytes_per_frame")),
            decodedBytesPerRead = ulong(c.getValue("decoded_bytes_per_read")),
            itemsPerRead = ulong(c.getValue("items_per_read")),
            rebuiltBytesPerRead = ulong(c.getValue("rebuilt_bytes_per_read")),
            formedBytesPerRead = ulong(c.getValue("formed_bytes_per_read")),
            labelledLines = ulong(c.getValue("labelled_lines")),
            labelledBytesPerRead = ulong(c.getValue("labelled_bytes_per_read")),
            labellingUnits = ulong(c.getValue("labelling_units")),
            cryptographicUnits = ulong(c.getValue("cryptographic_units")),
            access = if (c["access"]?.jsonPrimitive?.content == "forward") Access.FORWARD else Access.WHOLE,
        )
    }

    private fun accessOf(code: ULong): Access = Access.entries.single { it.code.toULong() == code }

    protected fun sealing(declared: JsonObject): SealingInput? {
        val value = declared["sealing_input"] ?: return null
        if (value is JsonNull) return null
        if (value is JsonArray) {
            require(value.isEmpty()) { "unrecognized list-form sealing input" }
            return null
        }
        val input = value.jsonObject
        return SealingInput(
            segmentKeys =
                input.getValue("segment_keys").jsonArray.map {
                    val (id, key) = pair(it, "key_id", "segment_key")
                    SegmentKey(ByteString(hex(id)), ByteString(hex(key)))
                },
            recipientKeys =
                input.getValue("recipient_keys").jsonArray.map {
                    val entry = it.jsonObject
                    RecipientKey(
                        ulong(entry.getValue("suite")),
                        ByteString(hex(entry.getValue("recipient_key_id").jsonPrimitive.content)),
                        ByteString(hex(entry.getValue("seed").jsonPrimitive.content)),
                    )
                },
        )
    }

    /** A key entry as `[first, second]` or as an object with the two named fields. */
    private fun pair(element: JsonElement, first: String, second: String): Pair<String, String> =
        if (element is JsonObject) {
            element.getValue(first).jsonPrimitive.content to element.getValue(second).jsonPrimitive.content
        } else {
            element.jsonArray[0].jsonPrimitive.content to element.jsonArray[1].jsonPrimitive.content
        }

    private fun truthy(element: JsonElement?): Boolean {
        val primitive = element as? JsonPrimitive ?: return false
        return primitive.booleanOrNull ?: (primitive.content != "0" && primitive.content.isNotEmpty() && primitive.content != "null")
    }

    /** A minimal CBOR reader of the recorded `read_result`, keeping the span of each top-level element. */
    protected class Cbor(private val data: ByteArray) {
        var pos = 0

        private fun argument(additional: Int): ULong {
            if (additional < 24) return additional.toULong()
            val size = 1 shl (additional - 24)
            var value = 0uL
            repeat(size) { value = (value shl 8) or (data[pos++].toULong() and 0xffuL) }
            return value
        }

        fun value(): Any? {
            val initial = data[pos++].toInt() and 0xff
            val major = initial shr 5
            val additional = initial and 31
            if (major == 7) {
                return when (additional) {
                    20 -> false
                    21 -> true
                    22 -> null
                    else -> error("unsupported simple value $additional")
                }
            }
            val argument = argument(additional)
            return when (major) {
                0 -> argument
                1 -> -1L - argument.toLong()
                2 -> data.copyOfRange(pos, pos + argument.toInt()).also { pos += argument.toInt() }
                3 -> String(data, pos, argument.toInt(), Charsets.UTF_8).also { pos += argument.toInt() }
                4 -> List(argument.toInt()) { value() }
                else -> error("unsupported major type $major")
            }
        }

        /** Returns the elements of the array at the cursor and the byte span of each. */
        fun array(): Pair<List<Any?>, List<IntRange>> {
            val initial = data[pos++].toInt() and 0xff
            check(initial shr 5 == 4) { "the record is not an array" }
            val count = argument(initial and 31).toInt()
            val spans = ArrayList<IntRange>()
            val values = ArrayList<Any?>()
            repeat(count) {
                val start = pos
                values.add(value())
                spans.add(start until pos)
            }
            return values to spans
        }
    }

    /**
     * Whether a recorded `file_result` states a storage verdict (`verified` or `differs`) for a claimed segment. The
     * record does not carry `holds_reference_encoder`, and a reader that does not hold the encoder can only report
     * `unchecked` (P7 4.4), so such a record is the result of a reader that holds it.
     */
    private fun recordsStorageVerdict(file: Any?): Boolean {
        val fields = file as? List<*> ?: return false
        if (fields.firstOrNull() != 2uL) return false
        val segments = fields[1] as? List<*> ?: return false
        return segments.any { segment ->
            val canonical = (segment as List<*>)[14] as List<*>
            canonical[0] == true && ((canonical[3] as List<*>)[0] as ULong).let { it == 1uL || it == 3uL }
        }
    }

    /** The failed read that a recorded `file_result` states by its finding `read_failed` (P2 code 10), or null. */
    private fun recordedFailure(file: Any?): ReadFailure? {
        val fields = file as List<*>
        if (fields.firstOrNull() != 2uL) return null // a first-generation result has no findings
        val findings = fields[2] as List<*>
        val failed = findings.map { it as List<*> }.firstOrNull { it[0] == 10uL } ?: return null
        fun field(option: Any?) = ((option as List<*>)[1] as ULong).toLong()
        return ReadFailure(field(failed[4]), field(failed[5]))
    }

    private fun diff(label: String, want: ByteArray, got: ByteArray): String {
        System.getenv("READ_CONFORMANCE_DUMP").orEmpty().takeIf { it.isNotEmpty() }?.let {
            File(it).mkdirs()
            File(it, "${current.replace('/', '_').replace('#', '_').replace(':', '_')}.txt").writeText("${hex(want)}\n${hex(got)}\n")
        }
        val limit = minOf(want.size, got.size)
        var at = 0
        while (at < limit && want[at] == got[at]) at++
        val from = maxOf(0, at - 16)
        fun around(bytes: ByteArray) = hex(bytes.copyOfRange(minOf(from, bytes.size), minOf(bytes.size, at + 32)))
        return "$label differs at byte $at (want ${want.size} bytes, got ${got.size}): want ...${around(want)} got ...${around(got)}"
    }

    /** Compares the whole recorded `read_result` with the record [readResult] encodes from the declaration the record holds. */
    private fun judgeRecord(raw: ByteArray, capacity: ContentCapacity, inputs: ReadInputs, want: ByteArray, nested: String? = null): String? {
        return when (val outcome = declaredResult(raw, capacity, inputs)) {
            is ResultOutcome.Stopped -> "expected a read_result but the read stopped: ${hex(outcome.encoding)}"
            is ResultOutcome.Record -> {
                if (nested != null) {
                    val rows = outcome.nestedResults.map { listOf(listOf(it.name.algorithm, it.name.digest.bytes), it.depth, Cbor(it.result).value()) }
                    val encoded = CborOut.encode(rows)
                    val expected = hex(nested)
                    if (!encoded.contentEquals(expected)) return diff("nested_results", expected, encoded)
                }
                if (firstGenerationVariant(want)) {
                    judgeFirstGeneration(want, outcome.encoding)
                } else if (want.contentEquals(outcome.encoding)) {
                    null
                } else {
                    diff("read_result", want, outcome.encoding)
                }
            }
        }
    }

    /** Whether a recorded `read_result` carries the `first_generation` variant `[1, bytes]` (P9-3). */
    private fun firstGenerationVariant(recorded: ByteArray): Boolean {
        val file = Cbor(recorded).array().first[6] as? List<*>
        return file?.firstOrNull() == 1uL
    }

    /**
     * The first-generation result is in the reader's own form (P9-3): compare the enclosing fields and the variant
     * tag with the record, and require the embedded result to be a byte string.
     */
    private fun judgeFirstGeneration(want: ByteArray, got: ByteArray): String? {
        val (wantRecord, wantSpans) = Cbor(want).array()
        val (gotRecord, gotSpans) = Cbor(got).array()
        val enclosing = wantSpans[6].first
        if (gotSpans[6].first != enclosing || !want.copyOf(enclosing).contentEquals(got.copyOf(enclosing))) {
            return diff("read_result enclosing fields", want.copyOf(enclosing), got.copyOf(enclosing))
        }
        val variant = gotRecord[6] as? List<*>
        return if (variant?.size == 2 && variant[0] == 1uL && variant[1] is ByteArray && (wantRecord[6] as List<*>)[1] is ByteArray) null else "first_generation variant is not [1, bytes]"
    }

    protected fun heldKeys(declared: JsonObject): List<HeldKey> =
        declared["held_keys"]?.jsonArray.orEmpty().map {
            val key = if (it is JsonObject) listOf(it.getValue("key_id"), it.getValue("algorithm"), it.getValue("public_key")) else it.jsonArray
            HeldKey(ByteString(hex(key[0].jsonPrimitive.content)), ulong(key[1]), ByteString(hex(key[2].jsonPrimitive.content)))
        }

    /** Returns null when the case passes, else the reason it fails. */
    protected fun judge(id: String): String? {
        current = id
        val file = id.substringBefore('#')
        val index = id.substringAfter('#').substringBefore(':').toInt()
        val case = cases(file)[index].jsonObject
        val declared = case["read"]?.takeIf { it is JsonObject }?.jsonObject ?: JsonObject(emptyMap())
        // A secure-acceptance case records the read of the file its observation names, which differs from its input.
        val cut = case["input_cut"]?.jsonObject?.getValue("file")?.jsonPrimitive?.content
        val edit = case["input_edit"] as? JsonObject
        val raw =
            if (edit != null) {
                val base = edit.getValue("file").jsonPrimitive.content
                val moved = when (file) {
                    "PF-stream/stream-parity-misplaced.json" -> movedParity(inputBytes(base, base.substringAfter('/')), case["label"]?.jsonPrimitive?.content == "anchor-rewritten")
                    "P7/stream-pending-signature-budget.json" -> inputBytes(file, base).let { it.copyOfRange(0, 3540) + it.copyOfRange(0, 11) }
                    else -> error("unknown input edit in $file")
                }
                check(moved.size == edit.getValue("length").jsonPrimitive.content.toInt() && sha256(moved) == edit.getValue("sha256").jsonPrimitive.content)
                moved
            } else if (cut != null) {
                inputBytes(cut, cut.substringAfter('/')).copyOf(case.getValue("input_cut").jsonObject.getValue("length").jsonPrimitive.content.toInt())
            } else {
                inputBytes(file, (case["observation_result_file"] ?: case.getValue("input_file")).jsonPrimitive.content)
            }
        var profiles: List<Pair<ULong, ULong>> = emptyList()
        var readers = if (declared["readers"]?.jsonPrimitive?.content == "second_only") 1 else 2
        var trusted = declared["trusted_keys"]?.jsonArray.orEmpty().map { hex(it.jsonPrimitive.content) }
        var held = heldKeys(declared)
        var registry = declared["registry_version"]?.jsonPrimitive?.content?.toInt() ?: 2
        var holdsEncoder = truthy(declared["holds_reference_encoder"])
        var recordedCapacity: List<Any?>? = null
        // A case that records `failed_read_result` records its `read_result` without the failed read.
        val declaredFailure =
            declared["read_failure"]?.jsonObject?.let {
                ReadFailure(it.getValue("offset").jsonPrimitive.content.toLong(), it.getValue("length").jsonPrimitive.content.toLong())
            }
        var failure = if ("failed_read_result" in case) null else declaredFailure
        // The input `marks`: the limits of the read declaration, else those of element 4 of the recorded record (`[2, limits]`).
        var marks: MarkLimits? = (declared["marks"] as? JsonArray)?.let { limits -> MarkLimits.of(limits.map { ulong(it) }) }
        val recorded = case["read_result"]?.jsonPrimitive?.content?.let(::hex)
            ?: case["read_result_file"]?.jsonPrimitive?.content?.let { inputBytes(file, it) }
        if (recorded != null) {
            val cbor = Cbor(recorded)
            val (record, spans) = cbor.array()
            readers = (record[0] as ULong).toInt()
            val inputs = record[5] as List<*>
            if ("trusted_keys" !in declared) trusted = (inputs[0] as List<*>).map { it as ByteArray }
            if ("held_keys" !in declared) held =
                (inputs[1] as List<*>).map {
                    val key = it as List<*>
                    HeldKey(ByteString(key[0] as ByteArray), key[1] as ULong, ByteString(key[2] as ByteArray))
                }
            check(spans.size == 7) { "a read_result record has seven elements" }
            registry = (record[1] as ULong).toInt()
            recordedCapacity = record[3] as List<*>
            val recordedMarks = record[4] as List<*>
            if (recordedMarks[0] == 2uL) marks = MarkLimits.of((recordedMarks[1] as List<*>).map { it as ULong })
            profiles = (record[2] as List<*>).map { (it as List<*>).let { row -> row[0] as ULong to row[1] as ULong } }
            failure = failure ?: recordedFailure(record[6])
            if ("holds_reference_encoder" !in declared) holdsEncoder = recordsStorageVerdict(record[6])
        }
        val capacity = capacity(case, recordedCapacity)
        val inputs =
            ReadInputs(
                readers = readers,
                profiles = profiles,
                registryVersion = registry,
                trustedKeys = trusted,
                heldKeys = held,
                holdsReferenceEncoder = holdsEncoder,
                sealingInput = sealing(declared),
                signalled = "signal" in declared,
                readFailure = failure,
                marks = marks,
            )
        val stopped = case["read_stopped"]?.jsonPrimitive?.content
        if (stopped == null) {
            val failedRecord = case["failed_read_result"]?.jsonPrimitive?.content
            return judgeRecord(raw, capacity, inputs, checkNotNull(recorded), case["nested_results"]?.jsonPrimitive?.content)
                ?: failedRecord?.let { judgeRecord(raw, capacity, inputs.copy(readFailure = declaredFailure), hex(it)) }
        }
        val outcome = declaredResult(raw, capacity, inputs)
        return when (outcome) {
            is ResultOutcome.Stopped -> if (hex(outcome.encoding) == stopped) null else diff("read_stopped", hex(stopped), outcome.encoding)
            is ResultOutcome.Record -> "expected read_stopped $stopped but the read completed"
        }
    }

    /** The profiles that recorded reads declare and this reader does not implement; a recorded read is compared only with a reader of the same claims (P7-10). */
    protected val refusedProfiles = ArrayList<List<Pair<ULong, ULong>>>()

    protected fun profileCases(): List<String> {
        val selected = ArrayList<String>()
        refusedProfiles.clear()
        val entries = File(corpus, "SHA256SUMS").useLines { lines ->
            lines.map { it.substringAfter("  ") }.filter { it.endsWith(".json") }.toList()
        }
        for (file in entries) {
            val text = inputBytes(file, file.substringAfter('/')).decodeToString()
            val document = Json.parseToJsonElement(text) as? JsonObject ?: continue
            val cases = document["cases"] as? JsonArray ?: continue
            for ((index, item) in cases.withIndex()) {
                val case = item as? JsonObject ?: continue
                val recorded = (case["read_result"] as? JsonPrimitive)?.content?.let { hex(it.take(96)) }
                    ?: case["read_result_file"]?.jsonPrimitive?.content?.let { inputBytes(file, it) } ?: continue
                if (recorded.isEmpty() || recorded[0] != 0x87.toByte()) continue
                val dec = Cbor(recorded)
                dec.pos = 1
                dec.value() // readers
                dec.value() // registry_version
                val declared = (dec.value() as List<*>).map { (it as List<*>).let { row -> row[0] as ULong to row[1] as ULong } }
                if (declared.all { (profile, checks) -> checks in 1uL..(profileCheckCounts[profile] ?: 0uL) }) {
                    val structural = file.startsWith("P5/structural-index-") || file == "P7/idx-structural-index.json"
                    if (declared.isNotEmpty() || structural) selected.add("$file#$index:${case["label"]?.jsonPrimitive?.content.orEmpty()}")
                } else {
                    refusedProfiles.add(declared)
                }
            }
        }
        return selected
    }

    protected fun checkBundleWork(row: JsonObject, base: JsonObject, outcome: ResultOutcome) {
        val label = row.getValue("label").jsonPrimitive.content
        if ("stop" in row) {
            val stopped = assertIs<ResultOutcome.Stopped>(outcome, label)
            val stop = row.getValue("stop").jsonArray.map(::ulong)
            assertEquals(stop, Cbor(stopped.encoding).value(), label)
            val expected = row.getValue("child").takeUnless { it is JsonNull }?.let {
                val children = Cbor(hex(base.getValue("nested_results").jsonPrimitive.content)).value() as List<*>
                val child = children[ulong(it).toInt() - 1] as List<*>
                val name = child[0] as List<*>
                val stage = row["diagnostic_stage"]?.jsonArray?.last()?.let(::ulong) ?: stop.last()
                NestedStop(BlobName(name[0] as ULong, ByteString(name[1] as ByteArray)), (child[1] as ULong).toInt(), stage.toInt())
            }
            assertEquals(expected, stopped.child, label)
        } else {
            val children = assertIs<ResultOutcome.Record>(outcome, label).nestedResults
            val labelling = "labelling_units" in row
            val credits = row.getValue(if (labelling) "child_labelling_credits" else "child_cryptographic_credits")
            assertEquals(credits.jsonArray.map(::ulong), children.map {
                val record = Cbor(it.result).value() as List<*>
                (record[3] as List<*>)[if (labelling) 2 else 3] as ULong
            }, label)
        }
    }
}

/** Exercises complete P7 records, including packed cases. */
class ReadConformanceTest : ProfileReadCorpus() {
    @Test
    fun refusesEveryProfileReadItDoesNotImplement() {
        profileCases()
        // The recorded reads declare only implemented profiles, so the refusals are declared here: an
        // unassigned profile code, and a check count above the six checks of profile 7.
        val undeclared = refusedProfiles + listOf(listOf(8uL to 1uL), listOf(7uL to 7uL))
        undeclared.forEach { declared -> assertFailsWith<IllegalArgumentException> { ReadInputs(profiles = declared) } }
    }

    @Test
    fun raisedFrameCapacityAdmitsTwoGiBOfLanguageTextAndReconstructedLexicalPrefix() {
        val length = 1L shl 31
        val repeated = ByteArray(1 shl 18) { 'a'.code.toByte() }
        val language = WireBytes.of(List(8192) { repeated })
        val suffixes = WireBytes.join(listOf(language, WireBytes.of("!".encodeToByteArray())))
        val block = listOf(2, listOf(0, length), listOf(length, 1), suffixes, listOf(2, 2), emptyList<Any>(), listOf(0, 0))
        val payload = CborOut.encodeView(listOf(listOf(block), listOf(Utf8Field(ByteKey(language)))))
        val writer = V2SegmentWriter()
        val iri = encodeTerms(listOf(IriTerm("urn:s".encodeToByteArray())))
        writer.append(1, CborOut.encode(iri.content), iri.payload)
        val content = listOf(1, listOf(listOf(2, 2)), 2, 64)
        val (terms, head) = physicalFrame(writer.head, 1, content, payload, hex("d4ff4b6d4618cb736b5116a042a5749e80ba1de6312f9bbe9f2ef3df7a47c62f"))
        val row = encodeRows(listOf(QuadRow(0, 0, 2)))
        val (quads, _) = physicalFrame(head, 2, row.content, WireBytes.of(row.payload), payloadDigest(row.payload))
        val file = WireBytes.join(listOf(WireBytes.of(writer.toBytes()), terms, quads))
        val capacity = ContentCapacity(storedBytesPerFrame = payload.size.toULong(), decodedBytesPerFrame = payload.size.toULong())
        val result = assertIs<TypedRead.Completed>(readTyped(file, capacity, ReadInputs())).file
        assertEquals(listOf(FoldedFrame, FoldedFrame, FoldedFrame), result.segments.single().frames.map { it.result.fold })
        // Independently computed L1 digest of the quad with a 2^31-byte language and a 2^31-byte lexical prefix followed by '!'.
        assertContentEquals(hex("8c2378b5b88ccfc4d118e5459136db4cc6697461686ac6be41497c0d2997fcff"), result.contentDigest?.bytes)
    }

    @Test
    fun raisedFrameCapacityReadsAWideIriAsPredicateAndLiteralDatatype() {
        val repeated = ByteArray(1 shl 18) { 'a'.code.toByte() }
        val iri = WireBytes.of(listOf("urn:".encodeToByteArray()) + List(8192) { repeated })
        val writer = V2SegmentWriter(profile = 5)
        val subject = encodeTerms(listOf(IriTerm("urn:s".encodeToByteArray())))
        writer.append(1, CborOut.encode(subject.content), subject.payload)
        val data = encodeTerms(listOf(IriTerm(ByteKey(iri))), idBase = 1uL)
        val (predicate, head) = physicalFrame(writer.head, 1, data.content, data.payloadView, hex("8d002c32a5c80cc41448b229a3e65d5933454fd03f77e92d488e716739c0b077"))
        val literal = encodeTerms(listOf(LiteralTerm(InlineText("x".encodeToByteArray()), datatype = 1)), idBase = 2uL)
        val (obj, next) = physicalFrame(head, 1, literal.content, literal.payloadView, payloadDigest(literal.payload))
        val row = encodeRows(listOf(QuadRow(0, 1, 2)))
        val (quads, _) = physicalFrame(next, 2, row.content, WireBytes.of(row.payload), payloadDigest(row.payload))
        val file = WireBytes.join(listOf(WireBytes.of(writer.toBytes()), predicate, obj, quads))
        val capacity = ContentCapacity(storedBytesPerFrame = data.payloadView.size.toULong(), decodedBytesPerFrame = data.payloadView.size.toULong())
        val result = assertIs<TypedRead.Completed>(readTyped(file, capacity, ReadInputs(profiles = listOf(5uL to 11uL)))).file
        assertEquals(List(4) { FoldedFrame }, result.segments.single().frames.map { it.result.fold })
        assertContentEquals(hex("5b6025b70e1d09e51c5b61c6efb8718c6204b1ad8756acde9eae90a9aacebb8e"), result.contentDigest?.bytes)
    }

    @Test
    fun inspectingBoundedBlankSourcesKeepsLaterWideLoweringAvailable() {
        val pool = TermPool()
        val fold = FoldTerms(pool)
        val small = pool.intern(Blank(0, byteArrayOf(1)))
        fold.weight(small)
        fold.lower()
        assertContentEquals(CborOut.encode(listOf(0, byteArrayOf(1))), fold.blankSources.getValue(small))
        val unit = ByteArray(1 shl 18)
        val label = WireBytes.of(List(8192) { unit })
        val wide = pool.intern(Blank(0, ByteKey(label)))
        fold.weight(wide)
        val lowered = fold.lower()
        val source = assertIs<LabellingBlank>(lowered.terms[fold.lowered(wide)]).source
        assertEquals(0, source.view.compareTo(CborOut.encodeView(listOf(0, label))))
    }

    @Test
    fun raisedFrameCapacityResolvesWideBlankLabelsAndRetainsAnUnresolvedPair() {
        val repeated = ByteArray(1 shl 18) { 0xa5.toByte() }
        val label = WireBytes.of(List(8192) { repeated })
        val writer = V2SegmentWriter()
        val iri = encodeTerms(listOf(IriTerm("urn:p".encodeToByteArray())))
        writer.append(1, CborOut.encode(iri.content), iri.payload)
        val blank = encodeTerms(listOf(BlankTerm(ByteKey(label))), idBase = 1uL)
        val (terms, head) = physicalFrame(writer.head, 1, blank.content, blank.payloadView, hex("8d43703ff1f457febbd9810b9ab422f37f65e7e91ff6cde7b2b92169de3b03c7"))
        val row = encodeRows(listOf(QuadRow(1, 0, 1)))
        val (quads, next) = physicalFrame(head, 2, row.content, WireBytes.of(row.payload), payloadDigest(row.payload))
        val origin = ByteString(ByteArray(32) { 17 })
        val state = ByteString(ByteArray(32) { 34 })
        val pair = listOf(2, listOf(origin.bytes, label))
        val payload = CborOut.encodeView(listOf(listOf(pair, listOf(3, state.bytes))))
        val (bindings, _) = physicalFrame(next, 6, listOf(1), payload, hex("1489e34e8e35c03d836796e04d469aaf69047a96fdeec2cac8195c5b51f8730c"))
        val file = WireBytes.join(listOf(WireBytes.of(writer.toBytes()), terms, quads, bindings))
        val capacity = ContentCapacity(storedBytesPerFrame = payload.size.toULong(), decodedBytesPerFrame = payload.size.toULong())
        val result = assertIs<TypedRead.Completed>(readTyped(file, capacity, ReadInputs())).file
        assertEquals(List(4) { FoldedFrame }, result.segments.single().frames.map { it.result.fold })
        assertContentEquals(hex("9b5009036cb9767fdbe8539e6028d272e0be9b37a5d8908ce4373736a6d11d4d"), result.contentDigest?.bytes)

        val ground = GroundBlank(BlankPair(origin, ByteString(label)))
        val binding = ResolvedBinding(GroundRef(0), StateReference(state))
        val records = RecordFold(setOf(binding), emptySet(), listOf(ground), emptyList(), HiddenRecords(emptySet(), emptySet(), emptySet()))
        assertEquals(0, canonicalRecordFrames(records, emptyMap()).single().payloadView.compareTo(payload))
    }

    @Test
    fun raisedFrameCapacityAdmitsInlineOctetsAcrossTheArrayBoundary() {
        val length = 1L shl 31
        val unit = ByteArray(1 shl 18) { 0xab.toByte() }
        val octets = WireBytes.of(List(8192) { unit })
        val block = listOf(6, listOf(listOf(5, octets)))
        val payload = CborOut.encodeView(listOf(listOf(block), emptyList<Any>()))
        val content = listOf(0, listOf(listOf(6, 1)), 2, 64)
        val digest = hex("cd22ec7d6345710a953bf352872c97c09b863117a63788629a4249126d441575")
        val opener = V2SegmentWriter()
        val (frame, _) = physicalFrame(opener.head, 1, content, payload, digest)
        val raw = WireBytes.join(listOf(WireBytes.of(opener.toBytes()), frame))
        val capacity = ContentCapacity(storedBytesPerFrame = payload.size.toULong(), decodedBytesPerFrame = payload.size.toULong())
        val file = assertIs<TypedRead.Completed>(readTyped(raw, capacity, ReadInputs())).file
        val item = file.segments.single().frames.single().result
        assertEquals(length, octets.size)
        assertEquals(frame.size, item.length)
        assertEquals(VerifiedPayload, item.payload)
        assertEquals(FoldedFrame, item.fold)
        assertContentEquals(hex("4ec51546fbb977b6989e04d413408977413992ddcdd33ecfb13f8d4dbe24043f"), file.contentDigest?.bytes)
    }

    @Test
    fun bundleWorkStopsAndRemainingCreditsMatchTheCorpus() {
        for (entry in cases("PF-bundle/work.json")) {
            val row = entry.jsonObject
            val label = row.getValue("label").jsonPrimitive.content
            val file = "PF-bundle/${row.getValue("base").jsonPrimitive.content}.json"
            val base = cases(file).first().jsonObject
            val raw = inputBytes(file, base.getValue("input_file").jsonPrimitive.content)
            val original = capacity(base, null)
            val limits = original.copy(
                labellingUnits = row["labelling_units"]?.let(::ulong) ?: original.labellingUnits,
                cryptographicUnits = row["cryptographic_units"]?.let(::ulong) ?: original.cryptographicUnits,
            )
            val keys = base.getValue("read").jsonObject
            val declaration = ReadDeclaration(
                readers = SECOND_ONLY, registryVersion = 1, profiles = listOf(4uL to 5uL),
                trustedKeys = keys["trusted_keys"]?.jsonArray.orEmpty().map { hex(it.jsonPrimitive.content) },
                heldKeys = heldKeys(keys),
            )
            var observations = 0
            fun run(cancelAt: Int = Int.MAX_VALUE): ResultOutcome {
                observations = 0
                return readResult(raw, limits, declaration, ReadRun(cancelled = { ++observations == cancelAt }))
            }
            val baseline = run()
            val outcome = when (label) {
                // The denied debit is the last observation. Key schedule entry immediately precedes the first scan.
                "cancel-at-entry" -> run(observations - 1)
                "cancel-at-debit" -> run(observations)
                else -> baseline
            }
            checkBundleWork(row, base, outcome)
        }
    }

    @Test
    fun bundleChargesRepeatedTrustedKeysForEveryFile() {
        val file = "PF-bundle/bundle-signed-file-whole.json"
        val base = cases(file).first().jsonObject
        val raw = inputBytes(file, base.getValue("input_file").jsonPrimitive.content)
        val keys = base.getValue("read").jsonObject
        val trusted = keys.getValue("trusted_keys").jsonArray.map { hex(it.jsonPrimitive.content) }
        val inputs = ReadInputs(
            readers = SECOND_ONLY, registryVersion = 1, profiles = listOf(4uL to 5uL),
            trustedKeys = trusted + trusted.first(), heldKeys = heldKeys(keys),
        )
        // The third identifier raises scan and ordering work from 24 to 54 units for each of two files.
        val exact = capacity(base, null).copy(cryptographicUnits = 3524uL)
        assertIs<TypedRead.Completed>(readTyped(raw, exact, inputs))
        val short = exact.copy(cryptographicUnits = 3523uL)
        val refusal = assertIs<TypedRead.Stopped>(readTyped(raw, short, inputs))
        assertEquals(SIGNATURE_VERIFICATION, refusal.child?.stage)
        assertEquals(refusal.child, assertIs<ReadOutcome.Stopped>(readFile(raw, short, inputs)).child)
    }

    @Test
    fun nestedRecipeSpansFourGiBAndPreservesPhysicalOffsets() {
        val capacity = ContentCapacity()
        val inputs = ReadInputs(profiles = listOf(4uL to 5uL))
        val header = CborOut.encode(listOf(1, 2, 2, 1, listOf(1), listOf(1), listOf(1)))
        val setup = admitKeys(capacity, inputs)
        val outer = readOneFile(capacity, inputs, setup) { WireBytes.of(header) }
        // Two header items surround one unregistered, well-delimited item. Repeated units supply the
        // byte string body without allocating a 4 GiB array. Its total including both headers is exactly Smax.
        val total = 1L shl 32
        val overhead = 2 * header.size + 7
        val body = total - overhead
        val prefix = byteArrayOf(0x82.toByte(), 6, 0x5a, (body ushr 24).toByte(), (body ushr 16).toByte(), (body ushr 8).toByte(), body.toByte())
        val unit = ByteArray(1 shl 20)
        val parts = buildList {
            add(header); add(prefix)
            repeat((body / unit.size).toInt()) { add(unit) }
            add(unit.copyOf((body % unit.size).toInt())); add(header)
        }
        val name = BlobName(1uL, ByteString(ByteArray(32)))
        val terms = BundleTerms(0, 5uL)
        terms.sources[name] = BlobDeclaration(
            BlobLocation(0, 1), name, total.toULong(), null, BlobState.COMPLETE, rebuilt = VerifiedRebuild(parts),
        )
        terms.children[name] = 1
        val completed = assertIs<TypedRead.Completed>(readBundle(BundleNode(outer.read, outer.usage, terms), capacity, inputs, setup))
        val nested = completed.nestedResults.single()
        val file = (Cbor(nested.result).array().first[6] as List<*>)
        val segments = file[1] as List<*>
        assertEquals(2, segments.size)
        assertEquals((total - header.size).toULong(), (segments.last() as List<*>)[1])
    }

    @Test
    fun keyAdmissionAndCancellationPrecedeFileAcquisition() {
        val capacity = ContentCapacity(cryptographicUnits = 0uL)
        val keyInputs = ReadInputs(trustedKeys = listOf(ByteArray(32)))
        val refusal = assertFailsWith<BudgetExhausted> {
            readOneFile(capacity, keyInputs) { error("file opened before key admission") }
        }
        assertEquals(BudgetRefusal(CRYPTOGRAPHIC, KEY_INPUT_VALIDATION), refusal.refusal)

        // Two stage boundaries surround the ordering debit of every applicable empty list.
        for ((registry, beforeOpen) in listOf(1 to 4, 2 to 6)) {
            var observations = 0
            val empty = ReadInputs(registryVersion = registry, cancelled = { observations++; false })
            readOneFile(capacity, empty) {
                assertEquals(beforeOpen, observations)
                WireBytes.of(byteArrayOf())
            }
        }
        for (sealingList in 4..5) {
            var observations = 0
            val empty = ReadInputs(cancelled = { ++observations == sealingList })
            assertFailsWith<ReadCancelled> {
                readOneFile(capacity, empty) { error("file opened before the empty sealing lists were admitted") }
            }
        }

        var cancelled = false
        val keys = object : AbstractList<ByteArray>() {
            override val size = 1
            override fun get(index: Int): ByteArray {
                cancelled = true
                return ByteArray(32)
            }
        }
        val run = ReadRun(cancelled = { cancelled })
        val result = readResult(byteArrayOf(), capacity, ReadDeclaration(trustedKeys = keys), run)
        assertContentEquals(byteArrayOf(0x81.toByte(), 2), assertIs<ResultOutcome.Stopped>(result).encoding)
    }

    @Test
    fun wholeReadSpendsCreditsInSegmentAndFileOrder() {
        val file = "P7/read__budget__signature.json"
        val declaration = ReadDeclaration(heldKeys = heldKeys(cases(file).first().jsonObject.getValue("read").jsonObject))
        val signed = inputBytes(file, "read__budget__signature.bin")
        val canonical = inputBytes(file, "canonical__check__signature-added.bin")
        val oneQuad = inputBytes(file, "read__budget__one-quad.bin")
        // Key admission uses 566 cryptographic units. The two own folds and file fold use
        // 64 + 79 labelling units for oneQuad/signed, or 397 + 424 for canonical/signed.
        fun stopped(bytes: ByteArray, labelling: ULong): String {
            val capacity = ContentCapacity(labellingUnits = labelling, cryptographicUnits = 566uL)
            return hex(assertIs<ResultOutcome.Stopped>(readResult(bytes, capacity, declaration)).encoding)
        }
        val own = BudgetRefusal(LABELLING, OWN_FOLD_LABELLING)
        val fold = BudgetRefusal(LABELLING, FOLD_LABELLING)
        val signature = BudgetRefusal(CRYPTOGRAPHIC, SIGNATURE_VERIFICATION)
        val check = BudgetRefusal(LABELLING, CANONICAL_CHECK)
        assertEquals(
            listOf(own, own, fold, signature, check, signature).map { hex(it.encode()) },
            listOf(
                stopped(oneQuad + signed, 0uL),
                stopped(oneQuad + signed, 55uL),
                stopped(oneQuad + signed, 64uL),
                stopped(oneQuad + signed, 143uL),
                stopped(canonical + signed, 821uL),
                stopped(signed + canonical, 821uL),
            ),
        )
    }

    @Test
    fun exhaustedCreditStopsAnHonouredMarkBeforeItsWalkCanRefuse() {
        val raw = inputBytes("P7/marks-hostile-forged-earlier.json", "marks-hostile-forged-earlier.present.bin")
        val marks = MarkLimits.of(List(8) { ULong.MAX_VALUE }).copy(labellingUnits = 0uL)
        val result = readFile(raw, ContentCapacity(labellingUnits = 0uL), ReadInputs(marks = marks))
        val stopped = assertIs<ReadOutcome.Stopped>(result)
        assertContentEquals(BudgetRefusal(LABELLING, OWN_FOLD_LABELLING).encode(), stopped.encoding)
    }

    @Test
    fun unknownSignatureUsesTheReaderAndSegmentRegistries() {
        val raw = inputBytes("P2/registry__signature__unknown.json", "registry__signature__unknown.bin")
        fun frames(version: Int): List<FrameRecord> {
            val result = readTyped(raw, ContentCapacity(), ReadInputs(registryVersion = version))
            return (result as TypedRead.Completed).file.segments.single().frames
        }

        val older = frames(1).flatMap { it.result.signatures }.single()
        assertEquals(SignatureReason.UNKNOWN_SIGNATURE_ALGORITHM, older.outcome.reason)
        val current = frames(2)
        assertEquals(emptyList(), current.flatMap { it.result.signatures })
        val malformed = current.flatMap { it.findings }.single { it.code == 7 }
        assertEquals(7, malformed.reason)

        val mixed = "P6/sig-list-reader-registry.json"
        for (index in cases(mixed).indices) {
            val id = "$mixed#$index"
            assertEquals(null, judge(id), id)
        }
    }

    @Test
    fun forwardCryptoUsesEachObservedSignatureSubjectAndRecoveredOpening() {
        for (file in listOf("P7/stream-pending-signature-budget.json", "P7/stream-recovered-segment-budget.json")) {
            for (index in cases(file).indices) assertEquals(null, judge("$file#$index"), "$file#$index")
        }
    }

    @Test
    fun laterRecoveredOpeningUsesTheOriginalDecodedAllowance() {
        val file = "P7/read__budget__sealed-example.json"
        val keys = cases(file).first().jsonObject.getValue("read").jsonObject
        val start = inputBytes("P1/resync-item-limit-accepted.json", "resync-item-limit-accepted.unlimited-forward.bin")
        val examples = start + inputBytes(file, "read__budget__sealed-example.bin")
        val declaration = ReadDeclaration(trustedKeys = keys.getValue("trusted_keys").jsonArray.map { hex(it.jsonPrimitive.content) }, heldKeys = heldKeys(keys))
        val run = ReadRun(sealingInput = sealing(keys))
        fun at(decoded: ULong, credit: ULong) = readResult(examples.copyOf(2083), ContentCapacity(access = Access.FORWARD, decodedBytesPerRead = decoded, cryptographicUnits = credit), declaration, run)
        // The preceding payloads, candidate, keys payload and ciphertext require 5559 bytes before opening.
        assertIs<ResultOutcome.Record>(at(5558uL, 644uL))
        assertEquals("83010101", hex(assertIs<ResultOutcome.Stopped>(at(5559uL, 681uL)).encoding))
        assertEquals("83010102", hex(assertIs<ResultOutcome.Stopped>(at(5559uL, 703uL)).encoding))
        assertIs<ResultOutcome.Record>(at(5559uL, 704uL))
    }

    @Test
    fun forwardCountsAnOpenedInnerBeforeTheNextOuterFrame() {
        val file = "P7/read__budget__sealed-example.json"
        val keys = cases(file).first().jsonObject.getValue("read").jsonObject
        val input = inputBytes(file, "read__budget__sealed-example.bin").copyOf(1614)
        val supplied = ReadInputs(heldKeys = heldKeys(keys), sealingInput = sealing(keys))
        checkForwardDecoded(input, inputBytes("P7/read__budget__signature.json", "read__budget__signature.bin"), supplied)
    }

    @Test
    fun forwardRecoveryMatchesTheRecordedKeptPrefixBounds() {
        val file = "P7/resync-stream-prefix-bound.json"
        for (index in cases(file).indices) {
            val id = "$file#$index"
            assertEquals(null, judge(id), id)
        }
    }

    /** P1 6.3a: the nesting limit on the wire and in decoded payloads, with the typed failures that come before it. */
    @Test
    fun theNestingVectorsMatchTheirRecordedReads() {
        val shallow =
            listOf(
                "typed", "index-typed", "rows-typed", "suppression-typed", "terms-typed", "unregistered-typed", "v2-content-order-typed",
                "v2-frame-type-typed", "v2-graph-tag-typed", "v2-later-frame-type-typed", "v2-term-kind-typed", "v3-graph-tag-typed",
            ).map { "P1/nesting-precedence-shallow-$it-failure.json" }
        val files =
            shallow + "P1/nesting-precedence-shallow-unsupported-version-depth-refusal.json" +
                listOf("nesting-wire", "nesting-payload", "delimited-deep", "torn-deep", "torn-nested", "undelimitable-deep", "undelimitable-nested")
                    .map { "P1/$it.json" }
        for (file in files) {
            for (index in cases(file).indices) assertEquals(null, judge("$file#$index"), "$file#$index")
        }
    }

    @Test
    fun matchesEveryRecordedProfileRead() {
        val part = System.getenv("READ_CONFORMANCE_PART").orEmpty()
        val override = System.getenv("READ_CONFORMANCE_MANIFEST").orEmpty()
        val manifest = (if (override.isEmpty()) profileCases() else File(override).readLines())
            .filter { it.isNotBlank() && (part.isEmpty() || it.startsWith("$part/")) }
        check(manifest.isNotEmpty()) { "no conformance cases selected" }
        val failures = ArrayList<String>()
        for (id in manifest) {
            try {
                judge(id)?.let { failures.add("$id: $it") }
            } catch (error: Exception) {
                failures.add("$id: ${error.javaClass.simpleName}: ${error.message}")
            }
        }
        val summary = "matched ${manifest.size - failures.size} of ${manifest.size} profile reads"
        println(summary)
        assertEquals(emptyList<String>(), failures, "$summary\n" + failures.joinToString("\n"))
    }
}

private fun declaredResult(raw: ByteArray, capacity: ContentCapacity, inputs: ReadInputs): ResultOutcome {
    val declaration =
        ReadDeclaration(
            readers = inputs.readers,
            profiles = inputs.profiles,
            registryVersion = inputs.registryVersion,
            trustedKeys = inputs.trustedKeys,
            heldKeys = inputs.heldKeys,
            marks = inputs.marks,
        )
    val run = ReadRun(inputs.holdsReferenceEncoder, inputs.sealingInput, inputs.signalled, inputs.readFailure)
    return readResult(raw, capacity, declaration, run)
}

/** The two recorded edits of PF-stream/stream-parity-misplaced.json move item 4213 after item 4215. */
private fun movedParity(input: ByteArray, rewrite: Boolean): ByteArray {
    var start = 0
    repeat(4213) { start = itemEnd(input, start) }
    val end = itemEnd(input, start)
    val predecessorAt = itemEnd(input, end)
    val after = itemEnd(input, predecessorAt)
    val moved = if (rewrite) {
        val anchor = decodeFrame(input, predecessorAt).identifier.bytes
        val parity = decodeFrame(input, start)
        val c = readParityContent(Decoder(parity.content.bytes, 0))
        encodePlainFrame(anchor, PARITY, listOf(c.geometry, c.first, c.end, anchor, c.tableDigest), parity.storedPayload.bytes)
    } else input.copyOfRange(start, end)
    return input.copyOfRange(0, start) + input.copyOfRange(end, after) + moved + input.copyOfRange(after, input.size)
}

private fun checkForwardDecoded(input: ByteArray, signed: ByteArray, supplied: ReadInputs) {
    checkDecidedInner(input, supplied)
    checkLatchedInner(input + signed, supplied)
    checkRecoveredInner(input, supplied)
}

private fun checkDecidedInner(input: ByteArray, supplied: ReadInputs) {
    fun at(decoded: ULong, credit: ULong) = readTyped(input + input, ContentCapacity(access = Access.FORWARD, decodedBytesPerRead = decoded, cryptographicUnits = credit), supplied)
    fun folds(decoded: ULong, credit: ULong) = assertIs<TypedRead.Completed>(at(decoded, credit)).file.segments.map { it.frames.last().result.fold == FoldedFrame }
    assertEquals(listOf(true, false), folds(2802uL, 704uL))
    assertEquals(listOf(true, false), folds(2845uL, 704uL))
    assertEquals("83010101", java.util.HexFormat.of().formatHex(assertIs<TypedRead.Stopped>(at(2846uL, 704uL)).encoding))
    assertEquals(listOf(true, false), folds(2846uL, 764uL))
    assertEquals(listOf(true, true), folds(2890uL, 764uL))
}

private fun checkLatchedInner(raw: ByteArray, supplied: ReadInputs) {
    // The inner latches the total, then the final signature list exceeds the per-frame stored limit.
    val cap = ContentCapacity(access = Access.FORWARD, storedBytesPerFrame = 1400uL, decodedBytesPerRead = 1401uL, cryptographicUnits = 704uL)
    val record = assertIs<TypedRead.Completed>(readTyped(raw, cap, supplied)).file
    val refusal = record.segments.last().frames.last().findings.single { it.code == FINDING_CODES.getValue("exceeds_capacity") }
    assertEquals(REASON_CODES.getValue("total_decoded"), refusal.reason)
}

private fun checkRecoveredInner(segment: ByteArray, supplied: ReadInputs) {
    val absent = listOf(1)
    val opener = listOf(5, 2, RESYNC_PATTERN.drop(4).toByteArray(), 2, 1, absent, absent, segment.size + 3, absent, emptyList<Int>())
    val fields = CborOut.encode(opener)
    val hash = blake3Derive("gts2 header") { it.update(fields, 0, fields.size) }
    val recovery = CborOut.encode(opener + listOf(hash))
    val raw = segment + CborOut.encode(recovery + segment)
    fun at(data: ByteArray, decoded: ULong, credit: ULong) = readTyped(data, ContentCapacity(access = Access.FORWARD, storedBytesPerFrame = 4096uL, decodedBytesPerRead = decoded, cryptographicUnits = credit), supplied)
    // The first segment spends 1401 ciphertext and keys bytes, then 44 inner bytes. Scanning costs 4096.
    assertEquals(1, assertIs<TypedRead.Completed>(at(raw, 5540uL, 704uL)).file.segments.size)
    assertEquals(3, assertIs<TypedRead.Completed>(at(raw, 5541uL, 704uL)).file.segments.size)
    val wrongId = recovery.copyOf().also { it[it.lastIndex] = (it.last().toInt() xor 1).toByte() }
    val torn = segment + byteArrayOf(0x59, 0x20, 0x00) + wrongId
    val last = assertIs<TypedRead.Completed>(at(torn, 5540uL, 704uL)).file.segments.single()
    assertEquals(5541uL, last.findings.single { it.code == 20 && it.reason == 86 }.count)
    // The oversized successor removes the recovered segment after its prefix was visible.
    val displaced = raw + CborOut.encode(ByteArray(8200))
    assertIs<TypedRead.Completed>(at(displaced, 6941uL, 704uL))
    assertEquals("83010101", java.util.HexFormat.of().formatHex(assertIs<TypedRead.Stopped>(at(displaced, 6942uL, 704uL)).encoding))
    assertIs<TypedRead.Completed>(at(displaced, 6942uL, 764uL))
}
