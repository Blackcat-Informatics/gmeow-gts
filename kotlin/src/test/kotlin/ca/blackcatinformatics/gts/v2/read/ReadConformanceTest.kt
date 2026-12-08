// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
import com.github.luben.zstd.ZstdInputStream
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/**
 * Reads every corpus case of the manifest `read-conformance-cases.txt`, at the registry version of the recorded
 * `read_result` (2 when a case records none). A case whose record declares no profile is compared whole
 * with the record [readResult] encodes; the other cases compare the encoded `file_result` (element 6 of the record) or
 * the encoded `read_stopped` with the result of [readFile]. A case reads with the failed read its `read.read_failure`
 * declares (`offset` and `length`); a case that declares none takes it from the finding `read_failed` of its recorded
 * `read_result`, which states the range of the failed read of its input (P1 6.4, P7 1.2). Each manifest line is `<Part>/<entry>.json#<case index>:<label>`.
 * The system property `readConformancePart` (for example `P3`) restricts the run to one part, and
 * `readConformanceManifest` names another manifest file, and `readConformanceDump` names a directory that receives the
 * recorded and the produced bytes of each failing case.
 */
class ReadConformanceTest {
    private val corpus = File("../vectors/v2")
    private val documents = HashMap<String, JsonArray>()
    private var current = ""

    private fun cases(file: String): JsonArray =
        documents.getOrPut(file) {
            Json.parseToJsonElement(File(corpus, file).readText()).jsonObject.getValue("cases").jsonArray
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
     * `readConformanceAbsent`. Both are checked against the SHA-256 their table lists.
     */
    private fun inputBytes(file: String, name: String): ByteArray {
        // An `input_file` is relative to the folder of the part (`P7`), also for a case file in a subfolder of it.
        val resolved = File(corpus, "${file.substringBefore('/')}/$name").toPath().normalize()
        val stored = resolved.toFile()
        if (stored.exists()) return stored.readBytes()
        val key = corpus.toPath().normalize().relativize(resolved).toString()
        val packed = File("$resolved.zst")
        val bytes =
            if (packed.exists()) {
                packed.inputStream().buffered().use { source ->
                    com.github.luben.zstd.ZstdInputStream(source).use { it.setLongMax(27).readBytes() }
                }
            } else {
                val root = System.getProperty("readConformanceAbsent").orEmpty()
                check(root.isNotEmpty()) { "the input $key is not in the repository (vectors/v2/ABSENT.md); pass -DreadConformanceAbsent=<root of the extracted archive>" }
                File(root, "vectors/v2/$key").readBytes()
            }
        check(sha256(bytes) == listedDigests[key]) { "the input $key does not match the SHA-256 that PACKED.md or ABSENT.md lists" }
        return bytes
    }

    private fun hex(text: String): ByteArray = ByteArray(text.length / 2) { text.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

    private fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

    private fun ulong(element: JsonElement): ULong = element.jsonPrimitive.content.toULong()

    private fun capacity(case: JsonObject, recorded: List<Any?>?): ContentCapacity {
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

    private fun sealing(declared: JsonObject): SealingInput? {
        val input = declared["sealing_input"] as? JsonObject ?: return null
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
    private class Cbor(private val data: ByteArray) {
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
        fun field(option: Any?) = ((option as List<*>)[1] as ULong).toInt()
        return ReadFailure(field(failed[4]), field(failed[5]))
    }

    private fun diff(label: String, want: ByteArray, got: ByteArray): String {
        System.getProperty("readConformanceDump").orEmpty().takeIf { it.isNotEmpty() }?.let {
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
    private fun judgeRecord(raw: ByteArray, capacity: ContentCapacity, inputs: ReadInputs, recorded: String): String? {
        val declaration =
            ReadDeclaration(
                readers = inputs.readers,
                registryVersion = inputs.registryVersion,
                trustedKeys = inputs.trustedKeys,
                heldKeys = inputs.heldKeys,
                marks = inputs.marks,
            )
        val run = ReadRun(inputs.holdsReferenceEncoder, inputs.sealingInput, inputs.signalled, inputs.readFailure)
        return when (val outcome = readResult(raw, capacity, declaration, run)) {
            is ResultOutcome.Stopped -> "expected a read_result but the read stopped: ${hex(outcome.encoding)}"
            is ResultOutcome.Record -> {
                val want = hex(recorded)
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

    /** Returns null when the case passes, else the reason it fails. */
    private fun judge(id: String): String? {
        current = id
        val file = id.substringBefore('#')
        val index = id.substringAfter('#').substringBefore(':').toInt()
        val case = cases(file)[index].jsonObject
        val declared = case["read"]?.takeIf { it is JsonObject }?.jsonObject ?: JsonObject(emptyMap())
        // A secure-acceptance case records the read of the file its observation names, which differs from its input.
        val cut = case["input_cut"]?.jsonObject?.getValue("file")?.jsonPrimitive?.content
        val raw =
            if (cut != null) {
                inputBytes(cut, cut.substringAfter('/')).copyOf(case.getValue("input_cut").jsonObject.getValue("length").jsonPrimitive.content.toInt())
            } else {
                inputBytes(file, (case["observation_result_file"] ?: case.getValue("input_file")).jsonPrimitive.content)
            }
        var readers = 2
        var trusted = declared["trusted_keys"]?.jsonArray.orEmpty().map { hex(it.jsonPrimitive.content) }
        var held =
            declared["held_keys"]?.jsonArray.orEmpty().filterNot { it is JsonPrimitive }.map {
                val key = if (it is JsonObject) listOf(it.getValue("key_id"), it.getValue("algorithm"), it.getValue("public_key")) else it.jsonArray
                HeldKey(ByteString(hex(key[0].jsonPrimitive.content)), ulong(key[1]), ByteString(hex(key[2].jsonPrimitive.content)))
            }
        var expected: ByteArray? = null
        var registry = 2
        var wholeRecord = false
        var holdsEncoder = truthy(declared["holds_reference_encoder"])
        var recordedCapacity: List<Any?>? = null
        // A case that records `failed_read_result` records its `read_result` without the failed read.
        val declaredFailure =
            declared["read_failure"]?.jsonObject?.let {
                ReadFailure(it.getValue("offset").jsonPrimitive.content.toInt(), it.getValue("length").jsonPrimitive.content.toInt())
            }
        var failure = if ("failed_read_result" in case) null else declaredFailure
        // The input `marks`: the limits of the read declaration, else those of element 4 of the recorded record (`[2, limits]`).
        var marks: MarkLimits? = (declared["marks"] as? JsonArray)?.let { limits -> MarkLimits.of(limits.map { ulong(it) }) }
        val recorded = case["read_result"]?.jsonPrimitive?.content
        if (recorded != null) {
            val cbor = Cbor(hex(recorded))
            val (record, spans) = cbor.array()
            readers = (record[0] as ULong).toInt()
            val inputs = record[5] as List<*>
            trusted = (inputs[0] as List<*>).map { it as ByteArray }
            held =
                (inputs[1] as List<*>).map {
                    val key = it as List<*>
                    HeldKey(ByteString(key[0] as ByteArray), key[1] as ULong, ByteString(key[2] as ByteArray))
                }
            check(spans.size == 7) { "a read_result record has seven elements" }
            registry = (record[1] as ULong).toInt()
            recordedCapacity = record[3] as List<*>
            val recordedMarks = record[4] as List<*>
            if (recordedMarks[0] == 2uL) marks = MarkLimits.of((recordedMarks[1] as List<*>).map { it as ULong })
            // A record that declares no profile is rebuilt whole by readResult.
            wholeRecord = (record[2] as List<*>).isEmpty() && declared["sealing_input"].let { it == null || it is JsonObject }
            expected = CborOut.encode(record[6])
            failure = failure ?: recordedFailure(record[6])
            holdsEncoder = holdsEncoder || recordsStorageVerdict(record[6])
        }
        val capacity = capacity(case, recordedCapacity)
        val inputs =
            ReadInputs(
                readers = readers,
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
        if (stopped == null && wholeRecord) {
            val failedRecord = case["failed_read_result"]?.jsonPrimitive?.content
            return judgeRecord(raw, capacity, inputs, checkNotNull(recorded))
                ?: failedRecord?.let { judgeRecord(raw, capacity, inputs.copy(readFailure = declaredFailure), it) }
        }
        val outcome = readFile(raw, capacity, inputs)
        return when {
            stopped != null ->
                when (outcome) {
                    is ReadOutcome.Stopped -> if (hex(outcome.encoding) == stopped) null else diff("read_stopped", hex(stopped), outcome.encoding)
                    is ReadOutcome.Read -> "expected read_stopped $stopped but the read completed"
                }
            else ->
                when (outcome) {
                    is ReadOutcome.Stopped -> "expected a file_result but the read stopped: ${hex(outcome.encoding)}"
                    is ReadOutcome.Read -> {
                        val want = checkNotNull(expected)
                        if (want.contentEquals(outcome.fileEncoding)) null else diff("file_result", want, outcome.fileEncoding)
                    }
                }
        }
    }

    @Test
    fun readsEveryManifestCaseToItsRecordedResult() {
        val part = System.getProperty("readConformancePart").orEmpty().ifEmpty { System.getenv("READ_CONFORMANCE_PART").orEmpty() }
        val override = System.getProperty("readConformanceManifest").orEmpty()
        val lines =
            if (override.isNotEmpty()) {
                File(override).readLines()
            } else {
                checkNotNull(javaClass.getResourceAsStream("/read-conformance-cases.txt")) { "the manifest is missing" }
                    .bufferedReader()
                    .readLines()
            }
        val manifest =
            lines
                .filter { it.isNotBlank() && (part.isEmpty() || it.startsWith("$part/")) }
        val failures = ArrayList<String>()
        for (id in manifest) {
            val reason =
                try {
                    judge(id)
                } catch (error: Throwable) {
                    "${error.javaClass.simpleName}: ${error.message?.take(200)} at ${error.stackTrace.firstOrNull { it.className.startsWith("ca.blackcat") }}"
                }
            if (reason != null) failures.add("$id: $reason")
        }
        val summary = "passed ${manifest.size - failures.size} of ${manifest.size}" + if (part.isEmpty()) "" else " (part $part)"
        println(summary)
        File("build").mkdirs()
        File("build/read-conformance.txt").writeText((listOf(summary) + failures).joinToString("\n") + "\n")
        assertEquals(emptyList<String>(), failures, "$summary; failing cases:\n" + failures.joinToString("\n"))
    }
}
