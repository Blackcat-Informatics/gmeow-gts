// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.tools

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.v2.read.Access
import ca.blackcatinformatics.gts.v2.read.ContentCapacity
import ca.blackcatinformatics.gts.v2.read.ReadDeclaration
import ca.blackcatinformatics.gts.v2.read.ReadRun
import ca.blackcatinformatics.gts.v2.read.RecipientKey
import ca.blackcatinformatics.gts.v2.read.ResultOutcome
import ca.blackcatinformatics.gts.v2.read.SealingInput
import ca.blackcatinformatics.gts.v2.read.SegmentKey
import ca.blackcatinformatics.gts.v2.read.firstGenerationResult
import ca.blackcatinformatics.gts.v2.read.readResult
import java.io.File
import java.io.IOException
import java.util.HexFormat
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/*
 * Runs the shared v2 read vectors of a work list through the reader.
 *
 * usage: gradle observeReads --args="WORK_TSV OBSERVATIONS_JSONL"
 *
 * The work list is the one scripts/v2_read_work.py writes. Each line is read by readResult under its
 * declaration, with the `sealing_input` of the declaration when it has one, in the form of the vectors'
 * `read.sealing_input`; a refused input is the row's error. A row whose sixth field is "profile" also carries "result": each failed profile check of the
 * read, with the sum of the counts of its profile_violation findings, in ascending check order. The
 * observations are JSON lines in the format scripts/count_ts_reads.py compares.
 */

/** The code of the finding profile_violation (P2 section 6.1). */
private const val PROFILE_VIOLATION = 46uL

/** The subject kind of a profile (P2 section 6.1). */
private const val PROFILE_SUBJECT = 4uL

/** The option item that marks a present option, [2, value]. */
private const val PRESENT = 2uL

/** A CBOR map, kept as its key and value pairs. */
private class CborMap(val pairs: List<Pair<Any?, Any?>>)

/** A CBOR tag and the item it tags. */
private class CborTag(val value: Any?)

/** A negative CBOR integer. */
private object Negative

/** A byte string, a text string or an unsupported simple value that the profile report does not read. */
private object Other

/** Decodes one deterministic CBOR item. Unsigned integers are ULong, arrays are List, and other kinds are the types above. */
private class Decoder(private val data: ByteArray) {
    private var pos = 0

    fun decodeAll(): Any? {
        val value = item()
        check(pos == data.size) { "CBOR: trailing bytes after the read result" }
        return value
    }

    private fun byte(): Int {
        check(pos < data.size) { "CBOR: truncated item" }
        return data[pos++].toInt() and 0xff
    }

    private fun argument(info: Int): ULong {
        if (info < 24) return info.toULong()
        val size =
            when (info) {
                24 -> 1
                25 -> 2
                26 -> 4
                27 -> 8
                else -> error("CBOR: unsupported additional information $info")
            }
        var value = 0uL
        repeat(size) { value = (value shl 8) or byte().toULong() }
        return value
    }

    private fun length(info: Int): Int {
        val value = argument(info)
        check(value <= Int.MAX_VALUE.toULong()) { "CBOR: length exceeds the array range" }
        return value.toInt()
    }

    private fun item(): Any? {
        val initial = byte()
        val major = initial shr 5
        val info = initial and 31
        return when (major) {
            0 -> argument(info)
            1 -> {
                argument(info)
                Negative
            }
            2, 3 -> {
                val size = length(info)
                check(size <= data.size - pos) { "CBOR: truncated string" }
                pos += size
                Other
            }
            4 -> List(length(info)) { item() }
            5 -> CborMap(List(length(info)) { item() to item() })
            6 -> CborTag(item())
            else ->
                when (info) {
                    20 -> false
                    21 -> true
                    22 -> null
                    else -> error("CBOR: unsupported simple value or float $info")
                }
        }
    }
}

/** The option value of a present option [2, value], or null for an absent option [1] or any other item. */
private fun present(option: Any?): Any? = (option as? List<*>)?.takeIf { it.size == 2 && it[0] == PRESENT }?.get(1)

/**
 * The check and count of a profile_violation finding, or null for any other array. A finding is
 * [46, option, option, subject, option, option, option(count)], and a profile subject is [4, profile, option(check)].
 */
private fun violation(node: List<*>): Pair<ULong, ULong>? {
    if (node.size != 7 || node[0] != PROFILE_VIOLATION) return null
    val subject = present(node[2]) as? List<*> ?: return null
    if (subject.size != 3 || subject[0] != PROFILE_SUBJECT) return null
    val check = present(subject[2]) as? ULong ?: error("profile_violation without a check")
    val count =
        when (val value = present(node[6])) {
            is ULong -> value
            is Negative -> error("profile_violation with a negative count")
            else -> 0uL
        }
    return check to count
}

/** Adds the count of every profile_violation finding under `value` to its check. */
private fun collect(value: Any?, failed: MutableMap<ULong, ULong>) {
    when (value) {
        is List<*> -> {
            violation(value)?.let { (check, count) -> failed[check] = (failed[check] ?: 0uL) + count }
            value.forEach { collect(it, failed) }
        }
        is CborMap -> value.pairs.forEach { (key, item) ->
            collect(key, failed)
            collect(item, failed)
        }
        is CborTag -> collect(value.value, failed)
    }
}

/** The profile report of an encoded read result, with each failed check and its summed count in ascending order. */
private fun profileReport(encoding: ByteArray): JsonObject {
    val failed = sortedMapOf<ULong, ULong>()
    collect(Decoder(encoding).decodeAll(), failed)
    val entries = failed.map { (check, count) -> JsonArray(listOf(JsonPrimitive(check.toLong()), JsonPrimitive(count.toLong()))) }
    return JsonObject(mapOf("profile" to JsonArray(entries), "core" to JsonArray(emptyList())))
}

/** The capacity of a work-list declaration (the `capacity` object and the three top-level limits). */
private fun capacityOf(declaration: JsonObject): ContentCapacity {
    val limits = declaration.getValue("capacity").jsonObject
    fun count(source: JsonObject, name: String): ULong = source.getValue(name).jsonPrimitive.content.toULong()
    return ContentCapacity(
        storedBytesPerFrame = count(limits, "stored_bytes_per_frame"),
        decodedBytesPerFrame = count(limits, "decoded_bytes_per_frame"),
        decodedBytesPerRead = count(limits, "decoded_bytes_per_read"),
        itemsPerRead = count(limits, "items_per_read"),
        rebuiltBytesPerRead = count(declaration, "rebuilt_bytes_per_read"),
        formedBytesPerRead = count(declaration, "formed_bytes_per_read"),
        labelledLines = count(limits, "labelled_lines"),
        labelledBytesPerRead = count(limits, "labelled_bytes_per_read"),
        labellingUnits = count(limits, "labelling_units"),
        cryptographicUnits = count(declaration, "cryptographic_units"),
        access = if (limits.getValue("access").jsonPrimitive.content == "forward") Access.FORWARD else Access.WHOLE,
    )
}

/** The `sealing_input` of a work-list declaration, or null when it has none. */
private fun sealingOf(declaration: JsonObject): SealingInput? {
    val input = declaration["sealing_input"] as? JsonObject ?: return null
    fun text(entry: JsonObject, name: String): String = entry.getValue(name).jsonPrimitive.content
    fun bytes(value: String): ByteString = ByteString(HexFormat.of().parseHex(value))
    return SealingInput(
        segmentKeys =
            input.getValue("segment_keys").jsonArray.map { element ->
                if (element is JsonObject) {
                    SegmentKey(bytes(text(element, "key_id")), bytes(text(element, "segment_key")))
                } else {
                    val pair = element.jsonArray
                    SegmentKey(bytes(pair[0].jsonPrimitive.content), bytes(pair[1].jsonPrimitive.content))
                }
            },
        recipientKeys =
            input.getValue("recipient_keys").jsonArray.map { element ->
                val entry = element.jsonObject
                RecipientKey(text(entry, "suite").toULong(), bytes(text(entry, "recipient_key_id")), bytes(text(entry, "seed")))
            },
    )
}

/** The read declaration of a work-list row: readers, registry version and profiles. */
private fun declarationOf(declaration: JsonObject): ReadDeclaration =
    ReadDeclaration(
        readers = declaration.getValue("readers").jsonPrimitive.content.toInt(),
        registryVersion = declaration.getValue("registry_version").jsonPrimitive.content.toInt(),
        profiles =
            declaration["profiles"]?.jsonArray.orEmpty().map { row ->
                val pair = row.jsonArray
                pair[0].jsonPrimitive.content.toULong() to pair[1].jsonPrimitive.content.toULong()
            },
    )

private fun hex(bytes: ByteArray): String = HexFormat.of().formatHex(bytes)

/** Reads one work-list row and returns its observation. A structured failure of the read is an observation. */
private fun observation(fields: List<String>): JsonObject {
    val id = fields[0]
    val flag = fields[5]
    val row = linkedMapOf<String, JsonElement>(
        "id" to JsonPrimitive(id),
        "suite_sha256" to JsonPrimitive(fields[1]),
        "input_sha256" to JsonPrimitive(fields[2]),
    )
    val data =
        try {
            File(fields[3]).readBytes()
        } catch (failure: IOException) {
            row["error"] = JsonPrimitive("io: ${failure.message}")
            return JsonObject(row)
        }
    // The profile report and the first-generation result are computed inside the try: a failure in either is this
    // row's error, and the run continues.
    val (outcome, profile, firstGeneration) =
        try {
            val parsed = Json.parseToJsonElement(fields[4]).jsonObject
            val read =
                readResult(
                    data,
                    capacityOf(parsed),
                    declarationOf(parsed),
                    ReadRun(
                        holdsReferenceEncoder = parsed.getValue("holds_reference_encoder").jsonPrimitive.boolean,
                        sealingInput = sealingOf(parsed),
                    ),
                )
            val report = if (flag == "profile" && read is ResultOutcome.Record) profileReport(read.encoding) else null
            val first =
                if (read is ResultOutcome.Record && isFirstGeneration(read.encoding)) {
                    hex(firstGenerationResult(data))
                } else {
                    null
                }
            Triple(read, report, first)
        } catch (failure: RuntimeException) {
            System.err.println("$id: ${failure.javaClass.simpleName}: ${failure.message}")
            row["error"] = JsonPrimitive(failure.javaClass.simpleName)
            return JsonObject(row)
        }
    when (outcome) {
        is ResultOutcome.Stopped -> row["error"] = JsonPrimitive("read-stopped")
        is ResultOutcome.Record -> {
            if (profile != null) row["result"] = profile
            row["read_result"] = JsonPrimitive(hex(outcome.encoding))
            if (firstGeneration != null) row["first_generation_result"] = JsonPrimitive(firstGeneration)
        }
    }
    return JsonObject(row)
}

fun main(arguments: Array<String>) {
    require(arguments.size == 2) { "usage: observeReads WORK_TSV OBSERVATIONS_JSONL" }
    val (workPath, outPath) = arguments
    val lines = StringBuilder()
    File(workPath).readLines().forEachIndexed { index, line ->
        if (line.isEmpty()) return@forEachIndexed
        val fields = line.split("\t")
        require(fields.size == 6) { "work line ${index + 1}: bad field count" }
        lines.append(observation(fields).toString()).append('\n')
    }
    File(outPath).writeText(lines.toString())
}

/** Whether an encoded read result is the first-generation variant: item 6, the file_result, is `[1, bstr]` (P7 1.1). */
private fun isFirstGeneration(encoding: ByteArray): Boolean {
    val file = (Decoder(encoding).decodeAll() as? List<*>)?.getOrNull(6) as? List<*> ?: return false
    return file.firstOrNull() == 1uL
}
