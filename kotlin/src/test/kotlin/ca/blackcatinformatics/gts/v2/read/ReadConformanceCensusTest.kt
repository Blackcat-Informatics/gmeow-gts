// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject

/**
 * Accounts for every corpus case that records a `read_result` or a `read_stopped`. A case is either in the manifest
 * `read-conformance-cases.txt`, which [ReadConformanceTest] runs and which lists every case the engine is expected to
 * pass, or in `read-conformance-exclusions.txt` with the reason it is not run. A case in neither, a case in both and a
 * line that names no corpus case fail this test, so a case cannot leave the manifest without a recorded reason.
 */
class ReadConformanceCensusTest {
    private val corpus = File("../vectors/v2")

    private fun resource(name: String): List<String> =
        checkNotNull(javaClass.getResourceAsStream("/$name")) { "the resource $name is missing" }.bufferedReader().readLines()

    private fun corpusCases(): Set<String> {
        val ids = LinkedHashSet<String>()
        for (file in corpus.walkTopDown().filter { it.isFile && it.extension == "json" }.sortedBy { it.path }) {
            val relative = file.relativeTo(corpus).path
            if (relative.startsWith("proposals/")) continue
            val document = runCatching { Json.parseToJsonElement(file.readText()) }.getOrNull() as? JsonObject ?: continue
            val cases = document["cases"] as? JsonArray ?: continue
            for ((index, element) in cases.withIndex()) {
                val case = element as? JsonObject ?: continue
                if ("read_result" !in case && "read_stopped" !in case) continue
                val label = (case["label"] as? kotlinx.serialization.json.JsonPrimitive)?.content.orEmpty()
                ids.add("$relative#$index:$label")
            }
        }
        return ids
    }

    @Test
    fun everyReadCaseIsExpectedToPassOrExcludedWithItsReason() {
        val manifest = resource("read-conformance-cases.txt").filter { it.isNotBlank() }.toSet()
        val exclusions = LinkedHashMap<String, String>()
        for (line in resource("read-conformance-exclusions.txt").filter { it.isNotBlank() && !it.startsWith("#") }) {
            val (id, reason) = line.split('\t', limit = 2).let { it[0] to it.getOrElse(1) { "" } }
            check(reason.isNotBlank()) { "the exclusion of $id records no reason" }
            check(exclusions.put(id, reason) == null) { "the exclusion of $id is listed twice" }
        }
        val cases = corpusCases()
        assertEquals(emptyList<String>(), manifest.intersect(exclusions.keys).sorted(), "cases listed as expected to pass and as excluded")
        assertEquals(emptyList<String>(), (manifest + exclusions.keys).filterNot { it in cases }.sorted(), "listed cases that are not in the corpus")
        assertEquals(emptyList<String>(), cases.filterNot { it in manifest || it in exclusions }.sorted(), "corpus cases with no listing")
    }
}
