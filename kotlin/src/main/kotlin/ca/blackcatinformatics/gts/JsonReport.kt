// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts

import java.util.IdentityHashMap

fun foldSummaryJson(graph: Graph): String = buildString {
    writeFoldSummary(graph, { append(it) }) { value ->
        escapedJson(value) { text, start, end -> append(text, start, end) }
    }
}

/** P9 can return a first-generation report larger than a single JVM string or array. */
internal fun foldSummaryBytes(graph: Graph): WireBytes {
    val out = EncodedBytes()
    val reusable = IdentityHashMap<String, WireBytes>()
    writeFoldSummary(graph, { out.utf8(it, 0, it.length) }) { value ->
        if (value.length < 4096) {
            escapedJson(value, out::utf8)
        } else {
            out.append(reusable.getOrPut(value) {
                val part = EncodedBytes()
                escapedJson(value, part::utf8)
                part.finish()
            })
        }
    }
    return out.finish()
}

private fun EncodedBytes.utf8(text: String, start: Int, end: Int) {
    var at = start
    while (at < end) {
        val stop = textBlockEnd(text, at, end)
        write(text.encodeToByteArray(at, stop))
        at = stop
    }
}

private fun writeFoldSummary(graph: Graph, raw: (String) -> Unit, escaped: (String) -> Unit) {
    fun quoted(value: String) {
        raw("\"")
        escaped(value)
        raw("\"")
    }
    fun <T> fields(values: Iterable<T>, emit: (T) -> Unit) {
        for ((i, value) in values.withIndex()) {
            if (i > 0) raw(",")
            emit(value)
        }
    }
    raw("{\"blobs\":{")
    fields(graph.blobs.sortedBy { it.digest }) { blob ->
        val meta = graph.blobMeta.firstOrNull { it.digest == blob.digest }?.meta as? CborMap
        quoted(blob.digest)
        raw(":{\"mt\":")
        quoted(meta?.getTextKey("mt").asText() ?: "application/octet-stream")
        raw(",\"size\":${blob.size}}")
    }
    raw("},\"diagnostics\":[")
    fields(graph.diagnostics) { quoted(it.code) }
    raw("],\"mode\":\"default\",\"nquads\":[")
    writeQuadStrings(graph, raw, escaped)
    raw("],\"opaque_reasons\":[")
    fields(graph.opaque.map { it.reason }.sorted(), ::quoted)
    raw("],\"profiles\":[")
    fields(graph.segmentProfiles, ::quoted)
    raw("],\"quads\":${graph.quads.size},\"segment_heads\":[")
    fields(graph.segmentHeads) { quoted(hex(it)) }
    raw("],\"segments\":${graph.segmentHeads.size},\"streamable\":[")
    fields(graph.segmentStreamable) { s ->
        raw("{\"claimed\":${s.claimed},\"covered\":${s.covered},\"tail\":${s.tail}")
        s.head?.let {
            raw(",\"head\":")
            quoted(hex(it))
        }
        raw("}")
    }
    raw("],\"suppressions\":${graph.suppressions.size},\"terms\":${graph.terms.size}}")
}

/** The report lists nonempty physical lines of the sorted N-Quads projection. */
private fun writeQuadStrings(graph: Graph, raw: (String) -> Unit, escaped: (String) -> Unit) {
    val fragments = IdentityHashMap<String, List<String>>()
    var first = true
    for (line in nQuadLines(graph)) {
        var open = false
        for (part in line) {
            for ((i, text) in fragments.getOrPut(part) { part.lines() }.withIndex()) {
                if (i > 0 && open) {
                    raw("\"")
                    open = false
                }
                if (text.isEmpty()) continue
                if (!open) {
                    raw(if (first) "\"" else ",\"")
                    first = false
                    open = true
                }
                escaped(text)
            }
        }
        if (open) raw("\"")
    }
}

fun json(value: String): String = buildString {
    escapedJson(value) { text, start, end -> append(text, start, end) }
}

private inline fun escapedJson(value: String, emit: (String, Int, Int) -> Unit) {
    var start = 0
    for (i in value.indices) {
        val escape = when (value[i]) {
            '\\' -> "\\\\"
            '"' -> "\\\""
            '\n' -> "\\n"
            '\r' -> "\\r"
            '\t' -> "\\t"
            else -> continue
        }
        if (i > start) emit(value, start, i)
        emit(escape, 0, escape.length)
        start = i + 1
    }
    if (start < value.length) emit(value, start, value.length)
}
