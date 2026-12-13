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
    writeFoldSummary(graph, { out.utf8(it, 0, it.length) }, { out.quadStrings(graph) },
        { out.append(hexadecimalBytes(it.view, uppercase = false)) }) { value ->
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

private fun writeFoldSummary(
    graph: Graph,
    raw: (String) -> Unit,
    quads: (() -> Unit)? = null,
    hexadecimal: (ByteString) -> Unit = { raw(hex(it.bytes)) },
    escaped: (String) -> Unit,
) {
    fun quotedHead(value: ByteString) {
        raw("\"")
        hexadecimal(value)
        raw("\"")
    }
    fun quoted(value: String) {
        raw("\"")
        escaped(value)
        raw("\"")
    }
    fun quotedText(value: CborText) {
        raw("\"")
        value.pieces.forEach(escaped)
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
        quotedText(meta?.getTextKey("mt") as? CborText ?: CborText("application/octet-stream"))
        raw(",\"size\":${blob.size}}")
    }
    raw("},\"diagnostics\":[")
    fields(graph.diagnostics) { quoted(it.code) }
    raw("],\"mode\":\"default\",\"nquads\":[")
    if (quads == null) writeQuadStrings(graph, raw, escaped) else quads()
    raw("],\"opaque_reasons\":[")
    fields(graph.storedOpaque.map { it.reason }.sortedWith { a, b -> compareTextParts(a.pieces, b.pieces) }, ::quotedText)
    raw("],\"profiles\":[")
    fields(graph.profileTexts, ::quotedText)
    raw("],\"quads\":${graph.quads.size},\"segment_heads\":[")
    fields(graph.storedHeads, ::quotedHead)
    raw("],\"segments\":${graph.storedHeads.size},\"streamable\":[")
    fields(graph.segmentStreamable) { s ->
        raw("{\"claimed\":${s.claimed},\"covered\":${s.covered},\"tail\":${s.tail}")
        s.headBytes?.let {
            raw(",\"head\":")
            quotedHead(it)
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
        line.textPieces { part ->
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

/** JSON for the nonempty physical lines in a subtree, without the outer quotation marks. */
private class QuadJson(val body: WireBytes, val leadingBreak: Boolean, val trailingBreak: Boolean)

private val LINE_SEPARATOR = WireBytes.of("\",\"".encodeToByteArray())

private fun encodeQuadText(text: String): QuadJson {
    val encoded = EncodedBytes()
    var haveLine = false
    for (line in text.lineSequence()) {
        if (line.isEmpty()) continue
        if (haveLine) encoded.append(LINE_SEPARATOR)
        escapedJson(line, encoded::utf8)
        haveLine = true
    }
    return QuadJson(encoded.finish(), text.startsWith('\n') || text.startsWith('\r'), text.endsWith('\n') || text.endsWith('\r'))
}

private fun joinQuadText(pieces: List<QuadJson>): QuadJson {
    val bodies = ArrayList<WireBytes>()
    var leading = false
    var trailing = false
    for (piece in pieces) {
        if (bodies.isEmpty()) leading = leading || piece.leadingBreak
        if (piece.body.size == 0L) {
            trailing = trailing || piece.trailingBreak
        } else {
            if (bodies.isNotEmpty() && (trailing || piece.leadingBreak)) bodies.add(LINE_SEPARATOR)
            bodies.add(piece.body)
            trailing = piece.trailingBreak
        }
    }
    return QuadJson(WireBytes.join(bodies), leading, trailing)
}

private class QuadEncoder {
    private val nodes = IdentityHashMap<RenderedLine, QuadJson>()
    private val leaves = IdentityHashMap<String, QuadJson>()

    fun encode(root: RenderedLine): QuadJson {
        val pending = ArrayDeque<Pair<RenderedLine, Boolean>>()
        pending.addLast(root to false)
        while (pending.isNotEmpty()) {
            val (node, visited) = pending.removeLast()
            if (node in nodes) continue
            when (node) {
                is RenderedLine.Text -> nodes[node] = leaves.getOrPut(node.value) { encodeQuadText(node.value) }
                is RenderedLine.Group -> {
                    if (visited) {
                        nodes[node] = joinQuadText(node.children.map(nodes::getValue))
                    } else {
                        pending.addLast(node to true)
                        for (index in node.children.indices.reversed()) pending.addLast(node.children[index] to false)
                    }
                }
            }
        }
        return nodes.getValue(root)
    }
}

private fun EncodedBytes.quadStrings(graph: Graph) {
    val encoder = QuadEncoder()
    var first = true
    for (line in nQuadLines(graph)) {
        val encoded = encoder.encode(line)
        if (encoded.body.size == 0L) continue
        if (!first) write(','.code)
        write('"'.code)
        append(encoded.body)
        write('"'.code)
        first = false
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
