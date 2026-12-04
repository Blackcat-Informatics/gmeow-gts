// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts

import java.util.IdentityHashMap

private const val RDF_REIFIES = "http://www.w3.org/1999/02/22-rdf-syntax-ns#reifies"

fun toNQuads(graph: Graph): String = buildString {
    for (line in nQuadLines(graph)) {
        line.textPieces { append(it) }
        append('\n')
    }
}

private val SPACE = RenderedLine.Text(" ")
private val OPEN = RenderedLine.Text("<<( ")
private val CLOSE = RenderedLine.Text(" )>>")
private val END = RenderedLine.Text(" .")

/** Sorts whole rendered rows in JVM string order. */
internal fun nQuadLines(graph: Graph): List<RenderedLine> {
    val terms = TermRenderer(graph)
    fun row(s: Int, p: Int, o: Int, g: Int?): RenderedLine = RenderedLine.Group(buildList {
        add(terms.render(s))
        add(SPACE)
        add(terms.render(p))
        add(SPACE)
        add(terms.render(o))
        g?.let {
            add(SPACE)
            add(terms.render(it))
        }
        add(END)
    })
    return buildList {
        for (q in graph.quads) add(row(q.s, q.p, q.o, q.g))
        for (r in graph.reifiers) add(RenderedLine.Group(buildList {
            add(terms.render(r.rid))
            add(RenderedLine.Text(" <$RDF_REIFIES> <<( "))
            add(terms.render(r.spo.s))
            add(SPACE)
            add(terms.render(r.spo.p))
            add(SPACE)
            add(terms.render(r.spo.o))
            add(CLOSE)
            r.g?.let {
                add(SPACE)
                add(terms.render(it))
            }
            add(END)
        }))
        for (a in graph.annotations) add(row(a.s, a.p, a.o, a.g))
    }.sortedWith(::compareLines)
}

private sealed interface TermRender {
    class Visit(val id: Int) : TermRender
    class Finish(val id: Int, val cycles: Long) : TermRender
}

private class TermRenderer(val graph: Graph) {
    private val complete = HashMap<Int, RenderedLine>()
    private val scalars = HashMap<CborText, RenderedLine>()
    private val groups = HashMap<List<RenderedLine>, RenderedLine>()

    private fun scalar(parts: List<String>): RenderedLine = scalars.getOrPut(CborText(parts)) {
        RenderedLine.Group(parts.map { RenderedLine.Text(it) })
    }

    fun render(termId: Int): RenderedLine {
        complete[termId]?.let { return it }
        val values = ArrayDeque<RenderedLine>()
        val pending = ArrayDeque<TermRender>()
        val open = HashSet<Int>()
        var cycles = 0L
        pending.addLast(TermRender.Visit(termId))
        while (pending.isNotEmpty()) {
            when (val step = pending.removeLast()) {
                is TermRender.Finish -> {
                    val obj = values.removeLast()
                    val predicate = values.removeLast()
                    val subject = values.removeLast()
                    val children = listOf(OPEN, subject, SPACE, predicate, SPACE, obj, CLOSE)
                    val node = groups.getOrPut(children) { RenderedLine.Group(children) }
                    values.addLast(node)
                    open.remove(step.id)
                    // A cycle fallback depends on the active traversal path.
                    if (cycles == step.cycles) complete[step.id] = node
                }
                is TermRender.Visit -> {
                    val id = step.id
                    val cached = complete[id]
                    if (cached != null) {
                        values.addLast(cached)
                        continue
                    }
                    val parts = scalarParts(graph, id, graph.storedTerms[id])
                    if (parts != null) {
                        val result = scalar(parts)
                        complete[id] = result
                        values.addLast(result)
                        continue
                    }
                    val triple = graph.tripleOf(id)
                    if (triple == null || !open.add(id)) {
                        val unbound = scalar(listOf("_:unbound_triple_$id"))
                        if (triple == null) complete[id] = unbound else cycles++
                        values.addLast(unbound)
                    } else {
                        pending.addLast(TermRender.Finish(id, cycles))
                        pending.addLast(TermRender.Visit(triple.o))
                        pending.addLast(TermRender.Visit(triple.p))
                        pending.addLast(TermRender.Visit(triple.s))
                    }
                }
            }
        }
        return values.single()
    }
}

/** Escaped text may exceed the size of one string. */
private fun MutableList<String>.escapedParts(text: CborText, escape: (String) -> String) {
    val rendered = IdentityHashMap<String, List<String>>()
    for (piece in text.pieces) {
        addAll(rendered.getOrPut(piece) {
            buildList {
                var at = 0
                while (at < piece.length) {
                    val end = textBlockEnd(piece, at, piece.length)
                    add(escape(piece.substring(at, end)))
                    at = end
                }
            }
        })
    }
}

private fun scalarParts(graph: Graph, id: Int, term: StoredTerm): List<String>? = buildList {
    when (term.kind) {
        TermKind.IRI -> {
            add("<")
            escapedParts(term.spelling, ::escapeIri)
            add(">")
        }
        TermKind.BNODE -> {
            add("_:")
            if (term.spelling.length == 0L) add("b$id") else addAll(term.spelling.pieces)
        }
        TermKind.LITERAL -> {
            add("\"")
            escapedParts(term.spelling, ::escapeLiteral)
            add("\"")
            val language = term.languageText
            if (language != null && language.length > 0) {
                add("@")
                addAll(language.pieces)
                term.direction?.takeIf(::isLiteralDirection)?.let { add("--$it") }
            } else {
                val datatype = graph.datatypeText(term)
                if (!datatype.matches(XSD_STRING)) {
                    add("^^<")
                    escapedParts(datatype, ::escapeIri)
                    add(">")
                }
            }
        }
        TermKind.TRIPLE -> return null
    }
}

private fun escapeIri(value: String): String =
    buildString {
        for (ch in value) {
            when (ch) {
                '\\' -> append("\\\\")
                '>' -> append("\\>")
                else -> append(ch)
            }
        }
    }

private fun escapeLiteral(value: String): String =
    buildString {
        for (ch in value) {
            when (ch) {
                '\\' -> append("\\\\")
                '"' -> append("\\\"")
                '\n' -> append("\\n")
                '\r' -> append("\\r")
                '\t' -> append("\\t")
                in '\u0000'..'\u001f' -> append("\\u%04X".format(ch.code))
                else -> append(ch)
            }
        }
    }
