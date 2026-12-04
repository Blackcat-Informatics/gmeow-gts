// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts

import java.util.IdentityHashMap

private const val RDF_REIFIES = "http://www.w3.org/1999/02/22-rdf-syntax-ns#reifies"

fun toNQuads(graph: Graph): String = buildString {
    for (line in nQuadLines(graph)) {
        line.forEach { append(it) }
        append('\n')
    }
}

/** Sorts whole rendered lines in JVM string order while sharing the spelling of each term. */
internal fun nQuadLines(graph: Graph): List<List<String>> {
    val terms = HashMap<Int, List<String>>()
    val scalars = HashMap<Int, List<String>>()
    fun term(id: Int): List<String> = terms.getOrPut(id) { renderTerm(graph, id, scalars) }
    fun row(s: Int, p: Int, o: Int, g: Int?): List<String> = buildList {
        addAll(term(s))
        add(" ")
        addAll(term(p))
        add(" ")
        addAll(term(o))
        g?.let {
            add(" ")
            addAll(term(it))
        }
        add(" .")
    }
    return buildList {
        for (q in graph.quads) add(row(q.s, q.p, q.o, q.g))
        for (r in graph.reifiers) add(buildList {
            addAll(term(r.rid))
            add(" <$RDF_REIFIES> <<( ")
            addAll(term(r.spo.s))
            add(" ")
            addAll(term(r.spo.p))
            add(" ")
            addAll(term(r.spo.o))
            add(" )>>")
            r.g?.let {
                add(" ")
                addAll(term(it))
            }
            add(" .")
        })
        for (a in graph.annotations) add(row(a.s, a.p, a.o, a.g))
    }.sortedWith(::compareTextParts)
}

private sealed interface TermRender {
    data class Visit(val id: Int) : TermRender
    data class Close(val id: Int) : TermRender
    data object Space : TermRender
}

private fun renderTerm(graph: Graph, termId: Int, scalars: MutableMap<Int, List<String>>): List<String> =
    buildList {
        val pending = ArrayDeque<TermRender>()
        val open = mutableSetOf<Int>()
        pending.addLast(TermRender.Visit(termId))
        while (pending.isNotEmpty()) {
            when (val visit = pending.removeLast()) {
                TermRender.Space -> add(" ")
                is TermRender.Close -> {
                    open.remove(visit.id)
                    add(" )>>")
                }
                is TermRender.Visit -> {
                    val id = visit.id
                    val term = graph.storedTerms[id]
                    val scalar = scalars[id] ?: scalarParts(graph, id, term)?.also { scalars[id] = it }
                    if (scalar != null) {
                        addAll(scalar)
                        continue
                    }
                    val triple = if (id in open) null else graph.tripleOf(id)
                    if (triple == null) {
                        add("_:unbound_triple_$id")
                    } else {
                        open.add(id)
                        add("<<( ")
                        pending.addLast(TermRender.Close(id))
                        pending.addLast(TermRender.Visit(triple.o))
                        pending.addLast(TermRender.Space)
                        pending.addLast(TermRender.Visit(triple.p))
                        pending.addLast(TermRender.Space)
                        pending.addLast(TermRender.Visit(triple.s))
                    }
                }
            }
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
