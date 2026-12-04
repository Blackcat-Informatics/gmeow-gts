// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.WireBytes

internal const val RDF_NS = "http://www.w3.org/1999/02/22-rdf-syntax-ns#"
internal const val XSD_NS = "http://www.w3.org/2001/XMLSchema#"

/** The default graph and visible bindings used by the RDF profiles. IDs refer to this fold's term pool. */
internal class ProfileDataset(val fold: ContentFold) {
    val visible = fold.visibleDataset
    val statements = visible.lines.filterIsInstance<QuadRow>().filter { it.graph == null }
    private val properties = statements.groupBy { it.subject }.mapValues { (_, rows) ->
        rows.groupBy({ (fold.terms.term(it.predicate) as Iri).text }, { it.obj })
    }
    private val incoming by lazy { statements.groupingBy { it.obj }.eachCount() }
    private val bindings by lazy { visible.bindings.groupBy { it.term } }
    private val values by lazy { fold.values.groupBy({ it.first }, { it.second }) }

    fun objects(subject: Int, iri: String): List<Int> = properties[subject]?.get(iri).orEmpty()

    fun iri(ref: Int): String? = (fold.terms.term(ref) as? Iri)?.text

    fun isBlank(ref: Int): Boolean = fold.terms.term(ref) is Blank

    fun isNode(ref: Int): Boolean = isBlank(ref) || fold.terms.term(ref) is Iri

    fun members(classIri: String): Set<Int> {
        val type = fold.terms.lookup(Iri(RDF_NS + "type")) ?: return emptySet()
        val klass = fold.terms.lookup(Iri(classIri)) ?: return emptySet()
        return statements.filter { it.predicate == type && it.obj == klass && isNode(it.subject) }.mapTo(HashSet()) { it.subject }
    }

    fun incomingCount(ref: Int): Int = incoming[ref] ?: 0

    fun bindings(subject: Int): List<ResolvedBinding> = bindings[TermRef(subject)].orEmpty()

    fun value(subject: Int, kind: Int): TypedValue? = values[subject]?.firstOrNull { it.kind == kind }

    fun text(subject: Int): ByteKey? =
        (fold.terms.term(subject) as? TypedLiteral)?.takeIf { it.datatype == XSD_NS + "string" }?.lexical

    fun octets(subject: Int): WireBytes? = value(subject, 5)?.octetView()
}
