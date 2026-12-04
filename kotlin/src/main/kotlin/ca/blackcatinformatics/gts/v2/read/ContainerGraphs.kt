// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

private fun graphOf(row: Row): Int? = when (row) {
    is QuadRow -> row.graph
    is EmptyGraphRow -> row.graph
    is AnnotationRow -> row.graph
    is ReifierBindingRow -> row.graph
}

private fun slotsOf(row: Row): List<Int> = when (row) {
    is QuadRow -> listOfNotNull(row.subject, row.predicate, row.obj, row.graph)
    is EmptyGraphRow -> listOf(row.graph)
    is AnnotationRow -> listOfNotNull(row.reifier, row.predicate, row.obj, row.graph)
    is ReifierBindingRow -> listOfNotNull(row.reifier, row.triple, row.graph)
}

/** A blank in an observed graph may appear in the default-graph statement naming that graph (check 10). */
internal fun sharedGraphBlanks(data: ProfileDataset, owners: Map<Int, Set<Int>>): Set<Int> {
    val named = data.fold.terms.lookup(Iri(CONTAINER_NS + "graph"))
    val graphsByBlank = HashMap<Int, MutableSet<Int?>>()
    for (row in data.visible.lines) {
        val graph = graphOf(row)
        val except = if (row is QuadRow && graph == null && row.predicate == named &&
            row.subject in owners[row.obj].orEmpty()) row.obj else null
        val pending = ArrayDeque(slotsOf(row))
        val seen = HashSet<Int>()
        while (pending.isNotEmpty()) {
            val ref = pending.removeLast()
            if (!seen.add(ref)) continue
            when (val term = data.fold.terms.term(ref)) {
                is Blank -> if (ref != except) graphsByBlank.getOrPut(ref) { HashSet() }.add(graph)
                is Triple -> { pending.add(term.subject); pending.add(term.predicate); pending.add(term.obj) }
                else -> Unit
            }
        }
    }
    return graphsByBlank.filterValues { graphs -> graphs.size > 1 && graphs.any { it in owners } }.keys
}

/** Map file-local IDs to the state's independent term pool without changing either fold. */
private class StateTerms(private val file: TermPool, private val state: TermPool) {
    private val refs = HashMap<Int, Int>()

    fun ref(root: Int): Int {
        val pending = arrayListOf(root)
        while (pending.isNotEmpty()) {
            val id = pending.last()
            if (id in refs) { pending.removeAt(pending.lastIndex); continue }
            val term = file.term(id)
            if (term is Triple) {
                val missing = listOf(term.subject, term.predicate, term.obj).filter { it !in refs }
                if (missing.isNotEmpty()) { pending.addAll(missing); continue }
                refs[id] = state.lookup(Triple(refs.getValue(term.subject), refs.getValue(term.predicate), refs.getValue(term.obj))) ?: -1
            } else {
                refs[id] = state.lookup(term) ?: -1
            }
            pending.removeAt(pending.lastIndex)
        }
        return refs.getValue(root)
    }
}

internal fun ProfileDataset.checkContainerStates(
    exports: Set<Int>,
    observations: Set<Int>,
    states: List<GraphState>,
    failed: Array<HashSet<Int>>,
    output: ProfileFindings,
) {
    val byIdentifier = states.associateBy { it.identifier }
    val observedIn = observations.flatMap { o -> this.objects(o, CONTAINER_NS + "export").map { x -> x to o } }
        .groupBy({ it.first }, { it.second })
    val rows = this.visible.lines.groupBy(::graphOf)
    val defaults = rows[null].orEmpty()
    val descriptions = defaults.filterIsInstance<QuadRow>().groupBy { it.subject }
    val reifiers = defaults.filterIsInstance<ReifierBindingRow>().groupBy { (this.fold.terms.term(it.triple) as Triple).subject }
    val annotations = defaults.filterIsInstance<AnnotationRow>().groupBy { it.reifier }
    val entries by lazy { this.fold.blobs.entries.associateBy { it.name } }
    for (x in exports) {
        val stateRef = this.bindings(x).singleOrNull()?.referent as? StateReference ?: continue
        val state = byIdentifier[stateRef.identifier]?.fold ?: continue
        val terms = StateTerms(this.fold.terms, state.terms)
        fun missing(row: Row) = remapRow(row, terms::ref) !in state.lines.lines
        val stateEntries by lazy { state.blobs.entries.associateBy { it.name } }
        for (o in observedIn[x].orEmpty()) {
            val bindings = reifiers[o].orEmpty()
            if (descriptions[o].orEmpty().any(::missing) || bindings.any(::missing) ||
                bindings.any { b -> annotations[b.reifier].orEmpty().any(::missing) }) failed[15].add(o)
            if (!output.includes(16)) continue
            if (this.objects(o, CONTAINER_NS + "graph").any { g -> rows[g].orEmpty().any(::missing) }) failed[16].add(o)
            if (!output.includes(17)) continue
            for (binding in this.bindings(o)) {
                val blob = binding.referent as? BlobReference ?: continue
                val name = BlobName(blob.algorithm, blob.digest)
                val entry = entries[name]
                val earlier = stateEntries[name]
                if (ResolvedBinding(TermRef(terms.ref(o)), blob) !in state.records.bindings || earlier == null ||
                    entry == null || earlier.present != entry.present || earlier.length != entry.length ||
                    earlier.mediaTypes != entry.mediaTypes || earlier.state == BlobState.INCOMPLETE) failed[17].add(o)
            }
        }
    }
}
