// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
import java.math.BigInteger

/** Fold bindings and suppression over resolved GTS v2 graph content. */

data class RecordLocation(val segment: Int, val position: Int)

/**
 * The records of one frame in file order. `entries` holds [Binding] values for a bindings frame
 * and [SuppressionEntry] values for a suppression frame. `termLimit` is the next term id of the
 * segment at the frame; it can be `2^64`, hence a [BigInteger].
 */
class RecordFrame(
    val location: RecordLocation,
    val entries: List<Any>,
    val termLimit: BigInteger,
    val hiddenBefore: ULong = 0uL,
    val inDoubt: Boolean = false,
)

class RecordScope(
    val dictionaries: Map<Int, TermDictionary>,
    val holders: Map<ByteString, List<Int>>,
    val blobs: Set<BlobReference>,
    val frames: Set<ByteString>,
    val states: Set<ByteString>,
    val commits: Set<ByteString>,
)

/** A resolved leaf: a term of the pool or a reference to a ground term of the fold. */
sealed interface ResolvedLeaf

/** A term of the pool. */
data class TermRef(val id: Int) : ResolvedLeaf

data class GroundRef(val index: Int) : ResolvedLeaf

/** A term of a record that no dictionary resolves: an unresolved blank pair or a triple that contains one. */
sealed interface GroundTerm

data class GroundBlank(val pair: BlankPair) : GroundTerm

data class GroundTriple(val subject: ResolvedLeaf, val predicate: Int, val obj: ResolvedLeaf) : GroundTerm

data class ResolvedBinding(val term: ResolvedLeaf, val referent: Referent)

data class ResolvedSuppression(
    val kind: SuppressionKind,
    val terms: List<ResolvedLeaf> = emptyList(),
    val graph: ResolvedLeaf? = null,
    val referent: Referent? = null,
)

enum class RecordFindingCode {
    FORWARD_REFERENCE,
    OPAQUE_TERM,
    BINDING_UNANCHORED,
    MISSING_DEPENDENCY,
    SUPPRESSION_UNMATCHED,
    ;

    val text: String get() = name.lowercase()
}

data class RecordFinding(val location: RecordLocation, val code: RecordFindingCode, val reason: String? = null)

/** The lines, bindings and blobs that a suppression hides. */
class HiddenRecords(val lines: Set<Row>, val bindings: Set<ResolvedBinding>, val blobs: Set<BlobReference>)

class RecordFold(
    val bindings: Set<ResolvedBinding>,
    val suppression: Set<ResolvedSuppression>,
    val groundTerms: List<GroundTerm>,
    val findings: List<RecordFinding>,
    val hidden: HiddenRecords,
) {
    val hiddenLines: Set<Row> get() = hidden.lines
    val hiddenBindings: Set<ResolvedBinding> get() = hidden.bindings
    val hiddenBlobs: Set<BlobReference> get() = hidden.blobs

    val heldRecords: Boolean get() = findings.any { it.code == RecordFindingCode.OPAQUE_TERM }
}

/** The leaves of a binding or suppression entry, in slot order. */
fun leaves(record: Any): List<Leaf> {
    if (record is Binding) return listOf(record.term)
    val target = (record as SuppressionEntry).target
    return when (target) {
        is Binding -> listOf(target.term)
        is LineTarget -> if (target.graph == null) target.terms else target.terms + listOf(target.graph)
        is BlobReference -> emptyList()
        is LeafTarget -> listOf(target.leaf)
    }
}

private class LeafResolver(private val pool: TermPool, private val scope: RecordScope) {
    private val groundIds = HashMap<GroundTerm, GroundRef>()
    val groundTerms = ArrayList<GroundTerm>()

    private fun ground(term: GroundTerm): GroundRef =
        groundIds.getOrPut(term) {
            groundTerms.add(term)
            GroundRef(groundTerms.size - 1)
        }

    private fun blank(pair: BlankPair, ordinal: Int): ResolvedLeaf {
        for (holder in scope.holders[pair.frame] ?: emptyList()) {
            if (holder != ordinal) {
                val node = scope.dictionaries.getValue(holder).blankId(ByteKey(pair.label.view))
                return if (node == null) ground(GroundBlank(pair)) else TermRef(node)
            }
        }
        return ground(GroundBlank(pair))
    }

    private fun subject(node: ResolvedLeaf): Boolean =
        when (node) {
            is GroundRef -> groundTerms[node.index] is GroundBlank
            is TermRef -> pool.term(node.id).let { it is Iri || it is Blank }
        }

    fun leaf(leaf: Leaf, frame: RecordFrame): ResolvedLeaf? {
        val ordinal = frame.location.segment
        val dictionary = scope.dictionaries.getValue(ordinal)
        val stack = ArrayList<ResolvedLeaf>()
        for (node in leaf.asReversed()) {
            when (node) {
                is TermId -> {
                    val value = dictionary.valueAt(node.id.clampTermId(), frame.hiddenBefore, frame.inDoubt) ?: return null
                    stack.add(TermRef(value))
                }
                is BlankPair -> stack.add(blank(node, ordinal))
                is TripleLeaf -> {
                    val subject = stack.removeAt(stack.lastIndex)
                    val predicate = stack.removeAt(stack.lastIndex)
                    val objectId = stack.removeAt(stack.lastIndex)
                    if (!subject(subject) || predicate !is TermRef || pool.term(predicate.id) !is Iri) return null
                    stack.add(
                        if (subject is TermRef && objectId is TermRef) {
                            TermRef(pool.intern(Triple(subject.id, predicate.id, objectId.id)))
                        } else {
                            ground(GroundTriple(subject, predicate.id, objectId))
                        },
                    )
                }
            }
        }
        return stack.removeAt(stack.lastIndex)
    }
}

private fun suppression(entry: SuppressionEntry, leaves: List<ResolvedLeaf>): ResolvedSuppression {
    val target = entry.target
    if (target is BlobReference) return ResolvedSuppression(entry.kind, referent = target)
    if (target is Binding) return ResolvedSuppression(entry.kind, leaves, referent = target.referent)
    if (target is LineTarget && target.graph != null) return ResolvedSuppression(entry.kind, leaves.dropLast(1), graph = leaves.last())
    return ResolvedSuppression(entry.kind, leaves)
}

private fun unresolved(referent: Referent, scope: RecordScope, resolveState: ((ByteString) -> Boolean)?): String? {
    if (referent is BlobReference) return if (referent in scope.blobs) null else "blob"
    if (referent is FrameReference) return if (referent.identifier in scope.frames) null else "frame"
    val identifier = (referent as StateReference).identifier
    if (identifier in scope.states || (resolveState != null && resolveState(identifier))) return null
    return if (identifier in scope.commits) "state_unavailable" else "state"
}

/** Finds targeted terms in a term DAG, visiting each reachable node once. */
private class Occurrences(private val pool: TermPool, private val ground: List<GroundTerm>, val terms: Map<Int, ResolvedSuppression>) {
    private val targets: Set<Int> = terms.keys
    val matched = LinkedHashSet<Int>()
    private val cache = HashMap<ResolvedLeaf, Boolean>()

    fun contains(termId: ResolvedLeaf): Boolean {
        if (targets.isEmpty()) return false
        val pending = arrayListOf(termId)
        while (pending.isNotEmpty()) {
            val current = pending.last()
            if (current in cache) {
                pending.removeAt(pending.lastIndex)
                continue
            }
            val term: Any = if (current is GroundRef) ground[current.index] else pool.term((current as TermRef).id)
            var direct = false
            if (current is TermRef && current.id in targets) {
                direct = true
                matched.add(current.id)
            }
            val components: List<ResolvedLeaf>? =
                when (term) {
                    is Triple -> listOf(TermRef(term.subject), TermRef(term.predicate), TermRef(term.obj))
                    is GroundTriple -> listOf(term.subject, TermRef(term.predicate), term.obj)
                    else -> null
                }
            if (components != null) {
                val unseen = components.filter { it !in cache }
                if (unseen.isNotEmpty()) {
                    pending.addAll(unseen)
                    continue
                }
                direct = direct || components.any { cache.getValue(it) }
            }
            cache[current] = direct
            pending.removeAt(pending.lastIndex)
        }
        return cache.getValue(termId)
    }
}

/** Returns the resolved entry that targets only this kind of line, or null for an empty graph row. */
fun exactLineTarget(row: Row): ResolvedSuppression? =
    when (row) {
        is QuadRow ->
            ResolvedSuppression(SuppressionKind.QUAD, listOf(TermRef(row.subject), TermRef(row.predicate), TermRef(row.obj)), row.graph?.let(::TermRef))
        is ReifierBindingRow ->
            ResolvedSuppression(SuppressionKind.REIFIER_BINDING, listOf(TermRef(row.reifier), TermRef(row.triple)), row.graph?.let(::TermRef))
        is AnnotationRow ->
            ResolvedSuppression(
                SuppressionKind.ANNOTATION,
                listOf(TermRef(row.reifier), TermRef(row.predicate), TermRef(row.obj)),
                row.graph?.let(::TermRef),
            )
        is EmptyGraphRow -> null
    }

private fun rowGraphOf(row: Row): Int? =
    when (row) {
        is QuadRow -> row.graph
        is ReifierBindingRow -> row.graph
        is AnnotationRow -> row.graph
        is EmptyGraphRow -> row.graph
    }

private fun lineTargets(row: Row): Pair<List<ResolvedLeaf>, List<ResolvedSuppression>> {
    val graph: List<ResolvedLeaf> = rowGraphOf(row)?.let { listOf(TermRef(it)) } ?: emptyList()
    val options = ArrayList<ResolvedSuppression>()
    if (graph.isNotEmpty()) options.add(ResolvedSuppression(SuppressionKind.GRAPH, graph))
    val exact = exactLineTarget(row) ?: return graph to options
    if (row is AnnotationRow) options.add(ResolvedSuppression(SuppressionKind.REIFIER, listOf(TermRef(row.reifier))))
    if (row is ReifierBindingRow) options.add(ResolvedSuppression(SuppressionKind.REIFIER, listOf(TermRef(row.reifier))))
    options.add(exact)
    return (exact.terms + graph) to options
}

private class Hidden(val records: HiddenRecords, val matched: Set<ResolvedSuppression>)

private fun hidden(
    suppressions: Set<ResolvedSuppression>,
    lines: Iterable<Row>,
    bindings: Set<ResolvedBinding>,
    blobs: Set<BlobReference>,
    occurrences: Occurrences,
): Hidden {
    val matched = LinkedHashSet<ResolvedSuppression>()
    val hiddenLines = LinkedHashSet<Row>()
    val hiddenBindings = LinkedHashSet<ResolvedBinding>()
    val hiddenBlobs = LinkedHashSet<BlobReference>()
    for (line in lines) {
        val (slots, options) = lineTargets(line)
        val hits = options.filter { it in suppressions }
        matched.addAll(hits)
        // Check every slot so hidden lines can still witness more than one rule.
        var found = false
        for (slot in slots) if (occurrences.contains(slot)) found = true
        if (found || hits.isNotEmpty()) hiddenLines.add(line)
    }
    for (binding in bindings) {
        if (binding.term is TermRef) {
            val exact = ResolvedSuppression(SuppressionKind.BINDING, listOf(binding.term), referent = binding.referent)
            if (exact in suppressions) {
                matched.add(exact)
                hiddenBindings.add(binding)
            }
        }
        if (occurrences.contains(binding.term)) hiddenBindings.add(binding)
    }
    for (entry in suppressions) {
        val referent = entry.referent
        if (entry.kind == SuppressionKind.BLOB && referent is BlobReference && referent in blobs) {
            hiddenBlobs.add(referent)
            matched.add(entry)
        }
    }
    for (termId in occurrences.matched) matched.add(occurrences.terms.getValue(termId))
    return Hidden(HiddenRecords(hiddenLines, hiddenBindings, hiddenBlobs), matched)
}

/**
 * The optional inputs of [foldRecords]: a late state lookup, whether to check referents and whether the read is a
 * `forward` read, which resolves no referent, matches no entry and anchors no binding (P7 3.7, R17).
 */
class RecordFoldOptions(val resolveState: ((ByteString) -> Boolean)? = null, val checkReferents: Boolean = true, val forward: Boolean = false)

/** Resolves file-order records against the final graph and declared referents. */
fun foldRecords(
    frames: Iterable<RecordFrame>,
    scope: RecordScope,
    pool: TermPool,
    lines: Iterable<Row>,
    options: RecordFoldOptions = RecordFoldOptions(),
): RecordFold {
    val resolver = LeafResolver(pool, scope)
    val oncePerFrame = LinkedHashSet<RecordFinding>()
    val missing = LinkedHashMap<Referent, RecordFinding>()
    val bindings = LinkedHashSet<ResolvedBinding>()
    val suppressions = LinkedHashMap<ResolvedSuppression, LinkedHashSet<RecordLocation>>()
    for (frame in frames) {
        val where = frame.location
        for (record in frame.entries) {
            val rawLeaves = leaves(record)
            if (rawLeaves.any { leaf -> leaf.any { it is TermId && it.id.toBig() >= frame.termLimit } }) {
                oncePerFrame.add(RecordFinding(where, RecordFindingCode.FORWARD_REFERENCE))
                continue
            }
            val resolved = ArrayList<ResolvedLeaf>()
            var opaque = false
            for (leaf in rawLeaves) {
                val value = resolver.leaf(leaf, frame)
                if (value == null) {
                    oncePerFrame.add(RecordFinding(where, RecordFindingCode.OPAQUE_TERM))
                    opaque = true
                    break
                }
                resolved.add(value)
            }
            if (opaque) continue
            if (record is SuppressionEntry) {
                suppressions.getOrPut(suppression(record, resolved)) { LinkedHashSet() }.add(where)
                continue
            }
            val binding = record as Binding
            val term = resolved[0]
            bindings.add(ResolvedBinding(term, binding.referent))
            if (term is GroundRef && !options.forward) oncePerFrame.add(RecordFinding(where, RecordFindingCode.BINDING_UNANCHORED))
            val reason = if (options.checkReferents && !options.forward) unresolved(binding.referent, scope, options.resolveState) else null
            if (reason != null) missing.putIfAbsent(binding.referent, RecordFinding(where, RecordFindingCode.MISSING_DEPENDENCY, reason))
        }
    }

    val suppressionSet: Set<ResolvedSuppression> = LinkedHashSet(suppressions.keys)
    val result: Hidden
    if (suppressionSet.isEmpty()) {
        result = Hidden(HiddenRecords(emptySet(), emptySet(), emptySet()), emptySet())
    } else {
        val terms = LinkedHashMap<Int, ResolvedSuppression>()
        for (entry in suppressionSet) {
            val first = entry.terms.firstOrNull()
            if (entry.kind == SuppressionKind.TERM && first is TermRef) terms[first.id] = entry
        }
        result = hidden(suppressionSet, lines, bindings, scope.blobs, Occurrences(pool, resolver.groundTerms, terms))
    }
    for ((entry, positions) in suppressions) {
        if (!options.forward && entry !in result.matched) {
            for (where in positions) {
                oncePerFrame.add(RecordFinding(where, RecordFindingCode.SUPPRESSION_UNMATCHED, entry.kind.name.lowercase()))
            }
        }
    }
    return RecordFold(
        bindings,
        suppressionSet,
        resolver.groundTerms.toList(),
        oncePerFrame.toList() + missing.values,
        result.records,
    )
}
