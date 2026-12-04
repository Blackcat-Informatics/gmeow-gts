// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
/** The fold of the graph frames of one or more segments, with the values and record scope it needs. */

/** The rebuilt-value reader of a read and the bytes it has already delivered. */
class ValueSource(val blobs: BlobRead, val cache: MutableMap<ValueReference, ByteArray> = HashMap())

/** The shared state of the per-segment stages: the wire, the values, the labelling credit and the findings. */
class ReadState(
    val wire: WireRead,
    val source: ValueSource,
    val labelling: FoldLabellingBudget,
    val findings: MutableList<ContentFinding>,
)

/** Whether the opener of a segment is a header that claims the canonical form (P7 4). */
fun claimsCanonical(segment: WireSegment): Boolean {
    val opener = segment.opener
    return opener.kind == OpenerKind.HEADER && opener.identifier != null && opener.header?.canonical == 1uL
}

/** The frames the record scope reads: identifiers held, commits and the segments that hold each frame. */
fun recordScope(
    wire: WireRead,
    dictionaries: Map<Int, TermDictionary>,
    blobs: BlobSet,
    prefix: StatePrefix? = null,
): RecordScope {
    val holders = LinkedHashMap<ByteString, MutableList<Int>>()
    val frames = LinkedHashSet<ByteString>()
    val commits = LinkedHashSet<ByteString>()
    for (ordinal in dictionaries.keys) {
        val segment = wire.segments[ordinal]
        for (frame in segment.frames) {
            if (prefix != null && !prefix.includes(ordinal, frame.position)) break
            val identifier = frame.link.effectiveIdentifier ?: continue
            frames.add(identifier)
            if (frame.frameType == COMMIT) commits.add(identifier)
            if (frame.link.state != LinkState.BROKEN) {
                val owners = holders.getOrPut(identifier) { ArrayList() }
                // A pair asks for the first holder other than its own segment.
                if (owners.size < 2 && (owners.isEmpty() || owners.last() != ordinal)) owners.add(ordinal)
            }
        }
    }
    return RecordScope(
        dictionaries,
        holders,
        blobs.entries.mapTo(LinkedHashSet()) { BlobReference(it.name.algorithm, it.name.digest) },
        frames,
        emptySet(),
        commits,
    )
}

/** The value reference that a term carries as its lexical form or typed value, if any. */
fun valueReference(term: WireTerm): ValueReference? =
    when (term) {
        is LiteralTerm -> term.lexical as? ValueReference
        is TypedValueTerm -> term.value as? ValueReference
        else -> null
    }

private fun valuesAt(
    frame: GraphAt,
    segment: Int,
    source: ValueSource,
    state: StateValueScope?,
    own: Boolean,
): Pair<Map<ValueReference, ByteArray?>, Set<ValueReference>> {
    val batch = frame.frame.contribution
    val values = LinkedHashMap<ValueReference, ByteArray?>()
    val refused = LinkedHashSet<ValueReference>()
    if (batch !is DecodedTerms) return values to refused
    val seen = HashSet<ValueReference>()
    for (term in batch.terms) {
        val value = valueReference(term) ?: continue
        if (!seen.add(value)) continue
        val selected = source.blobs.valueBefore(value, segment, frame.position, if (own) segment else 0, state)
        if (selected.refused) refused.add(value)
        val rebuilt = selected.rebuilt
        if (rebuilt != null) {
            values[value] = source.cache.getOrPut(value) { rebuilt.source.toByteArray() }
        } else if (selected.declared) {
            values[value] = null
        }
    }
    return values to refused
}

/**
 * Folds the graph frames of `graphs` (segment ordinal and frames) into one term pool and one line fold. With a
 * `prefix` the fold stops at the commit and returns null when a refused value leaves a term of the prefix unresolved.
 * `findings` receives the findings of the fold; it is null when the caller keeps none. With `own`, every segment
 * is its own fold and its values come only from itself.
 */
fun foldGraph(
    graphs: Iterable<Pair<Int, List<GraphAt>>>,
    source: ValueSource,
    findings: MutableList<ContentFinding>?,
    prefix: StatePrefix? = null,
    own: Boolean = false,
): GraphResult? {
    val pool = TermPool()
    val lines = LineFold()
    val typedValues = LinkedHashSet<Pair<Int, TypedValue>>()
    val occurrences = HashMap<Int, Int>()
    val missing = HashSet<ValueReference>()
    val dictionaries = LinkedHashMap<Int, TermDictionary>()
    val state = prefix?.let { StateValueScope(it.firstSegment, it.boundary) }
    for ((ordinal, frames) in graphs) {
        val fold = GraphFold(pool, if (own) 0 else ordinal, lines, source.blobs.forward)
        dictionaries[ordinal] = fold.dictionary
        for (event in frames) {
            if (prefix != null && !prefix.includes(ordinal, event.position)) break
            val (values, refused) = valuesAt(event, ordinal, source, state, own)
            val result = fold.add(event.frame, values, event.inDoubt, event.hiddenBefore) ?: continue
            if (prefix == null && findings != null) {
                val codes =
                    when (result) {
                        is RowResolution -> result.findings.map { it.text }
                        is TermResolution -> result.findings.map { it.text }
                        else -> emptyList()
                    }
                for (code in codes.sorted()) findings.add(ContentFinding(ordinal, event.position, code))
            }
            if (result is RowResolution) {
                for (row in result.accepted) if (row is QuadRow) occurrences.merge(row.predicate, 1, Int::plus)
            }
            if (result !is TermResolution) continue
            typedValues.addAll(result.values)
            if (prefix != null) {
                val batch = event.frame.contribution as DecodedTerms
                val unresolved =
                    refused.isNotEmpty() &&
                        batch.terms.withIndex().any { (index, term) ->
                            val value = valueReference(term)
                            value != null && value in refused && fold.dictionary.resolvedId((batch.idBase + index.toULong()).clampTermId()) == null
                        }
                if (unresolved) return null
                continue
            }
            if (findings == null) continue
            if (result.orderHolds == false) findings.add(ContentFinding(ordinal, event.position, "declared_order_violated"))
            for (value in result.missingValues) {
                if (missing.add(value)) findings.add(ContentFinding(ordinal, event.position, "missing_dependency", "value"))
            }
        }
    }
    return GraphResult(pool, dictionaries, lines.result(), typedValues, occurrences.entries.sortedBy { it.key }.map { it.key to it.value })
}

/** Labels one fold. A P3 refusal is a `labelling_refused` finding at `ordinal` (null for the file fold) and gives null. */
fun labelFold(
    budget: FoldLabellingBudget,
    size: Long,
    content: FoldContent,
    findings: MutableList<ContentFinding>,
    ordinal: Int?,
): LabelledFold? =
    try {
        budget.labelFold(content, size, if (ordinal != null) OWN_FOLD_LABELLING else FOLD_LABELLING)
    } catch (refused: FoldLabellingRefused) {
        findings.add(ContentFinding(ordinal, null, "labelling_refused", refused.reason.text))
        null
    }

/** The blank nodes a segment's term frames declare, with the position of the frame that declares them. */
fun blankOrigins(segment: SegmentContent, dictionary: TermDictionary): Sequence<BlankOrigin> =
    sequence {
        for (event in segment.graph) {
            val batch = event.frame.contribution
            if (batch !is DecodedTerms) continue
            for ((index, term) in batch.terms.withIndex()) {
                if (term !is BlankTerm) continue
                val ref = dictionary.resolvedId((batch.idBase + index.toULong()).clampTermId())
                if (ref != null) yield(BlankOrigin(ref, event.position))
            }
        }
    }
