// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

/** Build and label the RDF and record set of a P3 fold. */

enum class RefusalReason {
    REFUSAL_SIZE,
    REFUSAL_WEIGHT,
    REFUSAL_TERM_NODE,
    REFUSAL_WIDTH,
    REFUSAL_LIMIT,
    ;

    val text: String get() = name.lowercase()
}

/** The reason of a P3 labelling refusal. */
class FoldLabellingRefused(val reason: RefusalReason, cause: Throwable? = null) : RuntimeException(reason.text, cause)

/**
 * The labelled fold of one segment or file. `debits` are the labelling debits of the run, kept so
 * that a later phase can debit the same run again.
 */
class LabelledFold(
    val labelling: LabellingResult,
    val contentDigest: ByteArray?,
    val blankPositions: Map<Int, Int>,
    val termNodePositions: Map<Int, Int>,
    val debits: List<Pair<String, Long>> = emptyList(),
)

/** Counts the folded-frame contributions before resolving terms and rows. */
fun foldedSize(
    graphs: Iterable<Pair<Int, Iterable<GraphFrame>>>,
    recordFrames: Iterable<RecordFrame>,
    blobDeclarations: Long,
): Long {
    var size = blobDeclarations
    val triples = HashMap<Int, HashMap<ULong, Int>>()
    for ((segment, frames) in graphs) {
        val reserved = triples.getOrPut(segment) { HashMap() }
        for (frame in frames) {
            when (val contribution = frame.contribution) {
                is DecodedRows -> size += contribution.rows.size
                is DecodedTerms ->
                    for ((offset, term) in contribution.terms.withIndex()) {
                        if (term is TypedValueTerm) {
                            size += 1
                        } else if (term is TripleTerm) {
                            reserved[contribution.idBase + offset.toULong()] = term.obj
                        }
                    }
            }
        }
    }
    for (reserved in triples.values) size += reserved.values.count { it.toULong() in reserved }
    for (recordFrame in recordFrames) {
        size += recordFrame.entries.size
        val reserved = triples[recordFrame.location.segment] ?: emptyMap()
        for (entry in recordFrame.entries) {
            for (leaf in leaves(entry)) {
                // Every non-root item in the flattened leaf is a child of a triple.
                size += leaf.drop(1).count { it is TripleLeaf || (it is TermId && it.id in reserved) }
            }
        }
    }
    return size
}

private class RecordLineKey(val line: RecordLine) {
    override fun equals(other: Any?): Boolean = other is RecordLineKey && line.payload == other.line.payload && line.terms == other.line.terms

    override fun hashCode(): Int = 31 * line.payload.hashCode() + line.terms.hashCode()
}

private fun foldLines(lines: LineResult, records: Sequence<RecordLine>, terms: FoldTerms): Sequence<Any> =
    sequence {
        for (row in lines.lines) yield(remapRow(row, terms::lowered))
        yieldAll(records.distinctBy { RecordLineKey(it) })
    }

/** What a fold labels: the resolved lines, records, blob entries and typed values over one term pool. */
class FoldContent(
    val pool: TermPool,
    val lines: LineResult,
    val records: RecordFold,
    val blobs: BlobSet,
    val values: Iterable<Pair<Int, TypedValue>>,
)

/** Keeps P3 size and total labelled weight limits across the folds of one read. */
class FoldLabellingBudget(
    val labelledLines: ULong,
    val labelledBytesPerRead: ULong,
    labellingUnits: ULong = UINT_MAX,
    budget: WorkBudget? = null,
) {
    /** The labelling credit of the read: every L1 run debits it (P7 2.2). */
    val budget: WorkBudget = budget ?: WorkBudget(labellingUnits, UINT_MAX)
    var usedWeight: ULong = 0uL
        private set
    private var weightRefused = false

    /**
     * The limits of the honoured `hostile` marks that judge the fold being labelled (P7 2.1), or null. They apply after
     * the capacity: the size against `labelledLines`, the weight of the fold alone against `labelledBytesPerRead`, and
     * the walk of L1 with the limit `labellingUnits`.
     */
    var judge: MarkLimits? = null
    private var canonical = ArrayList<LabelledFold>()

    /** Keeps an own fold whose canonical check ran, to be debited in its phase. */
    fun deferCanonical(labelled: LabelledFold) {
        canonical.add(labelled)
    }

    /** Debits the L1 run of each canonical check, in segment order (P7 3.x). */
    fun flushCanonical() {
        val pending = canonical
        canonical = ArrayList()
        for (labelled in pending) budget.labelling(CANONICAL_CHECK).replay(labelled.debits)
    }

    /** Uses the folded-frame counts before forming the union of resolved lines. */
    fun checkSize(foldedSize: Long) {
        val size = foldedSize.toULong()
        if (size > labelledLines || size > (judge?.labelledLines ?: UINT_MAX)) throw FoldLabellingRefused(RefusalReason.REFUSAL_SIZE)
    }

    private fun weigh(content: FoldContent, terms: FoldTerms, bodies: List<RecordBody>): Long {
        var weight = 0L
        for (row in content.lines.lines) {
            val shape = requireNotNull(slots(row))
            weight += shape.headerLength() + shape.orderedTerms().sumOf { terms.weight(it) }
        }
        weight += bodies.sumOf { recordWeight(it, content.records.groundTerms, terms) }
        weight += terms.nestedWeight
        return weight
    }

    /**
     * Runs the walk of L1 with the limit `limit` of an honoured mark and refuses the fold with `refusal_limit` when it
     * trips; the walk never trips for a `guaranteed` input (P7-9). The run is unmetered: the work budget is debited by
     * the run of the fold, not by this judgement.
     */
    private fun refuseAtLimit(input: LabellingInput, limit: ULong) {
        if (limit == UINT_MAX) return
        try {
            label(input, limit)
        } catch (error: LabellingLimitRefused) {
            throw FoldLabellingRefused(RefusalReason.REFUSAL_LIMIT, error)
        } catch (error: LabellingRefused) {
            if (error.kind == "width") throw FoldLabellingRefused(RefusalReason.REFUSAL_WIDTH, error)
            throw error
        }
    }

    /**
     * Weighs one resolved fold and labels all of its content in a single run. Throws
     * [FoldLabellingRefused] for the P3 refusals, [LabellingRefused] for the other L1 input
     * refusals, and [BudgetExhausted] or [ReadCancelled] from the meter.
     */
    fun labelFold(content: FoldContent, foldedSize: Long, stage: Int = OWN_FOLD_LABELLING): LabelledFold {
        checkSize(foldedSize)
        if (weightRefused) throw FoldLabellingRefused(RefusalReason.REFUSAL_WEIGHT)

        val terms = FoldTerms(content.pool)
        val records = content.records
        val bodies = recordBodies(records, content.blobs, content.values).toList()
        val weight = weigh(content, terms, bodies).toULong()
        val total = usedWeight + weight
        if (total < usedWeight || total > labelledBytesPerRead) {
            weightRefused = true
            throw FoldLabellingRefused(RefusalReason.REFUSAL_WEIGHT)
        }
        // A fold that the limits of a mark refuse is not admitted: its weight stays out of the total (P7 2.1).
        if (weight > (judge?.labelledBytesPerRead ?: UINT_MAX)) throw FoldLabellingRefused(RefusalReason.REFUSAL_WEIGHT)
        usedWeight = total

        val lowered =
            try {
                terms.lower()
            } catch (error: TermNodeCollision) {
                throw FoldLabellingRefused(RefusalReason.REFUSAL_TERM_NODE, error)
            }
        if (content.lines.widthRefused) throw FoldLabellingRefused(RefusalReason.REFUSAL_WIDTH)

        val recordLines =
            sequence {
                for (body in bodies) yield(recordLine(body, records.groundTerms, terms))
                yieldAll(terms.records())
            }
        val meter = budget.labelling(stage)
        val input = LabellingInput(lowered, foldLines(content.lines, recordLines, terms).asIterable())
        judge?.labellingUnits?.let { refuseAtLimit(input, it) }
        val result =
            try {
                labelBudgeted(input, meter)
            } catch (error: LabellingRefused) {
                if (error.kind == "width") throw FoldLabellingRefused(RefusalReason.REFUSAL_WIDTH, error)
                throw error
            }
        val missing = content.lines.heldRows || records.heldRecords
        return LabelledFold(
            result,
            if (missing) null else result.sequence.digest,
            terms.blankSources.mapValues { result.labels.getValue(ByteKey(it.value)).position },
            terms.nodeSources.mapValues { result.labels.getValue(ByteKey(it.value)).position },
            meter.entries.toList(),
        )
    }
}
