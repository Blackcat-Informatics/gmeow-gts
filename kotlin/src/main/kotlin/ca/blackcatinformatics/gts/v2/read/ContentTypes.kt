// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString

/** The typed results and working records of whole-input graph and blob content reading (P7). */

/** The `opaque_reason` values of P2; the declaration order is the precedence order of P2-30. */
enum class OpaqueReason {
    MALFORMED,
    CHAIN_BREAK,
    STOPPED,
    DAMAGED,
    UNSUPPORTED_CRITICAL,
    UNKNOWN_CODEC,
    EXCEEDS_CAPACITY,
    MISSING_KEY,
    UNKNOWN_FRAME_TYPE,
    ;

    val text: String get() = name.lowercase()
}

/** The `access` of a read (P7 2, 3.7): `whole` runs every step of the reader procedure, `forward` the steps the table STEPS BY ACCESS runs. */
enum class Access(val code: Int) {
    WHOLE(1),
    FORWARD(2),
}

/** The capacity limits, work credits and access of one read. */
data class ContentCapacity(
    val storedBytesPerFrame: ULong = 1uL shl 26,
    val decodedBytesPerFrame: ULong = 1uL shl 26,
    val decodedBytesPerRead: ULong = 1uL shl 36,
    val itemsPerRead: ULong = 1uL shl 26,
    val rebuiltBytesPerRead: ULong = 1uL shl 37,
    val formedBytesPerRead: ULong = 1uL shl 37,
    val labelledLines: ULong = 1uL shl 26,
    val labelledBytesPerRead: ULong = 1uL shl 37,
    val labellingUnits: ULong = UINT_MAX,
    val cryptographicUnits: ULong = UINT_MAX,
    val access: Access = Access.WHOLE,
) {
    /** Whether the read is a forward read (P7 3.7). */
    val forward: Boolean get() = access == Access.FORWARD
}

/**
 * A finding of the read. `step` is the step of the P7 procedure that produces the finding when it is
 * not the step its code and reason give (P7 1.4): the CONTENT step of an inner payload. `subject` is
 * the typed subject (`subject_kind`, subject value) of a finding that states one.
 */
data class ContentFinding(
    val segment: Int?,
    val position: Int?,
    val code: String,
    val reason: String? = null,
    val count: ULong? = null,
    val offset: Int? = null,
    val length: Int? = null,
    val step: Int? = null,
    val subject: Pair<ULong, ULong>? = null,
)

/** The lines, bindings and blob declarations that no suppression hides. */
data class VisibleDataset(
    val lines: Set<Row>,
    val bindings: Set<ResolvedBinding>,
    val blobDeclarations: List<BlobDeclaration>,
) {
    val namedGraphs: Set<Int>
        get() =
            lines.mapNotNullTo(LinkedHashSet()) {
                when (it) {
                    is QuadRow -> it.graph
                    is ReifierBindingRow -> it.graph
                    is AnnotationRow -> it.graph
                    is EmptyGraphRow -> it.graph
                }
            }
}

/** The L1 labelling of one fold: its content digest, component statistics, input statistics and diagnostic. */
data class LabellingReport(
    val contentDigest: ByteString?,
    val components: List<ComponentStatistics>,
    val statistics: InputStatistics,
    val diagnostic: List<Diagnostic>,
)

/** The fold of one segment run or of the whole file over one term pool. */
data class ContentFold(
    val terms: TermPool,
    val lines: LineResult,
    val blobs: BlobSet,
    val values: Set<Pair<Int, TypedValue>>,
    val records: RecordFold,
    val blobDeclarations: List<BlobDeclaration>,
    val labelling: LabellingReport? = null,
    val blankPositions: Map<Int, Int>? = null,
) {
    val contentDigest: ByteString? get() = labelling?.contentDigest

    val visibleDataset: VisibleDataset
        get() {
            val hidden = records.hiddenBlobs
            return VisibleDataset(
                lines.lines - records.hiddenLines,
                records.bindings - records.hiddenBindings,
                blobDeclarations.filter { BlobReference(it.name.algorithm, it.name.digest) !in hidden },
            )
        }
}

/** What a read could not fold or authenticate (P7). `complete` is true when nothing is unfolded or unopened. */
data class Visibility(val unfoldedSuppress: Int, val unopenedSealed: Int, val unauthenticatedSuppress: Int) {
    val complete: Boolean get() = unfoldedSuppress == 0 && unopenedSealed == 0
}

/** The raw fold named by a commit at its first eligible occurrence. */
data class GraphState(
    val identifier: ByteString,
    val commit: RecordLocation,
    val firstSegment: Int,
    val fold: ContentFold,
)

/**
 * The typed result of reading wire bytes and folding their graph and blob content. `opaqueReasons` is
 * the P2 opaque reason of each opaque frame, keyed by (segment ordinal, position). `sealedPayloads` is the
 * payload state that the opening of a sealed frame gives it (P8 7.2), keyed by (segment ordinal, position);
 * a sealed frame not listed keeps its own check. `lastCommits` is the position of the last valid commit
 * of each segment that has one.
 */
data class ContentRead(
    val wire: WireRead,
    val lineages: List<SegmentLineage>,
    val blobSegments: List<BlobSegment?>,
    val findings: List<ContentFinding>,
    val fold: ContentFold?,
    val states: List<GraphState> = emptyList(),
    val authentication: List<SegmentAuthentication> = emptyList(),
    val visibility: Visibility? = null,
    val ownLabelling: List<LabellingReport?> = emptyList(),
    val coverage: ReadCoverage? = null,
    val canonical: List<CanonicalResult> = emptyList(),
    val opaqueReasons: Map<Pair<Int, Int>, OpaqueReason> = emptyMap(),
    val sealedPayloads: Map<Pair<Int, Int>, PayloadCheck> = emptyMap(),
    val lastCommits: Map<Int, Int> = emptyMap(),
) {
    /** The input with every accepted parity repair applied. */
    val repairedCopy: ByteString? get() = wire.repairedCopy

    /**
     * Compacts this whole read's fold with its source observations. Throws [IllegalArgumentException]
     * when the read has no second-generation whole-read fold or the file labelling refusal is unknown.
     */
    fun compact(profile: ULong? = null): CompactionResult {
        val whole = requireNotNull(fold) { "compaction requires a second-generation whole-read fold" }
        val readCoverage = requireNotNull(coverage) { "compaction requires a second-generation whole-read fold" }
        val refusal = findings.firstOrNull { it.segment == null && it.code == "labelling_refused" }?.reason
        require(refusal in FILE_LABELLING_REFUSALS) { "unknown file labelling refusal" }
        val labellingRefusal =
            refusal?.let { word -> RefusalReason.entries.firstOrNull { it.text == word } ?: throw IllegalArgumentException("unknown file labelling refusal") }
        val rebuilds = LinkedHashMap<BlobLocation, RebuildResult>()
        for (segment in blobSegments) {
            if (segment != null) for ((location, outcome) in segment.rebuilds) rebuilds[location] = outcome
        }
        return ca.blackcatinformatics.gts.v2.read.compact(
            CompactionSource(
                terms = whole.terms,
                lines = whole.lines,
                records = whole.records,
                values = whole.values,
                blobs = whole.blobs,
                declarations = whole.blobDeclarations,
                rebuilds = rebuilds,
                coverage = readCoverage,
                contentDigest = whole.contentDigest,
                blankPositions = whole.blankPositions,
                formedRefused = findings.any { it.reason == "total_formed" },
                labellingRefusal = labellingRefusal,
            ),
            profile,
        )
    }
}

private val FILE_LABELLING_REFUSALS: Set<String?> =
    setOf(null, "refusal_size", "refusal_weight", "refusal_term_node", "refusal_width", "refusal_limit")

/** One graph frame of a segment, with its position and the cutoffs that the fold applies. */
data class GraphAt(val position: Int, val frame: GraphFrame, val inDoubt: Boolean, val hiddenBefore: ULong)

/** The frames of one segment that the fold reads, and what the read observed on the way. */
class SegmentContent {
    val graph: MutableList<GraphAt> = ArrayList()
    val blobs: MutableList<Pair<Int, BlobContent>> = ArrayList()
    val records: MutableList<RecordFrame> = ArrayList()
    var firstIneligible: Int? = null
    val opaquePositions: MutableSet<Int> = LinkedHashSet()
    val indexDigests: MutableMap<Int, ByteString?> = LinkedHashMap()
    var closingIndex: ClosingIndex? = null
    val opaqueReasons: MutableMap<Int, OpaqueReason> = LinkedHashMap()
}

/** The segments `firstSegment` up to the commit, and the commit that ends the prefix of a graph state. */
data class StatePrefix(val firstSegment: Int, val commit: RecordLocation) {
    fun includes(segment: Int, position: Int): Boolean =
        segment in firstSegment until commit.segment || (segment == commit.segment && position <= commit.position)

    val boundary: Pair<Int, Int> get() = commit.segment to commit.position
}

/** The resolved graph of one fold: its term pool, dictionaries, lines, typed values and predicate counts. */
data class GraphResult(
    val pool: TermPool,
    val dictionaries: Map<Int, TermDictionary>,
    val lines: LineResult,
    val values: Set<Pair<Int, TypedValue>>,
    val predicates: List<Pair<Int, Int>>,
) {
    /** The content that the fold labels, from this graph and the resolved records and blobs. */
    fun foldContent(records: RecordFold, blobs: BlobSet): FoldContent = FoldContent(pool, lines, records, blobs, values)

    fun withRecords(
        blobs: BlobSet,
        records: RecordFold,
        declarations: List<BlobDeclaration>,
        labelled: LabelledFold? = null,
    ): ContentFold =
        ContentFold(
            pool,
            lines,
            blobs,
            values,
            records,
            declarations,
            labelled?.let { labellingReport(it) },
            labelled?.blankPositions,
        )
}

/** The L1 report of a labelled fold. */
fun labellingReport(labelled: LabelledFold): LabellingReport {
    val result = labelled.labelling
    return LabellingReport(labelled.contentDigest?.let { ByteString(it) }, result.components, result.statistics, result.diagnostic)
}
