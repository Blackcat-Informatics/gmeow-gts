// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.WireBytes

/** Build P5 index claims from the ordinary frames and their labelled fold. */

private const val PACK_FRAME = 13uL

/**
 * Counts from the labelled set, excluding synthetic term nodes and records. Each count is a uint;
 * a negative count throws [IllegalArgumentException].
 */
data class IndexStatistics(val lines: Int, val records: Int, val blankNodes: Int) {
    init {
        require(lines >= 0 && records >= 0 && blankNodes >= 0) { "index statistics must be uint counts" }
    }

    /** The statistics record `[lines, records, blank_nodes, predicates]` as the index encodes it. */
    fun record(predicates: List<Pair<Int, Int>>): List<Any> =
        listOf(lines, records, blankNodes, predicates.map { listOf(it.first, it.second) })
}

private class GraphRange(
    val graph: Int?,
    val frameType: ULong,
    val firstFrame: Int,
    val firstRow: Int,
    var count: Int,
)

/** A chunk or blob member of a pack: its digest, the frame position and the member index. */
class PackMemberClaim(val digest: ByteArray, val position: Int, val index: Int) {
    override fun equals(other: Any?): Boolean =
        other is PackMemberClaim && position == other.position && index == other.index && digest.contentEquals(other.digest)

    override fun hashCode(): Int = 31 * (31 * digest.contentHashCode() + position) + index

    override fun toString(): String = "PackMemberClaim(${digest.joinToString("") { "%02x".format(it) }}, $position, $index)"
}

private fun uintOf(value: Any?): ULong =
    when (value) {
        is ULong -> value
        is Int -> {
            require(value >= 0) { "pack content must hold uint values" }
            value.toULong()
        }
        is Long -> {
            require(value >= 0) { "pack content must hold uint values" }
            value.toULong()
        }
        else -> throw IllegalArgumentException("pack content must hold uint values")
    }

/** The observed frames of a prefix: type runs, the graph directory, predicate counts and pack members. */
class IndexClaims {
    private var position = 0

    /** The runs `(frame type or null, count)` of consecutive frames of one type; null stands for a frame without a decoded type. */
    val typeRuns: MutableList<Pair<ULong?, Int>> = ArrayList()
    private val graphs = HashMap<Int?, MutableList<GraphRange>>()
    private var rangeCount = 0
    private val lastRange = HashMap<ULong, GraphRange>()
    private val predicateCounts = HashMap<Int, Int>()
    private val members = ArrayList<PackMemberClaim>()

    private fun addRows(frameType: ULong, rows: List<Row>) {
        var firstRow = 0
        var index = 0
        while (index < rows.size) {
            val graph = rowGraph(rows[index])
            var end = index + 1
            while (end < rows.size && rowGraph(rows[end]) == graph) end += 1
            val count = end - index
            val last = lastRange[frameType]
            if (last != null && last.graph == graph) {
                last.count += count
            } else {
                val entry = GraphRange(graph, frameType, position, firstRow, count)
                graphs.getOrPut(graph) { ArrayList() }.add(entry)
                lastRange[frameType] = entry
                rangeCount += 1
            }
            firstRow += count
            index = end
        }
    }

    private fun rowGraph(row: Row): Int? =
        when (row) {
            is QuadRow -> row.graph
            is ReifierBindingRow -> row.graph
            is AnnotationRow -> row.graph
            is EmptyGraphRow -> row.graph
        }

    /**
     * Observes one frame a writer emits, counting its rows as accepted lines. A writer emits each
     * line of its fold once, so every decoded quad row is a line and its predicate is counted here.
     */
    fun add(frameType: ULong, content: List<Any?>, payload: ByteArray) = add(frameType, content, WireBytes.of(payload))

    fun add(frameType: ULong, content: List<Any?>, payload: WireBytes) {
        var rows: List<Row> = emptyList()
        var packed: List<PackMember> = emptyList()
        if (frameType in 2uL..5uL) {
            rows = decodeRows(frameType.toInt(), CborOut.encodeView(content), payload).rows
            for (row in rows) {
                if (row is QuadRow) predicateCounts[row.predicate] = (predicateCounts[row.predicate] ?: 0) + 1
            }
        } else if (frameType == PACK_FRAME) {
            packed = decodePack(payload, uintOf(content[0]), uintOf(content[1]))
        }
        observe(frameType, rows, packed)
    }

    /**
     * Counts a covered frame and uses its decoded rows or members when held. The predicates of a
     * read are counted from the lines of its fold, not here.
     */
    fun observe(frameType: ULong?, rows: List<Row> = emptyList(), packed: List<PackMember> = emptyList()) {
        if (frameType != null && rows.isNotEmpty()) addRows(frameType, rows)
        for ((index, member) in packed.withIndex()) {
            if (member.kind == MemberKind.CHUNK || member.kind == MemberKind.BLOB) members.add(PackMemberClaim(member.digest, position, index))
        }
        val last = typeRuns.lastOrNull()
        if (last != null && last.first == frameType) {
            typeRuns[typeRuns.lastIndex] = frameType to last.second + 1
        } else {
            typeRuns.add(frameType to 1)
        }
        position += 1
    }

    /** The number of graphs and of graph ranges. */
    val graphDirectorySize: Pair<Int, Int> get() = graphs.size to rangeCount

    /** The graph directory in the order of the index: the default graph first, then ascending graph ids. */
    fun graphDirectory(): List<List<Any>> =
        graphs.keys.sortedBy { it ?: -1 }.map { graph ->
            listOf(
                if (graph == null) listOf(1) else listOf(2, graph),
                graphs.getValue(graph).map { listOf(it.frameType, it.firstFrame, it.firstRow, it.count) },
            )
        }

    /** The `(predicate, count)` pairs in ascending predicate order. */
    fun predicates(): List<Pair<Int, Int>> = predicateCounts.entries.sortedBy { it.key }.map { it.key to it.value }

    val packMemberCount: Int get() = members.size

    /** The pack members ordered by digest, then position, then member index. */
    fun packMembers(): List<PackMemberClaim> =
        members.sortedWith { left, right ->
            val order = compareByteArrays(left.digest, right.digest)
            if (order != 0) order else compareValuesBy(left, right, { it.position }, { it.index })
        }

    /** A structural index covers the ordinary prefix without computing a fold or predicate counts. */
    internal fun addStructural(frameType: ULong, content: WireBytes, payload: WireBytes) {
        when (frameType) {
            in 2uL..5uL -> observe(frameType, decodeRows(frameType.toInt(), content, payload, RowOptions(3uL)).rows)
            PACK_FRAME -> {
                val fields = Decoder(content, 0, ::ContentError)
                fields.record(2)
                observe(frameType, packed = decodePack(payload, fields.uint(), fields.uint(), 3uL))
            }
            else -> observe(frameType)
        }
    }

    internal fun structuralPayload(root: ByteArray): WireBytes = CborOut.encodeView(
        listOf(
            typeRuns.map { listOf(it.first, it.second) },
            graphDirectory(),
            root,
            packMembers().map { listOf(it.digest, it.position, it.index) },
        ),
    )

    /** Encodes the index payload; throws [IllegalArgumentException] for a content digest that is not 32 bytes. */
    fun payload(statistics: IndexStatistics, root: ByteArray, contentDigest: ByteArray?): ByteArray =
        payloadView(statistics, root, contentDigest).toByteArray()

    fun payloadView(statistics: IndexStatistics, root: ByteArray, contentDigest: ByteArray?): WireBytes {
        require(contentDigest == null || contentDigest.size == 32) { "index content digest must be a 32-byte digest" }
        return CborOut.encodeView(
            listOf(
                typeRuns.map { listOf(it.first, it.second) },
                graphDirectory(),
                statistics.record(predicates()),
                root,
                if (contentDigest == null) listOf(1) else listOf(2, contentDigest),
                packMembers().map { listOf(it.digest, it.position, it.index) },
            ),
        )
    }
}
