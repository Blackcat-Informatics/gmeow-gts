// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.WireBytes

import ca.blackcatinformatics.gts.ByteString

/** Validate the grammar of a decoded GTS v2 index (P5 sections 4.1 and 4.3). */

internal const val STRUCTURAL_INDEX = 21uL

internal fun isIndex(type: ULong?, registry: ULong): Boolean =
    type == 15uL || (type == STRUCTURAL_INDEX && registry >= 3uL)

private const val PACK_FRAME = 13uL
private const val DIGEST_SIZE = 32

/** The claims as read. A structural index omits [statistics] and [contentDigest]. */
data class IndexPayload(
    val typeRuns: List<Pair<ULong, ULong>>,
    val graphDirectory: ByteString,
    val graphDirectorySize: Pair<ULong, ULong>,
    val statistics: ByteString?,
    val rangeRoot: ByteString,
    val contentDigest: ByteString?,
    val packMembers: ByteString,
    val packMemberCount: ULong,
)

private inline fun times(count: ULong, block: () -> Unit) {
    var remaining = count
    while (remaining > 0uL) {
        remaining -= 1uL
        block()
    }
}

private fun indexGraph(decoder: Decoder, newer: Boolean) {
    val offset = decoder.offset
    val size = decoder.array()
    if (size == 0uL) throw ContentError(WireReason.WRONG_LENGTH, offset)
    val tag = contentCode(decoder, 2uL, newer)
    if (size != tag) throw ContentError(WireReason.WRONG_LENGTH, offset)
    if (tag == 2uL) decoder.uint()
}

/**
 * Checks the index payload grammar and retains its prefix and digest claims, in a segment of `registryVersion` read by a
 * reader of `readerVersion`. A frame type above the segment's version is unknown when the segment is above the reader's
 * version, `forbidden_combination` when the reader's version registers it (P2-57), and `unregistered_value` otherwise.
 */
fun checkIndexPayload(
    payload: WireBytes,
    registryVersion: ULong = 1uL,
    readerVersion: ULong = registryVersion,
    afterStop: Boolean = false,
    structural: Boolean = false,
): IndexPayload {
    require(!structural || registryVersion >= 3uL) { "A structural index requires registry version 3" }
    val reader = Decoder(payload, 0, ::ContentError)
    val newer = registryVersion > readerVersion

    fun frameType(): ULong {
        if (afterStop && newer) return reader.uint(minimum = 1uL, reason = WireReason.UNREGISTERED_VALUE)
        val at = reader.offset
        val code = reader.uint(minimum = 1uL, reason = WireReason.UNREGISTERED_VALUE)
        if (code <= lastFrameType(registryVersion)) return code
        if (newer) throw UnknownContentCode(code, at)
        reader.fail(if (code <= lastFrameType(readerVersion)) WireReason.FORBIDDEN_COMBINATION else WireReason.UNREGISTERED_VALUE, at)
    }

    reader.record(if (structural) 4 else 6)
    val runs = ArrayList<Pair<ULong, ULong>>()
    times(reader.array()) {
        reader.record(2)
        runs.add(Pair(frameType(), reader.uint()))
    }

    val directoryAt = reader.offset
    val graphCount = reader.array()
    var rangeCount = 0uL
    times(graphCount) {
        reader.record(2)
        val graphAt = reader.offset
        try {
            indexGraph(reader, newer)
        } catch (error: UnknownContentCode) {
            if (!afterStop) throw error
            reader.offset = graphAt
            val fields = reader.array()
            reader.uint()
            if (fields > 0uL) times(fields - 1uL) { reader.closedItem() }
        }
        val graphRanges = reader.array()
        rangeCount += graphRanges
        times(graphRanges) {
            reader.record(4)
            frameType()
            reader.uint()
            reader.uint()
            reader.uint()
        }
    }

    val directory = reader.data.slice(directoryAt, reader.offset)
    val statistics = if (structural) null else {
        val statisticsAt = reader.offset
        reader.record(4)
        reader.uint()
        reader.uint()
        reader.uint()
        times(reader.array()) {
            reader.record(2)
            reader.uint()
            reader.uint()
        }
        ByteString(reader.data.slice(statisticsAt, reader.offset))
    }
    val root = reader.bytes(DIGEST_SIZE)
    val digest = if (structural) null else reader.option { reader.bytes(DIGEST_SIZE) }
    val membersAt = reader.offset
    val memberCount = reader.array()
    times(memberCount) {
        reader.record(3)
        reader.bytes(DIGEST_SIZE)
        reader.uint()
        reader.uint()
    }
    if (reader.offset != reader.data.size) throw ContentError(WireReason.WRONG_LENGTH, reader.offset)
    return IndexPayload(
        runs,
        ByteString(directory),
        Pair(graphCount, rangeCount),
        statistics,
        ByteString(root),
        digest?.let { ByteString(it) },
        ByteString(reader.data.slice(membersAt, reader.data.size)),
        memberCount,
    )
}

/** Why an index claim disagrees with the read. */
enum class IndexReason {
    INDEX_HEAD,
    INDEX_ROOT,
    INDEX_DIRECTORY,
    INDEX_MEMBERS,
    INDEX_DIGEST,
    ;

    val text: String get() = name.lowercase()
}

/** The index at the end of a segment: its position, claims and whether its directory already failed. */
data class ClosingIndex(val position: Int, val claim: IndexPayload, val directoryFailed: Boolean) {
    fun disagrees(statistics: IndexStatistics, predicates: List<Pair<Int, Int>>, digest: ByteArray?): List<IndexReason> {
        val reasons = ArrayList<IndexReason>()
        val recorded = claim.statistics ?: return emptyList()
        if (!directoryFailed && recorded.view.compareTo(CborOut.encodeView(statistics.record(predicates))) != 0) {
            reasons.add(IndexReason.INDEX_DIRECTORY)
        }
        if (claim.contentDigest?.bytes.contentEquals(digest).not()) reasons.add(IndexReason.INDEX_DIGEST)
        return reasons
    }
}

/** The decoded content a prefix check reads: index payloads, rows and pack members by frame position, and opaque positions. */
class HeldContent(
    val indexes: Map<Int, IndexPayload>,
    val rows: Map<Int, List<Row>>,
    val packs: Map<Int, List<PackMember>>,
    val opaque: Set<Int>,
)

private fun typeRunsDiffer(claimed: List<Pair<ULong?, Int>>, held: List<Pair<ULong, ULong>>): Boolean {
    if (claimed.size != held.size) return true
    return claimed.indices.any { claimed[it].first != held[it].first || claimed[it].second.toULong() != held[it].second }
}

/** Checks structural claims wherever an index stands and locates its own fold; a `forward` read compares `frame_count`, `head` and `range_root` only (P7 3.7, R19). */
fun checkPrefixClaims(
    opener: ByteArray,
    frames: List<WireFrame>,
    held: HeldContent,
    forward: Boolean = false,
): Pair<List<Pair<Int, IndexReason>>, ClosingIndex?> {
    val findings = ArrayList<Pair<Int, IndexReason>>()
    val indexes = held.indexes
    if (indexes.isEmpty()) return Pair(findings, null)
    val history = RangeAccumulator(opener)
    var head = opener
    val claims = IndexClaims()
    val last = frames.lastOrNull { !it.transparent }?.position
    val lastIndex = indexes.keys.max()
    var closing: ClosingIndex? = null
    var graphAvailable = true
    var packsAvailable = true
    var foldAvailable = true
    for (frame in frames) {
        val position = frame.position
        val payload = indexes[position]
        if (payload != null) {
            val envelope = frame.envelope as Frame
            val content = Decoder(envelope.content.view, 0, ::ContentError)
            content.record(2)
            val count = content.uint()
            val claimedHead = content.bytes(DIGEST_SIZE)
            val root = history.root()
            if (count != root.count - 1uL || !claimedHead.contentEquals(head)) findings.add(Pair(position, IndexReason.INDEX_HEAD))
            if (!payload.rangeRoot.bytes.contentEquals(root.digest)) findings.add(Pair(position, IndexReason.INDEX_ROOT))
            val directoryFailed =
                typeRunsDiffer(claims.typeRuns, payload.typeRuns) ||
                    (
                        graphAvailable &&
                            (
                                payload.graphDirectorySize != Pair(claims.graphDirectorySize.first.toULong(), claims.graphDirectorySize.second.toULong()) ||
                                    payload.graphDirectory.view.compareTo(CborOut.encodeView(claims.graphDirectory())) != 0
                            )
                    )
            if (directoryFailed && !forward) findings.add(Pair(position, IndexReason.INDEX_DIRECTORY))
            if (!forward && packsAvailable &&
                (
                    payload.packMemberCount != claims.packMemberCount.toULong() ||
                        payload.packMembers.view.compareTo(CborOut.encodeView(claims.packMembers().map { listOf(it.digest, it.position, it.index) })) != 0
                )
            ) {
                findings.add(Pair(position, IndexReason.INDEX_MEMBERS))
            }
            if (position == last && foldAvailable && payload.statistics != null) closing = ClosingIndex(position, payload, directoryFailed)
            if (position == lastIndex) break
        }
        if (!frame.transparent && position in held.opaque) foldAvailable = false
        val identifier = frame.link.effectiveIdentifier
        if (identifier != null) {
            head = identifier.bytes
            history.append(head)
            val kind = frame.frameType
            if (kind != null && kind in 2uL..5uL && position !in held.rows) graphAvailable = false
            if (kind == PACK_FRAME && position !in held.packs) packsAvailable = false
            claims.observe(kind, held.rows[position].orEmpty(), held.packs[position].orEmpty())
        }
    }
    return Pair(findings, closing)
}
