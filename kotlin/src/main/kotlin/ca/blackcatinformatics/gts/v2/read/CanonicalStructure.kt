// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.WireBytes

/** Compare the structure of a claimed segment with its own fold (P7 section 4.6). */

enum class StructureCheck {
    HEADER,
    FRAME_SEQUENCE,
    TERMS,
    ROWS,
    VALUE_REGION,
    BLOB_REGION,
    BINDINGS,
    SUPPRESSION,
    COMMIT,
    INDEX,
    ;

    val text: String get() = name.lowercase()
}

private const val VALUE_PACK = 0uL
private const val PACK = 13uL
private const val INDEX = 15uL
private const val EXTERNAL = 12uL
private const val SPAN_LENGTH = 1 shl 22

/** The wire order of the kinds of a canonical segment: frame types as [ULong], then `offsets` and `locator`. */
private val ORDER: Map<Any, Int> =
    listOf<Any>(VALUE_PACK, PACK, EXTERNAL, 1uL, 2uL, 3uL, 4uL, 5uL, 6uL, 7uL, COMMIT, INDEX, "offsets", "locator")
        .withIndex()
        .associate { it.value to it.index }

private val REQUIRED_AFTER: Map<Any, Any> = mapOf(INDEX to COMMIT, "offsets" to INDEX, "locator" to "offsets")

private val CHECKS: Map<ULong, StructureCheck> =
    mapOf(
        VALUE_PACK to StructureCheck.VALUE_REGION,
        1uL to StructureCheck.TERMS,
        2uL to StructureCheck.ROWS,
        3uL to StructureCheck.ROWS,
        4uL to StructureCheck.ROWS,
        5uL to StructureCheck.ROWS,
        6uL to StructureCheck.BINDINGS,
        7uL to StructureCheck.SUPPRESSION,
        8uL to StructureCheck.BLOB_REGION,
        9uL to StructureCheck.BLOB_REGION,
        10uL to StructureCheck.BLOB_REGION,
        11uL to StructureCheck.VALUE_REGION,
        EXTERNAL to StructureCheck.BLOB_REGION,
        PACK to StructureCheck.BLOB_REGION,
        COMMIT to StructureCheck.COMMIT,
        INDEX to StructureCheck.INDEX,
    )

private val STANDALONE: Set<ULong> = setOf(8uL, 9uL, 10uL, 11uL)

private fun wrongKind(kind: ULong?): StructureCheck =
    if (kind != null && kind in STANDALONE) CHECKS.getValue(kind) else StructureCheck.FRAME_SEQUENCE

/** The first difference found on the canonical check's structure level. */
data class StructureDifference(override val position: Int, val check: StructureCheck) : Difference

/** What an item of a read is: an item kind, or a damaged region. */
enum class StructureKind {
    HEADER,
    RESYNC,
    FRAME,
    OFFSETS,
    LOCATOR,
    OPAQUE,
    DAMAGED_REGION,
    ;

    val text: String get() = name.lowercase()

    companion object {
        fun of(span: Span): StructureKind = if (span is Item) valueOf(span.kind.name) else DAMAGED_REGION
    }
}

/**
 * One item and its whole-read observations. A recognized frame type survives an opaque envelope.
 * Give pack members only for folded packs. Set `countedFailure` for an ordinary frame that is
 * opaque or has a finding counted by P7 section 4.6.
 */
data class StructureItem(
    val kind: StructureKind,
    val size: Long,
    val frameType: ULong? = null,
    val envelope: Frame? = null,
    val decoded: ByteString? = null,
    val packMembers: List<PackMember>? = null,
    val countedFailure: Boolean = false,
)

/** The segment's own fold with the bytes of every present blob. */
data class StructureFold(
    val terms: TermPool,
    val rows: Collection<Row>,
    val records: RecordFold,
    val values: Set<Pair<Int, TypedValue>>,
    val blobs: BlobSet,
    val verifiedBlobs: Map<BlobName, WireBytes>,
    val labellingSucceeded: Boolean,
)

private class Mismatch(position: Int, check: StructureCheck) : RuntimeException("structure mismatch at $position") {
    val difference = StructureDifference(position, check)
}

private fun packKinds(items: List<StructureItem>): Map<Int, ULong> {
    // A pack of chunks and an unfolded pack inherit the next decisive region.
    var region = PACK
    val kinds = HashMap<Int, ULong>()
    for (position in items.size - 1 downTo 1) {
        val item = items[position]
        if (item.frameType == PACK) {
            for (member in item.packMembers ?: emptyList()) {
                val decisive =
                    when (member.kind) {
                        MemberKind.VALUE -> VALUE_PACK
                        MemberKind.BLOB, MemberKind.RECIPE -> PACK
                        MemberKind.CHUNK -> continue
                    }
                region = decisive
                break
            }
            kinds[position] = region
        }
    }
    return kinds
}

private fun indexFields(payload: WireBytes): List<WireBytes> {
    if (payload.size == 0L || payload[0] != 0x86.toByte()) return emptyList()
    val fields = ArrayList<WireBytes>()
    var offset = 1L
    try {
        repeat(6) {
            val end = itemEnd(payload, offset)
            fields.add(payload.slice(offset, end))
            offset = end
        }
    } catch (_: ItemFramingError) {
        return emptyList()
    }
    return if (offset == payload.size) fields else emptyList()
}

private val DIGEST_PREFIX = byteArrayOf(0x82.toByte(), 0x02, 0x58, 0x20)

private fun indexMatches(actual: WireBytes, expected: WireBytes, labelled: Boolean): Boolean {
    val fields = indexFields(actual)
    if (fields.isEmpty()) return false
    val canonical = indexFields(expected)
    if (labelled &&
        (
            fields[2].compareTo(canonical[2]) != 0 ||
                fields[4].size != 36L ||
                !fields[4].copyOfRange(0, DIGEST_PREFIX.size.toLong()).contentEquals(DIGEST_PREFIX)
        )
    ) {
        return false
    }
    return listOf(0, 1, 3, 5).all { fields[it].compareTo(canonical[it]) == 0 }
}

private class Comparison(val items: List<StructureItem>) {
    val packKinds: Map<Int, ULong> = packKinds(items)
    var position = 1
    var pending: Long = items[0].size

    fun kindAt(position: Int, item: StructureItem): ULong? = packKinds[position] ?: item.frameType

    fun take(expected: StructureKind, frameKind: ULong? = null): StructureItem {
        val at = position
        if (at == items.size) throw Mismatch(at, StructureCheck.FRAME_SEQUENCE)
        val item = items[at]
        val actual = kindAt(at, item)
        if (item.kind != expected || actual != frameKind) throw Mismatch(at, wrongKind(actual))
        position += 1
        return item
    }

    fun parityDue(size: Long, closing: Boolean): Int {
        val total = pending + size
        var spans = total / SPAN_LENGTH
        pending = total % SPAN_LENGTH
        if (closing && pending != 0L) {
            spans += 1
            pending = 0
        }
        return Math.toIntExact(spans)
    }

    fun frame(kind: ULong, encoded: EncodedFrame, labelled: Boolean = false): ByteArray {
        val at = position
        val item = take(StructureKind.FRAME, kind)
        val envelope = item.envelope
        val decoded = item.decoded
        require(envelope != null && decoded != null) { "structure check requires the verified ordinary frame" }
        val matches = if (kind == INDEX) indexMatches(decoded.view, encoded.payloadView, labelled) else decoded.view.compareTo(encoded.payloadView) == 0
        if (envelope.content.view.compareTo(CborOut.encodeView(encoded.content)) != 0 || !matches) {
            throw Mismatch(at, CHECKS.getValue(kind))
        }
        repeat(parityDue(item.size, kind == INDEX)) { take(StructureKind.FRAME, PARITY) }
        return envelope.identifier.bytes
    }

    fun finish() {
        take(StructureKind.OFFSETS)
        take(StructureKind.LOCATOR)
        if (position < items.size) {
            throw Mismatch(position, wrongKind(kindAt(position, items[position])))
        }
    }
}

private fun firstWithIncompleteFold(comparison: Comparison, failed: Int): StructureDifference {
    val items = comparison.items
    val closingIndex = (items.size - 1 downTo 1).firstOrNull { items[it].frameType == INDEX }
    var previous: Any = "header"
    var spans = 0
    for (position in 1 until failed) {
        val item = items[position]
        val frameKind = comparison.kindAt(position, item)
        if (spans > 0) {
            if (item.kind != StructureKind.FRAME || frameKind != PARITY) return StructureDifference(position, wrongKind(frameKind))
            spans -= 1
            continue
        }
        if (frameKind == PARITY && item.kind == StructureKind.FRAME && previous == INDEX && comparison.pending != 0L) {
            // An append can preserve the short span after its earlier index.
            comparison.pending = 0
            continue
        }
        if (frameKind != null && frameKind in STANDALONE) return StructureDifference(position, wrongKind(frameKind))
        val kind: Any? = if (item.kind == StructureKind.FRAME) frameKind else item.kind.text
        if (kind == null ||
            kind !in ORDER ||
            ORDER.getValue(kind) < (ORDER[previous] ?: -1) ||
            (kind == COMMIT && previous == COMMIT) ||
            (kind in REQUIRED_AFTER && REQUIRED_AFTER[kind] != previous)
        ) {
            return StructureDifference(position, StructureCheck.FRAME_SEQUENCE)
        }
        previous = kind
        if (item.kind == StructureKind.FRAME) spans = comparison.parityDue(item.size, position == closingIndex)
    }
    val kind = comparison.kindAt(failed, items[failed])
    return StructureDifference(failed, if (kind != null) CHECKS[kind] ?: StructureCheck.FRAME_SEQUENCE else StructureCheck.FRAME_SEQUENCE)
}

private fun compareFold(comparison: Comparison, source: StructureFold, opener: ByteArray) {
    val graph = canonicalGraph(source.terms, source.rows, source.records, source.values, null)
    val claims = IndexClaims()
    val leaves = RangeAccumulator(opener)
    val regions: List<Pair<ULong?, Sequence<EncodedFrame>>> =
        listOf(
            VALUE_PACK to canonicalValueFrames(graph.valueOctets),
            PACK to canonicalBlobFrames(source.blobs, source.verifiedBlobs),
            null to graph.frames(),
            null to canonicalRecordFrames(source.records, graph.termIds),
        )
    for ((region, frames) in regions) {
        for (encoded in frames) {
            val observed = if (encoded.kind == PACK && region != null) region else encoded.kind
            leaves.append(comparison.frame(observed, encoded))
            claims.add(encoded.kind, encoded.content, encoded.payloadView)
        }
    }
    var root = leaves.root()
    val commit = EncodedFrame(COMMIT, listOf(root.count - 1uL, root.digest), ByteArray(0))
    val head = comparison.frame(COMMIT, commit)
    leaves.append(head)
    claims.add(commit.kind, commit.content, commit.payloadView)
    val statistics =
        IndexStatistics(
            source.rows.size,
            recordBodies(source.records, source.blobs, source.values).count(),
            graph.terms.count { it is BlankTerm },
        )
    root = leaves.root()
    val digest = if (source.labellingSucceeded) ByteArray(32) else null
    val payload = claims.payloadView(statistics, root.digest, digest)
    comparison.frame(INDEX, EncodedFrame(INDEX, listOf(root.count - 1uL, head), payload), labelled = source.labellingSucceeded)
    comparison.finish()
}

/**
 * Judges a claimed segment once the whole read permits this level. Capacity and failed reads
 * preempt this comparison. A counted frame failure permits a sequence check without reconstructing
 * the own fold. Throws [IllegalArgumentException] when the own fold is needed and absent.
 */
fun checkStructure(header: Header, items: List<StructureItem>, source: StructureFold?): StructureDifference? {
    // P7 section 4 compares historical claims against the original header constant.
    val registry = if (header.registryVersion < 3uL) 1uL else 3uL
    val expected = Header(registryVersion = registry, profile = header.profile, canonical = 1uL)
    if (header != expected || items.isEmpty() || items[0].kind != StructureKind.HEADER) return StructureDifference(0, StructureCheck.HEADER)
    val opener =
        try {
            // The profile is judged by the profile table alone (P2-21): a value that table does not hold is read as it stands.
            decodeHeader(headerBytes(expected, assignedProfileOnly = false)).identifier
        } catch (_: WireError) {
            return StructureDifference(0, StructureCheck.HEADER)
        } catch (_: IllegalArgumentException) {
            return StructureDifference(0, StructureCheck.HEADER)
        }
    checkNotNull(opener)
    val comparison = Comparison(items)
    for ((position, item) in items.withIndex()) {
        // P7-41: position 0 differs only in the header itself; a finding there is of no frame.
        if (position > 0 && item.countedFailure && item.frameType != PARITY) return firstWithIncompleteFold(comparison, position)
    }
    requireNotNull(source) { "structure check requires the segment's own fold" }
    try {
        compareFold(comparison, source, opener.bytes)
    } catch (mismatch: Mismatch) {
        return mismatch.difference
    }
    return null
}
